# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Trusted supervisor of the browser-free stand-in campaign (plan P3, runtime preparation). PROPOSAL, NOT WIRED.

The supervisor is the only trusted party. It owns the stand-in as a child process and inspects it from OUTSIDE:

* lifecycle: it starts the stand-in itself (no shell job control, no named FIFO), reads a bounded READY handshake
  from the child's stdout pipe, inspects the live process, then either releases it (writes GO) or denies it (closes
  its stdin, so the stand-in exits without running). Every wait has a deadline;
* identity: observations are bound to a process snapshot (pid, start time, executable, uid) taken before and after
  the inspection, so a reused pid or a changed process is a failure, never an inspection of something else;
* network: interfaces and routes of the stand-in's own namespace are read from /proc/<pid>/net and, where
  available, from `ip` entered through nsenter into that namespace; runtime-generated text never decides anything;
* cleanup: independent, ordered, dependency-gated steps; a failing step does not hide the others and is a failure.

Nothing in this module starts a browser, loads AppArmor or evaluates anything the runtime wrote. Standard library only.
"""
import os
import select
import signal
import subprocess
import time

import browser_runtime_prep as rp

Refusal = rp.Refusal
READY = b"READY\n"
GO = b"GO\n"
MAX_HANDSHAKE_BYTES = 256
MAX_OUTPUT_BYTES = 1 << 16


# ---- process identity (N-8, N-13) -------------------------------------------------------------------------------


def parse_stat(text):
    """(state, ppid, starttime) of /proc/<pid>/stat. The command name may contain spaces and parentheses, so the
    fields after it are found from the LAST closing parenthesis."""
    head, separator, tail = text.rpartition(") ")
    if not separator or "(" not in head:
        raise Refusal("a process stat record is malformed")
    fields = tail.split()
    try:
        return fields[0], int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        raise Refusal("a process stat record is malformed") from None


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(1 << 20)
    except OSError as error:
        raise Refusal(f"cannot read {path}: {type(error).__name__}") from None


def snapshot(pid, proc_root="/proc"):
    """An identity for one process: start time, parent, executable and real uid. A vanished process is a refusal."""
    base = f"{proc_root}/{pid}"
    state, ppid, starttime = parse_stat(read_text(f"{base}/stat"))
    if state in ("Z", "X"):
        raise Refusal(f"process {pid} is not running")
    status = rp.parse_status(read_text(f"{base}/status"))
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        raise Refusal(f"cannot read the executable of process {pid}") from None
    try:
        uid = int(status["Uid"].split()[0])
    except (KeyError, ValueError, IndexError):
        raise Refusal(f"process {pid} has no readable uid") from None
    return {"pid": pid, "ppid": ppid, "starttime": starttime, "exe": exe, "uid": uid}


def same_process(before, proc_root="/proc"):
    """The process is still the one first observed (same start time, parent and executable)."""
    now = snapshot(before["pid"], proc_root)
    for key in ("starttime", "ppid", "exe", "uid"):
        if now[key] != before[key]:
            raise Refusal(f"process {before['pid']} changed identity ({key})")
    return now


def all_pids(proc_root="/proc"):
    try:
        return sorted(int(n) for n in os.listdir(proc_root) if n.isdigit())
    except OSError:
        raise Refusal("cannot list processes") from None


def children_map(proc_root="/proc"):
    mapping = {}
    for pid in all_pids(proc_root):
        try:
            _state, ppid, _start = parse_stat(read_text(f"{proc_root}/{pid}/stat"))
        except Refusal:
            continue  # exited while scanning
        mapping.setdefault(ppid, []).append(pid)
    return mapping


def descendants(root_pid, proc_root="/proc"):
    mapping, found, queue = children_map(proc_root), [], [root_pid]
    while queue:
        for child in mapping.get(queue.pop(), []):
            found.append(child)
            queue.append(child)
    return sorted(found)


def processes_of_uid(uid, proc_root="/proc"):
    """Every process whose real, effective or saved uid is `uid`. Read from /proc, never `pkill -u` by name."""
    found = []
    for pid in all_pids(proc_root):
        try:
            ids = [int(x) for x in rp.parse_status(read_text(f"{proc_root}/{pid}/status"))["Uid"].split()]
        except (Refusal, KeyError, ValueError):
            continue
        if uid in ids:
            found.append(pid)
    return found


def bind_standin(launcher_pid, uid, proc_root="/proc"):
    """The ONE process of the dedicated uid below the process the supervisor launched. The launcher chain (unshare,
    its fork) runs as root, so a uid filter finds the stand-in itself. Zero or several candidates is ambiguity and a
    refusal; the first one found is never chosen."""
    candidates = [pid for pid in descendants(launcher_pid, proc_root) if uid in _uids(pid, proc_root)]
    if len(candidates) != 1:
        raise Refusal(f"expected exactly one process of the dedicated uid under the launcher, found {len(candidates)}")
    return snapshot(candidates[0], proc_root)


def _uids(pid, proc_root):
    try:
        return [int(x) for x in rp.parse_status(read_text(f"{proc_root}/{pid}/status"))["Uid"].split()]
    except (Refusal, KeyError, ValueError):
        return []


def account_precheck(name, uid_lookup, processes):
    """Before the account is created: it must not exist. After creation, no process may already use its uid."""
    try:
        uid_lookup(name)
    except KeyError:
        return {"preexisting": False}
    raise Refusal(f"the account {name} already exists; the dedicated identity must be exclusive to the campaign")


def check_exclusive_uid(uid, runner_uid, supervisor_uid, processes):
    if uid in (0, runner_uid, supervisor_uid):
        raise Refusal("the dedicated uid is root, the runner or the supervisor")
    existing = processes(uid)
    if existing:
        raise Refusal(f"processes of the dedicated uid already exist: {existing}")


# ---- lifecycle (N-1, N-12) --------------------------------------------------------------------------------------


class Supervised:
    """A stand-in child owned by the supervisor. stdin and stdout are anonymous pipes created by the supervisor,
    stderr is /dev/null and nothing else is inherited (close_fds). The stand-in must write READY, then block reading
    its stdin until it gets GO (or end of file, which means denied)."""

    def __init__(self, argv, env, popen=subprocess.Popen, clock=time.monotonic):
        self.argv, self.env, self.popen, self.clock = argv, env, popen, clock
        self.child = None
        self.released = False
        self.denied = False
        self.buffer = b""
        self.output = b""

    @property
    def pid(self):
        return self.child.pid

    def start(self):
        try:
            self.child = self.popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self.env,
                close_fds=True,
                start_new_session=True,
                cwd="/",
            )
        except OSError as error:
            raise Refusal(f"the stand-in could not be launched: {type(error).__name__}") from None
        return self

    def _read_available(self, timeout):
        ready, _, _ = select.select([self.child.stdout], [], [], max(timeout, 0))
        if not ready:
            return None
        data = os.read(self.child.stdout.fileno(), 4096)
        return data

    def wait_ready(self, deadline_seconds):
        """Wait for exactly the READY line. Early exit, end of output, a different first line, an oversized
        handshake or a missed deadline are refusals."""
        end = self.clock() + deadline_seconds
        while True:
            remaining = end - self.clock()
            if remaining <= 0:
                raise Refusal("the stand-in did not reach the synchronization point in time")
            data = self._read_available(min(remaining, 0.2))
            if data is None:
                if self.child.poll() is not None:
                    raise Refusal("the stand-in exited before the handshake")
                continue
            if data == b"":
                raise Refusal("the stand-in closed its output before the handshake")
            self.buffer += data
            if self.buffer == READY:
                return True
            if len(self.buffer) >= MAX_HANDSHAKE_BYTES or not READY.startswith(self.buffer):
                raise Refusal("the handshake is not the expected READY line")

    def release(self, keep_stdin=False):
        """Allow the stand-in past the synchronization point. Only after every required check passed. `keep_stdin` leaves the
        pipe open for the browser campaign, whose released process is observed from outside and answers on the same pipe."""
        if self.denied:
            raise Refusal("a denied stand-in cannot be released")
        self.released = True
        try:
            self.child.stdin.write(GO)
            self.child.stdin.flush()
            if not keep_stdin:
                self.child.stdin.close()
        except OSError:
            raise Refusal("the stand-in went away before it could be released") from None

    def deny(self):
        """End of file on stdin: the stand-in exits without running anything."""
        self.denied = True
        try:
            self.child.stdin.close()
        except OSError:
            pass

    def wait_exit(self, timeout):
        """Wait for the child to exit while draining its stdout, so a child that writes more than the pipe holds cannot
        block on its own output. The ABSOLUTE deadline is checked on every iteration, also while the child keeps
        writing; each read is at most 64 KiB; at most MAX_OUTPUT_BYTES are kept and the rest is discarded."""
        end = self.clock() + timeout
        while True:
            code = self.child.poll()
            ready, _, _ = select.select([self.child.stdout], [], [], 0.05)
            if ready:
                data = os.read(self.child.stdout.fileno(), 65536)
                room = MAX_OUTPUT_BYTES - len(self.output)
                if room > 0:
                    self.output += data[:room]
                if not data and code is None:
                    code = self.child.poll()  # end of file: the child closed its output, exit is imminent
            if code is not None:
                return code
            if self.clock() >= end:
                raise Refusal("the stand-in did not exit in time")

    def drain_output(self):
        """What the child wrote (bounded). Never waits for a descendant that kept the descriptor open."""
        return self.output

    def kill_group(self):
        try:
            os.killpg(self.child.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def close(self):
        for stream in (self.child.stdin, self.child.stdout):
            try:
                stream.close()
            except (OSError, ValueError, AttributeError):
                pass
        try:
            self.child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


# ---- external inspection (N-2, N-13) ----------------------------------------------------------------------------


def parse_route4(text):
    """/proc/<pid>/net/route: every entry on `lo`, no default, no gateway. A table with entries must carry its header.
    Observed on the hosted runner (kernel 7.0 azure): a network namespace without any route yields an EMPTY file, not a
    header alone. An empty file is accepted as "no routes"; the independent `ip route` read through nsenter must also
    agree, because it is a separate required check."""
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return []
    if not lines[0].startswith("Iface"):
        raise Refusal("the IPv4 route table is missing its header")
    entries = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8:
            raise Refusal("a malformed IPv4 route entry")
        iface, destination, gateway, mask = fields[0], fields[1], fields[2], fields[7]
        if iface != "lo" or gateway != "00000000" or (destination == "00000000" and mask == "00000000"):
            raise Refusal(f"an unexpected IPv4 route: {iface} {destination} via {gateway}")
        entries.append(line)
    return entries


def parse_route6(text):
    """/proc/<pid>/net/ipv6_route: no entry off `lo`, no default, no gateway other than the unspecified address."""
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 10:
            raise Refusal("a malformed IPv6 route entry")
        destination, plen, nexthop, metric, flags, iface = fields[0], fields[1], fields[4], fields[5], fields[8], fields[9]
        if iface == "lo" and nexthop == "0" * 32 and destination == "0" * 32 and plen == "00" and _is_kernel_null_route(metric, flags):
            continue  # observed in every new namespace: the kernel's own unreachable placeholder, it carries no traffic
        if iface != "lo" or nexthop != "0" * 32 or plen == "00":
            raise Refusal(f"an unexpected IPv6 route on {iface}")
        entries.append(line)
    return entries


RTF_REJECT = 0x0200
IPV6_NULL_METRIC = "ffffffff"


def _is_kernel_null_route(metric, flags):
    """The `::/0 dev lo metric 4294967295 unreachable` entry that the kernel creates in each network namespace (observed
    on the hosted runner). It must have exactly the null metric AND the reject flag, so a real default route, or a
    default with an ordinary metric, is still refused."""
    try:
        return metric.lower() == IPV6_NULL_METRIC and bool(int(flags, 16) & RTF_REJECT)
    except ValueError:
        return False


def parse_net_dev(text):
    names = []
    for line in text.splitlines()[2:]:
        if ":" in line:
            names.append(line.split(":", 1)[0].strip())
    if names != ["lo"]:
        raise Refusal(f"interfaces other than lo in the stand-in namespace: {names}")
    return names


def inspect_network_from_outside(pid, proc_root="/proc"):
    """The stand-in's OWN namespace, read through /proc/<pid>/net (the namespace of that process, not the
    supervisor's). Interfaces, IPv4 and IPv6 routes, listeners. Local routes are not in these tables: the nsenter
    based `ip route show table all` check of the campaign covers them."""
    base = f"{proc_root}/{pid}/net"
    return {
        "interfaces": parse_net_dev(read_text(f"{base}/dev")),
        "ipv4": parse_route4(read_text(f"{base}/route")),
        "ipv6": parse_route6(read_text(f"{base}/ipv6_route")),
        "listeners": _no_listeners(rp.listeners(base)),
    }


def _no_listeners(found):
    if found:
        raise Refusal(f"listening sockets inside the stand-in namespace: {found}")
    return found


def nsenter_prefix(pid):
    return ["nsenter", f"--net=/proc/{pid}/ns/net", "--"]


def inspect_ip_through_nsenter(pid, run=rp.run_command, ip="/usr/sbin/ip"):
    """The same loopback-only check as the in-namespace one, executed in the target namespace by the supervisor
    (local routes included). Missing tools or failing commands are refusals."""
    prefix = nsenter_prefix(pid)

    def entered(argv, timeout=10):
        return run(prefix + argv, timeout)

    return rp.inspect_network(entered, ip=ip, net_dev=f"/proc/{pid}/net/dev")


def probe_argv(pid, uid, gid, python, module):
    """Connectivity probes executed inside the stand-in's namespace by a supervisor-started helper that has dropped
    to the dedicated identity. The helper is our own staged code; its output is validated, not trusted."""
    return nsenter_prefix(pid) + [
        "setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all",
        "--bounding-set=-all", "--no-new-privs", python, "-B", "-I", module, "probe",
    ]


def run_probes(argv, run=rp.run_command):
    import json

    rc, out = run(argv, 60)
    if rc != 0 or len(out) > MAX_OUTPUT_BYTES:
        raise Refusal("the namespace probe helper failed")
    try:
        results = json.loads(out)
    except ValueError:
        raise Refusal("the namespace probe output is not JSON") from None
    expected = {f"{h}:{p}" for _f, h, p in rp.PROBE_TARGETS}
    allowed = {"connected", "refused", "timeout", "no-route"}
    if not isinstance(results, dict) or set(results) != expected or any(v not in allowed and not str(v).startswith("other:") for v in results.values()):
        raise Refusal("the namespace probe output has unexpected keys or values")
    return results


def evaluate_standin(identity, host_ns, uid, gid, runner_uid, proc_root="/proc", extra=None):
    """Every check of the trusted verdict for ONE live stand-in. Returns {name: {"ok": bool, "detail": ...}}. The
    process identity is re-verified after the checks: a change makes the whole inspection void."""
    pid = identity["pid"]
    results = {}

    def record(name, fn):
        try:
            results[name] = {"ok": True, "detail": fn()}
        except Refusal as error:
            results[name] = {"ok": False, "detail": str(error)[:300]}
        except OSError as error:
            results[name] = {"ok": False, "detail": f"{type(error).__name__}"}

    record("identity", lambda: same_process(identity, proc_root) and {"pid": pid})
    record("namespace-net", lambda: rp.check_namespace_isolated(host_ns["net"], rp.read_namespace(pid, "net", proc_root)))
    record("namespace-pid", lambda: _pid_ns_differs(host_ns["pid"], pid, proc_root))
    record("namespace-user", lambda: _user_ns_initial(host_ns["user"], pid, proc_root))
    record("credentials", lambda: rp.check_credentials(read_text(f"{proc_root}/{pid}/status"), uid, gid, runner_uid))
    record("uid-map", lambda: rp.check_uid_map(read_text(f"{proc_root}/{pid}/uid_map")) or "initial")
    raw_environ = _read_bytes(f"{proc_root}/{pid}/environ")
    record("environment", lambda: rp.check_environ(raw_environ))
    record("descriptors", lambda: rp.check_fds(rp.inventory_fds(pid, proc_root)))
    record("network-proc", lambda: inspect_network_from_outside(pid, proc_root))
    # The mount boundary: the stand-in's OWN filesystem view, read from outside through /proc/<pid>, never the host's.
    view = f"{proc_root}/{pid}/root"
    record("cwd", lambda: _cwd_is_root(pid, proc_root))
    record("namespace-mnt", lambda: rp.check_namespace_isolated(host_ns["mnt"], rp.read_namespace(pid, "mnt", proc_root), "mount"))
    record("mount-topology", lambda: rp.check_mount_topology(read_text(f"{proc_root}/{pid}/mountinfo")))
    record("run-alias", lambda: rp.check_run_alias(view))
    record("sockets-view", lambda: rp.enforce_sockets_in_view(view, rp.SOCKET_ROOTS, uid, gid))
    for name, fn in (extra or {}).items():
        record(name, fn)
    record("identity-after", lambda: same_process(identity, proc_root) and {"pid": pid})
    return results


def _cwd_is_root(pid, proc_root):
    """A stand-in must not start with a working directory inside a tree it should not reach (the runner workspace of the
    supervising step): a held directory reference needs no traversable ancestors."""
    try:
        cwd = os.readlink(f"{proc_root}/{pid}/cwd")
    except OSError as error:
        raise Refusal(f"cannot read the working directory of {pid}: {type(error).__name__}") from None
    if cwd != "/":
        raise Refusal(f"the stand-in's working directory is {cwd}, not /")
    return "/"


def _pid_ns_differs(host_identity, pid, proc_root):
    target = rp.read_namespace(pid, "pid", proc_root)
    if target == host_identity:
        raise Refusal("the stand-in shares the host PID namespace")
    return {"host": host_identity, "target": target}


def _user_ns_initial(host_identity, pid, proc_root):
    target = rp.read_namespace(pid, "user", proc_root)
    if target != host_identity:
        raise Refusal("the stand-in is not in the initial user namespace")
    return target


def _read_bytes(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(1 << 17)
    except OSError:
        return b"\xff"  # unreadable evidence: makes check_environ refuse, never pass


def verdict(results, expect="pass", expected_failures=(), require_ok=(), allowed=None, reasons=()):
    """`pass`: every check ok. `reject`: the case is a negative control. The named checks MUST fail; every check in
    `require_ok` (the process identity before and after) MUST be ok so that the rejection comes from a real inspection
    and not from a vanished or unreadable process; with `allowed` (a collection of names) NO check outside
    expected_failures plus allowed may fail; `reasons` is a sequence of (check, substring) pairs: the detail of that
    failed check must contain the substring, so an unrelated failure under the same check name does not count."""
    failed = sorted(name for name, r in results.items() if not r["ok"])
    if expect == "pass":
        return {"ok": not failed, "failed": failed}
    missing = [name for name in expected_failures if name not in failed]
    unsound = [name for name in require_ok if not results.get(name, {}).get("ok")]
    unexpected = sorted(set(failed) - set(expected_failures) - set(allowed)) if allowed is not None else []
    wrong_reason = [name for name, text in reasons if text not in str(results.get(name, {}).get("detail", ""))]
    return {"ok": bool(failed) and not missing and not unsound and not unexpected and not wrong_reason, "failed": failed,
            "missingExpectedFailures": missing, "unsoundInspection": unsound, "unexpectedFailures": unexpected,
            "wrongReason": wrong_reason}


# ---- cleanup (N-5) ---------------------------------------------------------------------------------------------


def run_cleanup(steps):
    """`steps` are (name, callable, needs). Each step runs even when an earlier one failed, unless it NEEDS a step that
    failed (destroying staging or the account while a process may remain is unsafe): that step is marked blocked, and
    blocking counts as failure. The overall verdict is the conjunction; nothing is swallowed."""
    outcomes, status = [], {}
    for name, fn, needs in steps:
        blocked = [n for n in needs if not status.get(n)]
        if blocked:
            outcomes.append({"step": name, "ok": False, "detail": f"blocked by failed {blocked}"})
            status[name] = False
            continue
        try:
            detail = fn()
            outcomes.append({"step": name, "ok": True, "detail": detail})
            status[name] = True
        except Exception as error:  # a failing step is recorded and does not stop the others
            outcomes.append({"step": name, "ok": False, "detail": f"{type(error).__name__}: {str(error)[:200]}"})
            status[name] = False
    return {"ok": all(o["ok"] for o in outcomes), "steps": outcomes}


def terminate_dedicated(uid, kill_group, list_uid_processes, kill, sleep=time.sleep, now=time.monotonic, timeout=10.0):
    """Kill the supervised group, then every process of the exclusive uid, until none is listed. Success is the OBSERVED
    empty list, not the absence of an error."""
    kill_group()
    if uid in (0,):
        raise Refusal("refusing to terminate processes of uid 0")
    return rp.cleanup_processes(lambda: list_uid_processes(uid), kill, sleep, now, timeout)["ok"] or _raise_remaining(list_uid_processes(uid))


def _raise_remaining(remaining):
    raise Refusal(f"processes of the dedicated uid remain: {remaining}")
