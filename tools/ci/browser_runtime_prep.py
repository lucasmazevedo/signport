#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Runtime-preparation checks for the future isolated browser campaign (plan P3, P3-Q10). PROPOSAL, NOT WIRED.

Nothing here starts a browser, loads an AppArmor profile, creates a user or enters a namespace. Every function
inspects values (a /proc tree, a stat result, command output) that the caller supplies, so the logic is testable
on any machine and the same code is used by the trusted supervisor on the Linux runner. Two roles are kept apart:

* the SUPERVISOR (root, outside the browser's write authority) reads /proc/<pid> of the supervised process from the
  outside and checks the staging tree; only its results are trusted evidence;
* the RUNTIME self-check (`preflight`, run as the dedicated user) is a claim made from inside the boundary. It is
  a fail-fast aid and is never evidence of isolation by itself.

Standard library only. No shell, no eval, and nothing read from the runtime is ever executed or sourced.
"""
import argparse
import errno
import json
import os
import re
import socket
import stat
import subprocess
import sys

STAGING_ROOT = "/opt/signport-run"
PROFILE_NAME = "signport-cft"
PLACEHOLDER = "@@CFT_ROOT@@"
NS_LINK = re.compile(r"^(net|pid|user|ipc|mnt|uts):\[([0-9]+)\]$")
ATTACH_PATH = re.compile(r"^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
IP_CANDIDATES = ("/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip")

# The runtime environment is an allow-list, not a deny-list: anything not named here is refused.
ALLOWED_ENVIRONMENT = ("HOME", "PATH", "TMPDIR", "SIGNPORT_EXEC_USER", "SIGNPORT_HOST_NETNS", "SIGNPORT_BROWSER_DIR", "SIGNPORT_BROWSER_PATH")
EXPECTED_PATH = "/usr/bin:/bin"
# Chromium arguments that would weaken the sandbox; none may appear on any supervised command line.
FORBIDDEN_ARGUMENTS = ("--no-sandbox", "--disable-namespace-sandbox", "--disable-seccomp-filter-sandbox", "--disable-gpu-sandbox", "--single-process", "--no-zygote")
# The only archive files that are not world-readable (owner-only) and the only staging transformation proposed for them.
OWNER_ONLY_FILES = ("chrome-linux64/deb.deps", "chrome-linux64/rpm.deps")

# Probe targets: literal addresses (no DNS). 168.63.129.16 is the Azure platform endpoint of hosted runners.
PROBE_TARGETS = (
    (4, "1.1.1.1", 443),
    (4, "8.8.8.8", 53),
    (4, "169.254.169.254", 80),
    (4, "168.63.129.16", 80),
    (4, "168.63.129.16", 32526),
    (6, "2606:4700:4700::1111", 443),
)


class Refusal(Exception):
    """A required property is not established. The caller must stop; nothing here retries or relaxes."""


# ---- namespaces (B-1) -------------------------------------------------------------------------------------------


def read_namespace(pid, kind="net", proc_root="/proc"):
    """The identity of a process namespace, or a refusal. An unreadable or malformed link is never a pass."""
    try:
        link = os.readlink(f"{proc_root}/{pid}/ns/{kind}")
    except OSError as error:
        raise Refusal(f"cannot read the {kind} namespace of {pid}: {errno.errorcode.get(error.errno, error.errno)}") from None
    match = NS_LINK.match(link)
    if not match or match.group(1) != kind:
        raise Refusal(f"the {kind} namespace identity of {pid} is malformed")
    return link


def check_namespace_isolated(host_identity, target_identity):
    """Both identities must be well formed and different; neither may be empty."""
    for label, value in (("host", host_identity), ("target", target_identity)):
        if not value or not NS_LINK.match(value):
            raise Refusal(f"the {label} network namespace identity is missing or malformed")
    if host_identity == target_identity:
        raise Refusal("the supervised process is in the host network namespace")
    return {"host": host_identity, "target": target_identity}


# ---- network topology (B-4) and probes (B-5) --------------------------------------------------------------------


def find_ip(exists=os.path.exists):
    for candidate in IP_CANDIDATES:
        if exists(candidate):
            return candidate
    raise Refusal("the ip tool is not available")


def run_command(argv, timeout=10):
    """(returncode, stdout). A missing tool or a timeout is a refusal, never an empty result."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": "/usr/bin:/bin"})
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as error:
        raise Refusal(f"command failed to run: {type(error).__name__}") from None
    return done.returncode, done.stdout


def inspect_network(run=run_command, ip="/usr/sbin/ip", net_dev="/proc/net/dev"):
    """Interfaces and routes of the CALLER's network namespace (the /proc/net view, not sysfs)."""
    rc, out = run([ip, "-o", "link", "show"])
    if rc != 0 or not out.strip():
        raise Refusal("interface inspection failed or returned nothing")
    names, lo_up = [], False
    for line in out.splitlines():
        match = re.match(r"^\d+:\s+([^:@\s]+)", line)
        if not match:
            raise Refusal("an interface line could not be parsed")
        names.append(match.group(1))
        if match.group(1) == "lo":
            lo_up = bool(re.search(r"<[^>]*\bUP\b[^>]*>", line))
    if names != ["lo"]:
        raise Refusal(f"interfaces other than lo exist: {names}")
    try:
        with open(net_dev, encoding="utf-8") as handle:
            proc_names = [l.split(":", 1)[0].strip() for l in handle.read().splitlines()[2:] if ":" in l]
    except OSError:
        raise Refusal("cannot read the per-namespace interface table") from None
    if proc_names != ["lo"]:
        raise Refusal(f"the per-namespace interface table lists {proc_names}")
    routes = {}
    for family in (4, 6):
        rc, out = run([ip, f"-{family}", "route", "show", "table", "all"])
        if rc != 0:
            raise Refusal(f"IPv{family} route inspection failed")
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        for line in lines:
            # The accepted inventory: local and loopback entries on lo, nothing with a gateway, default or other device.
            if line.startswith("default") or re.search(r"\bvia\b", line) or not re.search(r"\bdev lo\b", line):
                raise Refusal(f"unexpected IPv{family} route: {line[:80]}")
        routes[f"ipv{family}"] = lines
    return {"interfaces": names, "loopbackUp": lo_up, "routes": routes}


def classify_connect(connector, family, host, port, timeout=3):
    """What one connection attempt established: connected, refused, timeout, no-route or other:<errno>."""
    try:
        connector(family, host, port, timeout)
        return "connected"
    except socket.timeout:
        return "timeout"
    except TimeoutError:
        return "timeout"
    except OSError as error:
        if error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return "no-route"
        if error.errno == errno.ECONNREFUSED:
            return "refused"
        return f"other:{error.errno}"


def real_connector(family, host, port, timeout):
    sock = socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    finally:
        sock.close()


def probe_all(connector=real_connector, targets=PROBE_TARGETS):
    return {f"{h}:{p}": classify_connect(connector, f, h, p) for f, h, p in targets}


def check_probes_isolated(results):
    """Inside the namespace every attempt must fail for want of a route. A refusal or a timeout means a route exists."""
    bad = {k: v for k, v in results.items() if v != "no-route"}
    if bad:
        raise Refusal(f"probes that did not fail for lack of a route: {bad}")
    return results


def check_positive_control(results):
    """In the host namespace at least one IPv4 target must connect, otherwise a failure inside proves nothing."""
    connected4 = [k for k, v in results.items() if v == "connected" and ":" not in k.rsplit(":", 1)[0]]
    if not connected4:
        raise Refusal("the positive control (host namespace) reached no IPv4 target")
    ipv6 = [k for k, v in results.items() if v == "connected" and ":" in k.rsplit(":", 1)[0]]
    return {"connected": sorted(connected4), "ipv6": "reached" if ipv6 else "unavailable on this host; IPv6 isolation rests on the topology and route checks"}


def listeners(proc_net="/proc/net"):
    """Listening TCP sockets and bound UDP sockets visible in the caller's namespace."""
    found = []
    for name, wanted in (("tcp", "0A"), ("tcp6", "0A"), ("udp", None), ("udp6", None)):
        try:
            with open(f"{proc_net}/{name}", encoding="utf-8") as handle:
                rows = handle.read().splitlines()[1:]
        except OSError:
            raise Refusal(f"cannot read {name} table") from None
        for row in rows:
            fields = row.split()
            if len(fields) > 3 and (wanted is None or fields[3] == wanted):
                found.append(f"{name}:{fields[1]}")
    return found


# ---- descriptors (B-6) ------------------------------------------------------------------------------------------


def inventory_fds(pid, proc_root="/proc"):
    """The descriptors of ANOTHER process, read from outside, so the inspection adds no descriptor to the target."""
    base = f"{proc_root}/{pid}/fd"
    try:
        names = os.listdir(base)
        return {int(n): os.readlink(f"{base}/{n}") for n in names}
    except (OSError, ValueError) as error:
        raise Refusal(f"cannot read the descriptor inventory of {pid}: {type(error).__name__}") from None


def check_fds(inventory, allowed_standard=(r"^/dev/null$", r"^pipe:\[[0-9]+\]$")):
    """At the synchronization point only 0, 1 and 2 may exist, none of them a socket or an unexpected file."""
    for fd, target in sorted(inventory.items()):
        if fd > 2:
            raise Refusal(f"unexpected inherited descriptor {fd}")
        if target.startswith("socket:"):
            raise Refusal(f"descriptor {fd} is a socket")
        if not any(re.match(pattern, target) for pattern in allowed_standard):
            raise Refusal(f"descriptor {fd} has an unexpected target")
    return sorted(inventory)


# ---- credentials (B-7, B-8) -------------------------------------------------------------------------------------


def parse_status(text):
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields


def check_credentials(status_text, uid, gid, runner_uid, bounding="zero"):
    """The observed credentials of one process, compared with the intended ones. `bounding` is `zero` (dropped) or
    `record` (kept and reported): which one is compatible with the Chromium sandbox is an empirical question."""
    status = parse_status(status_text)
    try:
        uids = [int(x) for x in status["Uid"].split()]
        gids = [int(x) for x in status["Gid"].split()]
        groups = [int(x) for x in status.get("Groups", "").split()]
        caps = {name: int(status[name], 16) for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
        nnp, seccomp = int(status["NoNewPrivs"]), int(status["Seccomp"])
    except (KeyError, ValueError):
        raise Refusal("the process status is incomplete or malformed") from None
    if len(uids) != 4 or len(gids) != 4 or set(uids) != {uid} or set(gids) != {gid}:
        raise Refusal("real, effective, saved and filesystem ids are not all the dedicated ones")
    if uid in (0, runner_uid) or gid == 0:
        raise Refusal("the dedicated identity is root or the runner identity")
    if groups:
        raise Refusal("supplementary groups are present")
    for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        if caps[name] != 0:
            raise Refusal(f"{name} is not empty")
    if bounding == "zero" and caps["CapBnd"] != 0:
        raise Refusal("the capability bounding set was not dropped")
    if nnp != 1:
        raise Refusal("NoNewPrivs is not set")
    if seccomp != 0:
        raise Refusal("a seccomp filter is already active before the browser starts")
    return {"uid": uid, "gid": gid, "capBnd": f"{caps['CapBnd']:016x}", "noNewPrivs": nnp, "seccomp": seccomp}


def check_uid_map(text):
    if text.split() != ["0", "0", "4294967295"]:
        raise Refusal("the process is not in the initial user namespace")


def check_environ(raw, allowed=ALLOWED_ENVIRONMENT):
    """`raw` is the NUL-separated /proc/<pid>/environ. Keys are reported, values never."""
    if len(raw) > 1 << 16:
        raise Refusal("the environment is implausibly large")
    seen = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        key, separator, value = item.partition(b"=")
        try:
            name = key.decode("ascii")
        except UnicodeDecodeError:
            raise Refusal("an environment name is not ASCII") from None
        if not separator or name in seen:
            raise Refusal("a malformed or duplicate environment entry")
        seen[name] = value
    unexpected = sorted(set(seen) - set(allowed))
    if unexpected:
        raise Refusal(f"environment names outside the allow-list: {unexpected}")
    if "PATH" in seen and seen["PATH"].decode("utf-8", "replace") != EXPECTED_PATH:
        raise Refusal("PATH is not the fixed value")
    return sorted(seen)


def read_userns_policy(proc_root="/proc"):
    """The kernel settings that decide whether the AppArmor user-namespace exception is needed. Absent is recorded."""
    paths = {
        "apparmor_restrict_unprivileged_userns": "sys/kernel/apparmor_restrict_unprivileged_userns",
        "max_user_namespaces": "sys/user/max_user_namespaces",
        "unprivileged_userns_clone": "sys/kernel/unprivileged_userns_clone",
        "yama_ptrace_scope": "sys/kernel/yama/ptrace_scope",
    }
    policy = {}
    for name, rel in paths.items():
        try:
            with open(f"{proc_root}/{rel}", encoding="utf-8") as handle:
                policy[name] = handle.read().strip()
        except OSError:
            policy[name] = None
    policy["profileRequired"] = policy["apparmor_restrict_unprivileged_userns"] == "1"
    return policy


# ---- filesystem permissions, staging and sockets (B-11, B-9, B-15) ----------------------------------------------


def permission_allows(st, uid, gid, bit):
    """Whether (uid, gid) with NO supplementary groups holds `bit` (4 read, 2 write, 1 execute) on this stat."""
    if uid == 0:
        return True
    if st.st_uid == uid:
        return bool(st.st_mode & (bit << 6))
    if st.st_gid == gid:
        return bool(st.st_mode & (bit << 3))
    return bool(st.st_mode & bit)


def can_reach(path, uid, gid, bit, lstat=os.lstat):
    """Whether the identity can traverse every ancestor and hold `bit` on the final component (symlinks refused)."""
    parts = [p for p in path.split("/") if p]
    current = "/"
    for part in parts[:-1]:
        current = os.path.join(current, part)
        st = lstat(current)
        if stat.S_ISLNK(st.st_mode) or not permission_allows(st, uid, gid, 1):
            return False
    return permission_allows(lstat(path), uid, gid, bit)


def check_protected(specs, uid, gid, lstat=os.lstat):
    """`specs` is a list of (path, kind) with kind `no-traverse`, `no-write` or `no-read`. Absent paths are recorded."""
    report = {}
    for path, kind in specs:
        try:
            lstat(path)
        except FileNotFoundError:
            report[path] = "absent"
            continue
        except PermissionError:
            report[path] = "not inspectable by the supervisor"
            raise Refusal(f"cannot inspect {path}") from None
        bit = {"no-traverse": 1, "no-write": 2, "no-read": 4}[kind]
        try:
            reachable = can_reach(path, uid, gid, bit, lstat)
        except FileNotFoundError:
            reachable = False
        if reachable:
            raise Refusal(f"the dedicated identity can reach {path} ({kind})")
        report[path] = "protected"
    return report


def check_staging(root, owner_uid, uid, gid, lstat=os.lstat, walk=os.walk, getxattr=getattr(os, "getxattr", None), ancestors_from="/"):
    """The trusted staging tree: owned by the trusted owner at every level up to /, not writable by anyone else, no
    links, no setuid or setgid, no file capabilities, readable by the runtime identity, not writable by it."""
    if not ATTACH_PATH.match(root):
        raise Refusal("the staging root is not a plain absolute path")
    # Every ancestor from `ancestors_from` (the filesystem root in production) down to the tree must be trusted.
    parts = [p for p in root.split("/") if p]
    start = [p for p in ancestors_from.split("/") if p]
    if parts[: len(start)] != start:
        raise Refusal("the staging root is not below the ancestor floor")
    current = ancestors_from.rstrip("/") or "/"
    for part in parts[len(start):]:
        current = os.path.join(current, part)
        st = lstat(current)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise Refusal(f"{current} is a link or not a directory")
        if st.st_uid != owner_uid or st.st_mode & 0o022:
            raise Refusal(f"{current} is not owned by the trusted owner or is group or world writable")
    count = 0
    for directory, dirs, files in walk(root, followlinks=False):
        for name in dirs + files:
            path = os.path.join(directory, name)
            st = lstat(path)
            count += 1
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise Refusal(f"{path} is a link or special file")
            if st.st_uid != owner_uid or st.st_mode & 0o022:
                raise Refusal(f"{path} has the wrong owner or is group or world writable")
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                raise Refusal(f"{path} is setuid or setgid")
            if not permission_allows(st, uid, gid, 4) or permission_allows(st, uid, gid, 2):
                raise Refusal(f"{path} is not read-only readable for the runtime identity")
            if stat.S_ISREG(st.st_mode) and getxattr:
                try:
                    getxattr(path, "security.capability")
                    raise Refusal(f"{path} carries file capabilities")
                except OSError:
                    pass
    return {"entries": count}


def plan_staging_modes(files):
    """`files` maps relative path to mode. The proposed transformation is exactly 0600 -> 0644 on the two owner-only
    archive files, and only because the runner hashes the whole tree as the runtime user. Anything else that is not
    world readable is refused."""
    plan = []
    for path, mode in sorted(files.items()):
        mode &= 0o7777
        if mode & 0o7000:
            raise Refusal(f"{path}: setuid, setgid or sticky bit")
        if mode & 0o004:
            if mode not in (0o644, 0o755):
                raise Refusal(f"{path}: unexpected mode {oct(mode)}")
            continue
        if path in OWNER_ONLY_FILES and mode == 0o600:
            plan.append((path, 0o600, 0o644))
        else:
            raise Refusal(f"{path}: not world readable and not an approved owner-only file")
    return plan


def scan_sockets(roots, uid, gid, allow=(), lstat=os.lstat, walk=os.walk):
    """Filesystem sockets the dedicated identity could write. A network namespace does not hide them."""
    exposed = []
    for root in roots:
        for directory, dirs, files in walk(root, followlinks=False):
            for name in files + dirs:
                path = os.path.join(directory, name)
                try:
                    st = lstat(path)
                except OSError:
                    continue
                if stat.S_ISSOCK(st.st_mode) and path not in allow and can_reach(path, uid, gid, 2, lstat):
                    exposed.append(path)
    return sorted(exposed)


# ---- AppArmor profile generation (B-12) ------------------------------------------------------------------------


def validate_attach_path(path, staging_root=STAGING_ROOT, resolve=True):
    """A literal, canonical, absolute path under the trusted staging root; nothing a profile could parse as a rule."""
    if not isinstance(path, str) or len(path) > 240 or not ATTACH_PATH.match(path):
        raise Refusal("the attachment path has characters or a shape the profile does not accept")
    if any(part in (".", "..") for part in path.split("/")):
        raise Refusal("the attachment path is not canonical")
    if not path.startswith(staging_root.rstrip("/") + "/"):
        raise Refusal("the attachment path is outside the trusted staging root")
    if resolve and os.path.realpath(path) != path:
        raise Refusal("the attachment path is not the resolved path")
    return path


def render_profile(template, root, staging_root=STAGING_ROOT, resolve=True):
    """Literal substitution of the one placeholder, then an independent comparison with the exact expected rules."""
    validate_attach_path(root, staging_root, resolve)
    if template.count(PLACEHOLDER) != 1:
        raise Refusal("the template must contain the placeholder exactly once")
    rendered = template.replace(PLACEHOLDER, root)
    rules = [l.strip() for l in rendered.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    expected = [
        "abi <abi/4.0>,",
        "include <tunables/global>",
        f"profile {PROFILE_NAME} {root}/chrome-linux64/chrome flags=(unconfined) {{",
        "userns,",
        "}",
    ]
    if rules != expected:
        raise Refusal("the rendered profile is not exactly the reviewed rules")
    return rendered


# ---- supervision, cleanup and evidence (B-3, B-13, B-14) --------------------------------------------------------


def cleanup_processes(list_pids, kill, sleep, now, timeout=10.0):
    """Kill and confirm. The final answer is the observed state: processes still listed mean failure."""
    deadline = now() + timeout
    while True:
        pids = list_pids()
        if not pids:
            return {"ok": True, "remaining": []}
        for pid in pids:
            kill(pid)
        if now() >= deadline:
            return {"ok": False, "remaining": sorted(list_pids())}
        sleep(0.1)


def supervise(run, cleanup, collect):
    """Run, always clean up, and collect evidence only when no process of the boundary remains."""
    status = "completed"
    try:
        run()
    except BaseException as error:  # an interrupted run is a recorded failure, never a silent pass
        status = f"interrupted:{type(error).__name__}"
    result = cleanup()
    if not result["ok"]:
        raise Refusal(f"processes remain after cleanup: {result['remaining']}")
    report = collect()
    report["runStatus"] = status
    report["cleanup"] = result
    return report


def parse_untrusted_claims(path, max_bytes=1 << 20, max_depth=8):
    """Bounded parsing of a file written from inside the boundary. The result is data to be reported, never evaluated."""
    try:
        st = os.lstat(path)
    except OSError:
        raise Refusal("the claims file is missing") from None
    if not stat.S_ISREG(st.st_mode):
        raise Refusal("the claims file is not a regular file")
    if st.st_size > max_bytes:
        raise Refusal("the claims file is too large")
    with open(path, "rb") as handle:
        raw = handle.read(max_bytes + 1)

    def reject(_):
        raise ValueError("non-finite number")

    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=reject)
    except (ValueError, UnicodeDecodeError):
        raise Refusal("the claims file is not valid JSON") from None
    if not isinstance(value, dict):
        raise Refusal("the claims must be an object")

    def depth(node, level=0):
        if level > max_depth:
            raise Refusal("the claims are nested too deeply")
        if isinstance(node, dict):
            for child in node.values():
                depth(child, level + 1)
        elif isinstance(node, list):
            for child in node:
                depth(child, level + 1)

    depth(value)
    return value


def build_report(candidate, browser_identity, campaign, process, checks, claims):
    """The supervisor's report. Trusted results and runtime claims live in different sections; only `checks` decides."""
    if not re.match(r"^[0-9a-f]{40}$", candidate):
        raise Refusal("the candidate must be a full commit SHA")
    for key in ("archiveSha256", "treeDigest"):
        if not re.match(r"^[0-9a-f]{64}$", str(browser_identity.get(key, ""))):
            raise Refusal(f"the browser identity lacks a valid {key}")
    failed = sorted(name for name, result in checks.items() if not result.get("ok"))
    return {
        "schema": 1,
        "candidate": candidate,
        "campaign": campaign,
        "browserIdentity": {k: browser_identity[k] for k in ("archiveSha256", "treeDigest")},
        "process": process,
        "trusted": {"checks": checks, "failed": failed},
        "untrustedClaims": claims,
        "status": "failed" if failed or not checks else "passed",
    }


def assess_sandbox(processes, expected_profile=None, runtime_uid=None, expectations=None):
    """Observations of the Chromium process tree, collected from outside. Only definite properties decide; the rest
    are reported as observations until the maintainer approves expectations after the first authorized run."""
    definite, observations = [], []
    for proc in processes:
        for argument in proc.get("cmdline", []):
            if argument.split("=", 1)[0] in FORBIDDEN_ARGUMENTS:
                definite.append(f"{proc['pid']}: forbidden argument {argument.split('=', 1)[0]}")
        if runtime_uid is not None and proc.get("uid") != runtime_uid:
            definite.append(f"{proc['pid']}: not running as the dedicated user")
        if proc.get("noNewPrivs") != 1:
            definite.append(f"{proc['pid']}: NoNewPrivs is not set")
        kind = next((a.split("=", 1)[1] for a in proc.get("cmdline", []) if a.startswith("--type=")), "browser")
        if kind == "browser" and expected_profile and proc.get("apparmor") != expected_profile:
            definite.append(f"{proc['pid']}: AppArmor attachment is {proc.get('apparmor')!r}")
        observations.append({"pid": proc["pid"], "type": kind, "seccomp": proc.get("seccomp"), "namespaces": proc.get("namespaces", {}), "apparmor": proc.get("apparmor")})
    if not any(o["type"] == "renderer" for o in observations):
        definite.append("no renderer process was observed")
    verdict = "failed" if definite else ("observed-only" if expectations is None else "evaluated")
    if verdict == "evaluated":
        for proc in observations:
            wanted = expectations.get(proc["type"], {})
            for field, value in wanted.items():
                if proc.get(field) != value:
                    definite.append(f"{proc['pid']}: {field} is {proc.get(field)!r}, expected {value!r}")
        verdict = "failed" if definite else "passed"
    return {"verdict": verdict, "failures": definite, "observations": observations}


# ---- the runtime self-check (a claim from inside the boundary, never evidence) ---------------------------------


def preflight(environ=os.environ, proc_root="/proc"):
    """Fail-fast self-check as the dedicated user. The supervisor repeats every property from outside."""
    results = {}
    results["environment"] = check_environ(open(f"{proc_root}/self/environ", "rb").read())
    host = environ.get("SIGNPORT_HOST_NETNS", "")
    results["namespace"] = check_namespace_isolated(host, read_namespace("self", "net", proc_root))
    uid = int(open(f"{proc_root}/self/status", encoding="utf-8").read().split("Uid:")[1].split()[0])
    gid = int(open(f"{proc_root}/self/status", encoding="utf-8").read().split("Gid:")[1].split()[0])
    results["credentials"] = check_credentials(open(f"{proc_root}/self/status", encoding="utf-8").read(), uid, gid, runner_uid=-1, bounding="record")
    check_uid_map(open(f"{proc_root}/self/uid_map", encoding="utf-8").read())
    results["network"] = inspect_network(ip=find_ip())
    results["listeners"] = listeners(f"{proc_root}/net")
    if results["listeners"]:
        raise Refusal("listening sockets exist inside the namespace")
    results["probes"] = check_probes_isolated(probe_all())
    results["userns"] = read_userns_policy(proc_root)
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    render = sub.add_parser("render-profile")
    render.add_argument("--template", required=True)
    render.add_argument("--root", required=True)
    sub.add_parser("preflight")
    claims = sub.add_parser("check-claims")
    claims.add_argument("path")
    args = parser.parse_args(argv)
    try:
        if args.command == "render-profile":
            with open(args.template, encoding="utf-8") as handle:
                sys.stdout.write(render_profile(handle.read(), args.root))
        elif args.command == "preflight":
            print(json.dumps(preflight(), sort_keys=True))
        else:
            print(json.dumps(parse_untrusted_claims(args.path)))
    except Refusal as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
