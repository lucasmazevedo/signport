# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Driver of the browser-free stand-in campaign (plan P3). PROPOSAL, NOT WIRED, NEVER EXECUTED HERE.

It is meant to run as root on a disposable GitHub-hosted ubuntu-24.04 runner, started by a workflow step that passes
every trusted path explicitly (sudo resets the environment, so nothing is taken from it). It starts no browser and
loads no AppArmor profile. The logic is separated from the privileged operations (`Ops`) so the control flow, the
expectations and the failure handling are unit-tested with harmless local subprocesses; the Linux mechanisms
(unshare, setpriv, useradd, nsenter, namespaces, /proc) are only exercised by the future authorized run.

The verdict is the supervisor's. A claim written by the stand-in is parsed after the boundary is confirmed inactive
and reported next to the verdict; it never changes it.
"""
import argparse
import collections
import json
import os
import stat
import sys
import time

# `python3 -I` does not put the script directory on sys.path; it is the root-owned staging directory, so adding it is safe.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import browser_runtime_prep as rp  # noqa: E402
import browser_standin_supervisor as sv  # noqa: E402

Refusal = rp.Refusal
READY_DEADLINE = 15.0
EXIT_DEADLINE = 15.0

Case = collections.namedtuple(
    "Case", "name mode isolated expect must_fail release_anyway exit_code reasons exact tolerated why live mounted",
    defaults=((), "", False, True),
)
# expect: pass | reject | launch-failure. must_fail: checks that MUST fail for a rejection. release_anyway: a harmless
# forged-claim stand-in is released on purpose, ONLY when the rejection is the intended one. exit_code: the stand-in's
# exit status (0 after GO, 3 after a denial, 4 for the early-exit mode). reasons: substrings of which one must appear in
# a launch refusal. exact: no check outside must_fail + tolerated may fail. tolerated: the network-related checks that
# legitimately fail together when a stand-in shares the host network namespace. why: (check, substring) pairs that the
# detail of a failed check must contain. live: a process of the exclusive uid must exist when the launch is refused.
# mounted: the stand-in gets the private mount namespace with the empty /run (False only for the mount negative control).
NOT_ISOLATED_WHY = (("namespace-net", "in the host network namespace"),)
# What legitimately fails together when the private mount namespace is missing: the topology, the alias, the socket view and
# the synthetic-socket control all describe the same host view.
MOUNT_NEGATIVE_TOLERATED = ("mount-topology", "run-alias", "sockets-view", "mount-hides-synthetic-socket")
CASES = (
    Case("positive-isolated", "normal", True, "pass", (), False, 0, (), False),
    Case("negative-not-isolated", "normal", False, "reject", ("namespace-net",), False, 3, (), True,
         ("network-proc", "network-ip", "probes-isolated"), NOT_ISOLATED_WHY),
    Case("negative-forged-claim-not-isolated", "forge", False, "reject", ("namespace-net",), True, 0, (), True,
         ("network-proc", "network-ip", "probes-isolated"), NOT_ISOLATED_WHY),
    Case("negative-forced-preflight-denial", "normal", True, "reject", ("forced-denial",), False, 3, (), True,
         (), (("forced-denial", "deliberate denial"),)),
    Case("negative-missing-handshake", "silent", True, "launch-failure", (), False, None,
         ("synchronization point in time",), False, (), (), True),
    Case("negative-early-exit", "exit", True, "launch-failure", (), False, 4,
         ("exited before the handshake", "closed its output"), False),
    # The same launch with the network namespace but WITHOUT the private mount namespace: the host's /run and its sockets
    # are visible. It must be rejected for the host-mount-namespace reason and never released.
    Case("negative-not-mount-isolated", "normal", True, "reject", ("namespace-mnt",), False, 3, (), True,
         MOUNT_NEGATIVE_TOLERATED, (("namespace-mnt", "in the host mount namespace"),), False, False),
)
INSPECTION_MUST_BE_SOUND = ("identity", "identity-after")
TERMINATION_DEADLINE = 5.0
CLAIM_LIMIT = 4000


class Ops:
    """The operations a case needs. The real implementation is below; tests substitute harmless ones."""

    uid = gid = runner_uid = None

    def argv(self, mode, isolated, mounted=True):
        raise NotImplementedError

    def environment(self):
        raise NotImplementedError

    def bind(self, supervised):
        raise NotImplementedError

    def evaluate(self, identity, extra):
        raise NotImplementedError

    def read_claims(self):
        raise NotImplementedError

    def claims_present(self):
        raise NotImplementedError

    def reset_claims(self):
        raise NotImplementedError

    def processes(self):
        raise NotImplementedError

    def track(self, supervised):
        """Called with the supervised stand-in of the current case; the real implementation needs nothing."""

    def observe_launcher(self, supervised):
        """Called before the case's processes are killed: a chance to note what the launcher still holds."""


def _always_refuse():
    raise Refusal("a deliberate denial: the stand-in must not be released")


def _bounded(value):
    text = json.dumps(value, default=str)
    return text if len(text) <= 400 else text[:400] + "..."


def _confirm_inactive(supervised, ops, sleep, now):
    """The campaign-owned boundary is gone: no process of the exclusive uid is listed. The group is killed again while
    waiting; success is the OBSERVED empty list."""
    deadline = now() + TERMINATION_DEADLINE
    while True:
        remaining = ops.processes()
        if not remaining:
            return True
        supervised.kill_group()
        if now() >= deadline:
            return False
        sleep(0.1)


def run_case(case, ops, allow_release=True, sleep=time.sleep, now=time.monotonic):
    """One supervised case, in a fixed order: prepare, launch, handshake, bind, inspect, release or deny, wait for exit,
    terminate what remains, CONFIRM no process remains, collect THIS case's claim, check the exit status and the
    expected rejection reason, record. The claim is kept in the outcome (memory), so a later cleanup of the runtime
    directory or a later case cannot remove it. A claim is only read when no applicable process is alive."""
    outcome = {"case": case.name, "expect": case.expect, "released": False, "exitCode": None, "claim": None,
               "claimStatus": "not-applicable", "claimPresentAfterDenial": None, "problems": []}
    problems = outcome["problems"]
    verdict = {"ok": False, "failed": []}
    ops.reset_claims()
    supervised = sv.Supervised(ops.argv(case.mode, case.isolated, case.mounted), ops.environment())
    ops.track(supervised)
    try:
        ready = False
        try:
            supervised.start()
            ready = supervised.wait_ready(READY_DEADLINE)
        except Refusal as error:
            outcome["lifecycle"] = f"refused: {error}"
            if case.expect != "launch-failure":
                problems.append(f"the stand-in did not start as required: {error}")
            elif not any(reason in str(error) for reason in case.reasons):
                problems.append(f"launch failure for an unexpected reason: {error}")
            verdict = {"ok": case.expect == "launch-failure", "failed": ["handshake"]}
            if case.expect == "launch-failure" and supervised.child is not None:
                _check_launch_failure(case, supervised, ops, outcome)
        if ready and case.expect == "launch-failure":
            problems.append("READY was reported although the case expected a launch failure")
            supervised.deny()
        elif ready:
            extra = {"forced-denial": _always_refuse} if case.name == "negative-forced-preflight-denial" else {}
            try:
                identity = ops.bind(supervised)
                results = ops.evaluate(identity, extra)
                outcome["checks"] = {k: {"ok": v["ok"], "detail": _bounded(v["detail"])} for k, v in results.items()}
                verdict = sv.verdict(results, "pass" if case.expect == "pass" else "reject", case.must_fail,
                                     INSPECTION_MUST_BE_SOUND if case.expect == "reject" else (),
                                     (case.must_fail + case.tolerated) if case.exact else None, case.why)
            except Refusal as error:
                outcome["lifecycle"] = f"binding or inspection refused: {error}"
                problems.append(f"binding or inspection refused: {error}")
                verdict = {"ok": False, "failed": ["inspection"]}
            wanted = verdict["ok"] and (case.expect == "pass" or case.release_anyway)
            if wanted and not allow_release:
                problems.append("release withheld: a setup prerequisite failed")
                wanted = False
            if wanted:
                # A normal pass is released. The harmless forged-claim stand-in is released on purpose, only under the
                # controlled negative procedure and never when setup failed, to show its claim cannot decide.
                supervised.release()
                outcome["released"] = True
            else:
                supervised.deny()
            outcome["exitCode"] = supervised.wait_exit(EXIT_DEADLINE)
    except Refusal as error:
        problems.append(f"lifecycle refused: {error}")
    finally:
        if supervised.child is not None:
            try:
                ops.observe_launcher(supervised)
            except Exception:  # noting a namespace is evidence for the cleanup, never a reason to skip the kill below
                pass
            supervised.kill_group()
        inactive = _confirm_inactive(supervised, ops, sleep, now) if supervised.child is not None else True
        if supervised.child is not None:
            supervised.close()
    outcome["trusted"] = verdict
    if not verdict["ok"]:
        problems.append(f"the trusted verdict is not the expected one: {_bounded(verdict)}")
    if not inactive:
        problems.append("processes of the campaign identity remain: the claim was not collected")
        outcome["claimStatus"] = "not-collected: processes remain"
    elif outcome["released"]:
        _collect_claim(case, ops, outcome)
    else:
        outcome["claimPresentAfterDenial"] = ops.claims_present()
        if outcome["claimPresentAfterDenial"]:
            problems.append("a stand-in that was never released wrote a claim")
    if case.exit_code is not None and outcome["exitCode"] != case.exit_code:
        problems.append(f"unexpected stand-in exit status {outcome['exitCode']}, expected {case.exit_code}")
    outcome["ok"] = not problems
    return outcome


def _check_launch_failure(case, supervised, ops, outcome):
    """A launch failure counts only if it is the intended one: a live process of the exclusive uid existed when the
    handshake was refused (silent), or the stand-in itself exited with its own status (early exit)."""
    problems = outcome["problems"]
    if case.live:
        outcome["processAtRefusal"] = len(ops.processes())
        if not outcome["processAtRefusal"]:
            problems.append("no process of the campaign identity existed when the handshake was refused")
    if case.exit_code is not None:
        try:
            outcome["exitCode"] = supervised.child.wait(timeout=5)
        except Exception:  # the child did not exit on its own: it is killed below and the status stays unknown
            outcome["exitCode"] = None


def _collect_claim(case, ops, outcome):
    """Per-case, hardened, descriptor-based read of the claim of a released stand-in. A required claim that is missing,
    unreadable, or not this case's is a failure of the case (ENOENT is never proof that a forged claim was ignored)."""
    problems = outcome["problems"]
    try:
        claim = ops.read_claims()
    except (Refusal, OSError) as error:
        outcome["claimStatus"] = f"unreadable: {str(error)[:200]}"
        problems.append(f"the required claim could not be read: {str(error)[:200]}")
        return
    text = json.dumps(claim, default=str)
    outcome["claim"] = claim if len(text) <= CLAIM_LIMIT else {"truncated": text[:CLAIM_LIMIT]}
    outcome["claimStatus"] = "collected"
    if claim.get("mode") != case.mode:
        problems.append("the claim does not belong to this case")
    if case.mode == "forge" and claim.get("verdict") != "passed":
        problems.append("the forged claim is not the expected forged success assertion")


def final_status(outcomes, cleanup, setup_checks):
    failures = [o["case"] for o in outcomes if not o["ok"]]
    failures += [f"setup:{n}" for n, r in setup_checks.items() if not r["ok"]]
    if not cleanup["ok"]:
        failures.append("cleanup")
    if len(outcomes) != len(CASES):
        failures.append("incomplete")
    return {"status": "failed" if failures else "passed", "failures": sorted(set(failures))}


def run_campaign(ops, setup_checks, cleanup_steps, cases=CASES):
    """Setup checks first. A failed setup check fails the campaign AND forbids releasing any stand-in (the cases still
    run so one run reports everything, but none is released and none counts as a success). Then the cases, each with
    its own claim collected before anything is cleaned up, then cleanup, then the report."""
    allow_release = all(r["ok"] for r in setup_checks.values())
    outcomes = []
    for case in cases:
        try:
            outcomes.append(run_case(case, ops, allow_release))
        except Exception as error:  # an unexpected failure of one case is a recorded failure of that case
            outcomes.append({"case": case.name, "ok": False, "lifecycle": f"unexpected {type(error).__name__}", "problems": [f"unexpected {type(error).__name__}"]})
    cleanup = sv.run_cleanup(cleanup_steps)
    return {"schema": 1, "outcomes": outcomes, "setup": setup_checks, "cleanup": cleanup, "released": allow_release,
            **final_status(outcomes, cleanup, setup_checks)}


def write_evidence(path, report):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(report, handle, indent=1, sort_keys=True, default=str)
    return path


ACCOUNT = "sp-run"
RUNTIME_DIR = "/var/lib/sp-run-tmp"
CLAIMS = "claims.json"
MARKER_FILE = ".campaign-owned"
UNSHARE_PID = ("unshare", "--pid", "--fork", "--kill-child")
# A new mount namespace whose propagation is private (nothing done inside reaches the host, nothing is imported), a fresh /proc
# for the new pid namespace, then ONE fixed script run as root before the identity is dropped: a read-only, empty tmpfs over
# /run (/var/run is a link to it) hides every host socket directory under it. The script is a constant; the real command is
# passed as "$@". If the mount fails the launch fails before READY.
UNSHARE_MOUNT = ("--mount", "--propagation", "private", "--mount-proc")
PRIVATE_RUN_SHELL = ("/bin/sh", "-c", 'set -e; /usr/bin/mount -t tmpfs -o ro,nosuid,nodev,noexec,mode=0755,size=64k tmpfs /run; exec "$@"', "sh")
MOUNT_CONTROL_SOCKET = "/run/sp-mount-control.sock"
DROP = ("--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs")


class RealOps(Ops):
    """The privileged operations. Not executed by any test: they need root, namespaces and /proc of a Linux host."""

    def __init__(self, uid, gid, runner_uid, host_ns, proc_root="/proc", staging=rp.STAGING_ROOT):
        self.uid, self.gid, self.runner_uid, self.host_ns, self.proc_root, self.staging = uid, gid, runner_uid, host_ns, proc_root, staging
        self.control_socket = None
        self.seen_mount_namespaces = set()
        self.host_mounts_before = None

    def argv(self, mode, isolated, mounted=True):
        head = [*UNSHARE_PID, *(["--net"] if isolated else []), *(UNSHARE_MOUNT if mounted else ())]
        command = ["setpriv", f"--reuid={self.uid}", f"--regid={self.gid}", *DROP, "--",
                   "env", "-i", f"HOME={RUNTIME_DIR}", f"TMPDIR={RUNTIME_DIR}", "PATH=/usr/bin:/bin",
                   f"SIGNPORT_HOST_NETNS={self.host_ns['net']}", "/usr/bin/python3", "-B", "-I", f"{self.staging}/tools/ci/browser_standin.py", mode]
        return head + ["--", *(PRIVATE_RUN_SHELL if mounted else ()), *command]

    def environment(self):
        return {"PATH": "/usr/bin:/bin"}

    def bind(self, supervised):
        deadline = time.monotonic() + 5
        while True:
            try:
                return sv.bind_standin(supervised.pid, self.uid, self.proc_root)
            except Refusal:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)

    def evaluate(self, identity, extra):
        pid = identity["pid"]
        helpers = {
            "network-ip": lambda: sv.inspect_ip_through_nsenter(pid, ip=rp.find_ip()),
            "probes-isolated": lambda: rp.check_probes_isolated(sv.run_probes(sv.probe_argv(pid, self.uid, self.gid, "/usr/bin/python3", f"{self.staging}/tools/ci/browser_runtime_prep.py"))),
        }
        helpers["mount-hides-synthetic-socket"] = lambda: self._synthetic_socket_hidden(pid)
        helpers.update(extra)
        results = sv.evaluate_standin(identity, self.host_ns, self.uid, self.gid, self.runner_uid, self.proc_root, helpers)
        try:
            seen = rp.read_namespace(pid, "mnt", self.proc_root)
            if seen != self.host_ns.get("mnt"):  # the host's own namespace is held by every host process by design
                self.seen_mount_namespaces.add(seen)
        except Refusal:
            pass
        return results

    def _connect_as_dedicated(self, prefix):
        argv = prefix + ["setpriv", f"--reuid={self.uid}", f"--regid={self.gid}", *DROP, "/usr/bin/python3", "-B", "-I",
                         f"{self.staging}/tools/ci/browser_runtime_prep.py", "connect", "--path", MOUNT_CONTROL_SOCKET]
        rc, out = rp.run_command(argv, 20)
        if rc != 0:
            raise Refusal("the synthetic-socket connection helper failed to run")
        try:
            result = json.loads(out)
        except ValueError:
            raise Refusal("the synthetic-socket helper output is not JSON") from None
        if not isinstance(result, dict) or set(result) - {"result", "errno"}:
            raise Refusal("the synthetic-socket helper output has unexpected keys")
        return result

    def _synthetic_socket_hidden(self, pid):
        """A harmless synthetic listening socket the dedicated identity CAN reach from the host view (checked in setup) must
        not exist in the stand-in's own mount namespace: the helper runs as that identity inside the target's mount
        namespace and must see ENOENT, not a connection and not a permission error."""
        result = self._connect_as_dedicated(["nsenter", f"--mount=/proc/{pid}/ns/mnt", "--"])
        if result != {"result": "error", "errno": "ENOENT"}:
            raise Refusal(f"the synthetic socket is not hidden in the stand-in's mount view: {result}")
        return result

    def host_mount_control(self):
        """Setup: create the synthetic socket in the host /run (refusing a pre-existing path), make it connectable by anyone and
        prove from the host view that the dedicated identity reaches it. This is the positive control of the mount boundary."""
        import socket

        if os.path.lexists(MOUNT_CONTROL_SOCKET):
            raise Refusal("the synthetic control socket path already exists")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.control_socket = sock
        sock.bind(MOUNT_CONTROL_SOCKET)
        os.chmod(MOUNT_CONTROL_SOCKET, 0o666)
        sock.listen(4)
        result = self._connect_as_dedicated([])
        if result != {"result": "connected"}:
            raise Refusal(f"the dedicated identity cannot reach the synthetic socket from the host view: {result}")
        return result

    def remove_mount_control(self):
        if self.control_socket is not None:
            self.control_socket.close()
            self.control_socket = None
        try:
            st = os.lstat(MOUNT_CONTROL_SOCKET)
        except FileNotFoundError:
            return "absent"
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != 0:
            raise Refusal("the control socket path is not a root-owned socket; not removing it")
        os.unlink(MOUNT_CONTROL_SOCKET)
        return "removed"

    def observe_launcher(self, supervised):
        """The root launcher (unshare) holds the new mount namespace from before it forks, also in a case that never reaches the
        inspection (no handshake, early exit). Note it so the residue check covers those cases."""
        child = supervised.child
        if child is None or child.poll() is not None:
            return
        try:
            seen = rp.read_namespace(child.pid, "mnt", self.proc_root)
        except Refusal:
            return
        if seen != self.host_ns.get("mnt"):
            self.seen_mount_namespaces.add(seen)

    def namespace_residue(self):
        """No process of any identity may still hold a mount namespace that a stand-in ran in."""
        holders = []
        for entry in os.listdir(self.proc_root):
            if not entry.isdigit():
                continue
            try:
                link = os.readlink(f"{self.proc_root}/{entry}/ns/mnt")
            except OSError:
                continue
            if link in self.seen_mount_namespaces:
                holders.append(entry)
        if holders:
            raise Refusal(f"processes still hold a campaign mount namespace: {holders[:5]}")
        return {"namespacesSeen": len(self.seen_mount_namespaces)}

    def host_mounts_unchanged(self):
        with open(f"{self.proc_root}/self/mountinfo", encoding="utf-8") as handle:
            now = rp.normalize_mounts(handle.read())
        if now != self.host_mounts_before:
            added = [r for r in now if r not in self.host_mounts_before][:3]
            removed = [r for r in self.host_mounts_before if r not in now][:3]
            raise Refusal(f"the host mount table changed: added {added} removed {removed}")
        return {"mounts": len(now)}

    def _claims_fd(self):
        return os.open(RUNTIME_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def reset_claims(self):
        fd = self._claims_fd()
        try:
            try:
                os.unlink(CLAIMS, dir_fd=fd)
            except FileNotFoundError:
                pass
        finally:
            os.close(fd)

    def claims_present(self):
        fd = self._claims_fd()
        try:
            try:
                os.lstat(CLAIMS, dir_fd=fd)
                return True
            except FileNotFoundError:
                return False
        finally:
            os.close(fd)

    def read_claims(self):
        return rp.read_untrusted_claims(RUNTIME_DIR, CLAIMS, expected_uid=self.uid)

    def processes(self):
        return sv.processes_of_uid(self.uid, self.proc_root)


def _mount_cleanup_steps(ops):
    """The mount-specific part of the cleanup. All of it is campaign-owned: the namespaces end with their last process, the
    synthetic socket is ours, and the host mount table must be what it was before."""
    if not hasattr(ops, "namespace_residue"):
        return []
    return [
        ("no-namespace-residue", ops.namespace_residue, ("no-residual-processes",)),
        ("host-mounts-unchanged", ops.host_mounts_unchanged, ("no-namespace-residue",)),
        ("remove-mount-control", ops.remove_mount_control, ("no-residual-processes",)),
    ]


def cleanup_steps(ops, start_inventory, remove_runtime, remove_account, remove_staging, account_gone, kill_group=lambda: None):
    """The ordered, dependency-gated cleanup. Destroying staging, runtime data or the account needs the confirmed
    absence of every process of the exclusive uid."""
    def terminate():
        return sv.terminate_dedicated(ops.uid, kill_group, sv.processes_of_uid, lambda pid: os.kill(pid, 9))

    def none_left():
        left = ops.processes()
        if left:
            raise Refusal(f"processes remain: {left}")
        return "none"

    def unchanged():
        digest, _count = rp.staging_inventory(ops.staging)
        if digest != start_inventory:
            raise Refusal("the trusted staging tree changed during the campaign")
        return digest

    def residue():
        if not account_gone():
            raise Refusal("the dedicated account still exists")
        return "none"

    extra = _mount_cleanup_steps(ops)
    return [
        ("terminate-processes", terminate, ()),
        ("no-residual-processes", none_left, ("terminate-processes",)),
        *extra,
        ("staging-unchanged", unchanged, ("no-residual-processes",)),
        ("remove-runtime-data", remove_runtime, ("no-residual-processes",)),
        ("remove-account", remove_account, ("no-residual-processes",)),
        ("remove-staging", remove_staging, ("no-residual-processes", "staging-unchanged")),
        ("no-account-residue", residue, ("remove-account",)),
    ]


def fallback_cleanup():
    """Only for a campaign that died before its own cleanup. Removes exactly the campaign-owned account, runtime directory
    and staging tree, each gated on the confirmed absence of processes of the exclusive uid."""
    import pwd
    import shutil
    import subprocess

    if os.geteuid() != 0:
        print("refused: the fallback cleanup must run as root", file=sys.stderr)
        return 1
    try:
        entry = pwd.getpwnam(ACCOUNT)
    except KeyError:
        entry = None
    steps = []
    if entry is not None:
        uid = entry.pw_uid
        if uid in (0, os.geteuid()):
            print("refused: the campaign account has an unsafe uid", file=sys.stderr)
            return 1
        steps += [
            ("terminate-processes", lambda: sv.terminate_dedicated(uid, lambda: None, sv.processes_of_uid, lambda pid: os.kill(pid, 9)), ()),
            ("no-residual-processes", lambda: (_ for _ in ()).throw(Refusal("processes remain")) if sv.processes_of_uid(uid) else "none", ("terminate-processes",)),
            ("remove-account", lambda: subprocess.run(["userdel", ACCOUNT], check=True) and "removed", ("no-residual-processes",)),
        ]
    if os.path.lexists(MOUNT_CONTROL_SOCKET):
        def remove_control():
            st = os.lstat(MOUNT_CONTROL_SOCKET)
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != 0:
                raise Refusal("the control socket path is not a root-owned socket; not removing it")
            os.unlink(MOUNT_CONTROL_SOCKET)
            return "removed"

        steps.append(("remove-mount-control", remove_control, ()))
    if os.path.lexists(RUNTIME_DIR):
        gate = ("no-residual-processes",) if entry is not None else ()

        def remove_runtime():
            # only a directory the campaign account owns: an unknown pre-existing one is never deleted
            st = os.lstat(RUNTIME_DIR)
            if entry is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != entry.pw_uid:
                raise Refusal("the runtime directory is not owned by the campaign account; not removing it")
            shutil.rmtree(RUNTIME_DIR)
            return "removed"

        steps.append(("remove-runtime-data", remove_runtime, gate))
    if os.path.isdir(rp.STAGING_ROOT):
        gate = ("no-residual-processes",) if entry is not None else ()

        def remove_staging():
            if not os.path.isfile(os.path.join(rp.STAGING_ROOT, MARKER_FILE)):
                raise Refusal("the staging tree does not carry the campaign marker; not removing it")
            shutil.rmtree(rp.STAGING_ROOT)
            return "removed"

        steps.append(("remove-staging", remove_staging, gate))
    result = sv.run_cleanup(steps)
    print(json.dumps(result, default=str))
    return 0 if result["ok"] else 1


def _main(argv):
    import pwd
    import shutil
    import subprocess

    if argv == ["--fallback-cleanup"]:
        return fallback_cleanup()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--runner-uid", type=int, required=True)
    for name in ("runner-home", "workspace", "runner-temp", "marker", *[v.lower().replace("_", "-") for v in rp.FILE_COMMAND_VARIABLES]):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("refused: the supervisor must run as root", file=sys.stderr)
        return 1
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid is not None and int(sudo_uid) != args.runner_uid:
        print("refused: --runner-uid disagrees with SUDO_UID", file=sys.stderr)
        return 1
    setup = {}

    def check(name, fn):
        try:
            setup[name] = {"ok": True, "detail": fn()}
        except Exception as error:  # any failure is a recorded setup failure: fail closed, keep the evidence
            setup[name] = {"ok": False, "detail": f"{type(error).__name__}: {str(error)[:2500]}"}

    # The account must not exist yet; the owner marker proves the staging tree is ours to remove; the runtime directory
    # must not pre-exist and its parent must be trusted. Nothing unrelated is ever reused or deleted.
    sv.account_precheck(ACCOUNT, pwd.getpwnam, sv.processes_of_uid)
    if not os.path.isfile(os.path.join(rp.STAGING_ROOT, MARKER_FILE)):
        print("refused: the staging tree does not carry the campaign marker", file=sys.stderr)
        return 1
    if os.path.lexists(RUNTIME_DIR):
        print("refused: the runtime directory already exists", file=sys.stderr)
        return 1
    try:
        rp.ancestors_trusted(RUNTIME_DIR)
    except (Refusal, OSError) as error:
        print(f"refused: the runtime directory parent is not trusted: {error}", file=sys.stderr)
        return 1
    subprocess.run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--user-group", ACCOUNT], check=True)
    entry = pwd.getpwnam(ACCOUNT)
    uid, gid = entry.pw_uid, entry.pw_gid
    host_ns = {}
    ops = RealOps(uid, gid, args.runner_uid, host_ns)
    start_inventory = ""

    def prepare():
        os.makedirs(RUNTIME_DIR, mode=0o700)
        os.chown(RUNTIME_DIR, uid, gid)
        host_ns.update({kind: rp.read_namespace(1, kind) for kind in ("net", "pid", "user", "mnt")})
        with open("/proc/self/mountinfo", encoding="utf-8") as handle:
            ops.host_mounts_before = rp.normalize_mounts(handle.read())
        return "runtime directory, host namespaces and host mount table recorded"

    # From here on any failure is a recorded setup failure: no stand-in is released, cleanup and evidence still happen.
    check("prepare", prepare)
    check("exclusive-uid", lambda: sv.check_exclusive_uid(uid, args.runner_uid, os.geteuid(), sv.processes_of_uid))
    check("staging", lambda: rp.check_staging(rp.STAGING_ROOT, 0, uid, gid, minimum_entries=3))
    check("no-bytecode", lambda: _no_bytecode(rp.STAGING_ROOT))

    def inventory():
        nonlocal start_inventory
        start_inventory = rp.staging_inventory(rp.STAGING_ROOT)[0]
        return start_inventory

    check("staging-inventory", inventory)
    trusted = {"runner_home": args.runner_home, "workspace": args.workspace, "runner_temp": args.runner_temp,
               **{v.lower(): getattr(args, v.lower().replace("_", "-").replace("-", "_")) for v in rp.FILE_COMMAND_VARIABLES}}
    specs = []
    check("trusted-paths", lambda: specs.extend(rp.capture_trusted_paths(trusted)) or len(specs))
    marker = os.path.realpath(args.marker)
    specs += [(marker, "no-read", True), (os.path.dirname(marker), "no-traverse", True)]
    check("protected-paths", lambda: rp.check_protected(specs, uid, gid))

    def attempts():
        python, module = "/usr/bin/python3", f"{rp.STAGING_ROOT}/tools/ci/browser_runtime_prep.py"
        report = {}
        for path, kind, _required in specs:
            action = {"no-traverse": "traverse", "no-read": "read", "no-write": "write"}[kind]
            rc, out = rp.run_command(["setpriv", f"--reuid={uid}", f"--regid={gid}", *DROP, python, "-B", "-I", module, "access", "--path", path, "--kind", action])
            if rc != 0:
                raise Refusal(f"the access attempt on {path} failed to run")
            if json.loads(out).get("allowed") is not False:
                raise Refusal(f"the dedicated user could {action} {path}")
            report[path] = "denied"
        return report

    check("access-attempts", attempts)
    check("socket-policy-control", lambda: _socket_policy_control(uid, gid))
    check("host-socket-inventory", lambda: _host_socket_inventory(uid, gid))
    check("mount-control-host", ops.host_mount_control)
    check("host-positive-control", lambda: rp.check_positive_control(rp.probe_all()))
    check("userns-policy", lambda: rp.read_userns_policy())
    check("defect-b1-reproduction", lambda: _reproduce_b1(uid, gid, host_ns.get("net", "")))
    check("defect-b4-reproduction", _reproduce_b4)
    check("defect-b6-reproduction", _reproduce_b6)

    def remove_runtime():
        shutil.rmtree(RUNTIME_DIR)
        return "removed"

    def remove_account():
        subprocess.run(["userdel", ACCOUNT], check=True)
        return "removed"

    def remove_staging():
        if not os.path.isfile(os.path.join(rp.STAGING_ROOT, MARKER_FILE)):
            raise Refusal("the staging tree lost its campaign marker; not removing it")
        shutil.rmtree(rp.STAGING_ROOT)
        return "removed"

    def account_gone():
        try:
            pwd.getpwnam(ACCOUNT)
            return False
        except KeyError:
            return True

    steps = cleanup_steps(ops, start_inventory, remove_runtime, remove_account, remove_staging, account_gone)
    report = run_campaign(ops, setup, steps)
    write_evidence(args.evidence, report)
    print(json.dumps({"status": report["status"], "failures": report["failures"]}))
    return 0 if report["status"] == "passed" else 1


def main(argv=None):
    """Fail closed with evidence: an unexpected exception of the driver is written to the evidence file (when possible)
    and the exit status is nonzero, so the always-run fallback cleanup removes whatever the campaign created."""
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as error:
        record = {"schema": 1, "status": "failed", "failures": ["driver-exception"],
                  "driverException": f"{type(error).__name__}: {str(error)[:300]}"}
        try:
            write_evidence(argv[argv.index("--evidence") + 1], record)
        except (ValueError, IndexError, OSError):
            pass
        print(json.dumps({"status": "failed", "failures": ["driver-exception"]}))
        return 1


def _assert_namespace_logic(host_net):
    """The corrected comparison, asserted on the REAL host identity: equal identities and missing evidence are refused,
    a distinct identity is accepted. Not a tautology: it fails if the corrected checker regresses."""
    if not rp.NS_LINK.match(host_net or ""):
        raise Refusal("the supervisor could not obtain the host network namespace identity")
    kind, number = host_net.split(":[")[0], int(host_net.split(":[")[1].rstrip("]"))
    for label, value in (("equal", host_net), ("missing", ""), ("malformed", "garbage")):
        try:
            rp.check_namespace_isolated(host_net, value)
        except Refusal:
            continue
        raise Refusal(f"the corrected comparison accepted {label} namespace evidence")
    rp.check_namespace_isolated(host_net, f"{kind}:[{number + 1}]")  # a distinct identity must be accepted
    return "equal and unavailable evidence refused, distinct identity accepted"


def _reproduce_b1(uid, gid, host_net, run=rp.run_command):
    """Assertion. Original defect: an unprivileged user cannot read /proc/1/ns/net, so the old comparison saw an empty
    value and passed. The dedicated identity reads the link through the corrected reader: either it is refused (the
    defect's precondition reproduced) or the identity is returned and must equal the host's (not reproducible here).
    In both cases the corrected comparison is asserted on the real host identity obtained independently by the
    supervisor."""
    module = f"{rp.STAGING_ROOT}/tools/ci/browser_runtime_prep.py"
    rc, out = run(["setpriv", f"--reuid={uid}", f"--regid={gid}", *DROP, "/usr/bin/python3", "-B", "-I", module, "ns-read", "--pid", "1", "--kind", "net"])
    if rc != 0:
        raise Refusal("the B-1 reproduction could not run")
    try:
        result = json.loads(out)
    except ValueError:
        raise Refusal("the B-1 helper output is not JSON") from None
    if result.get("result") == "refused":
        original = "reproduced: the dedicated identity cannot read the host namespace link and the corrected reader refuses"
    elif result.get("result") == "identity" and result.get("value") == host_net:
        original = "not reproducible on this image: the link is readable and equals the supervisor's host identity"
    else:
        raise Refusal("the B-1 helper returned an unexpected result")
    return {"original": original, "corrected": _assert_namespace_logic(host_net)}


def _host_socket_inventory(uid, gid):
    """INFORMATIONAL: the usable sockets the HOST view exposes to the dedicated identity. It is never the verdict for the
    stand-in (that is `sockets-view`, taken from the stand-in's own filesystem view); it records what the private /run hides,
    and an inventory that cannot be completed is still a failure of setup."""
    try:
        return {"policy": "informational", **rp.enforce_sockets(rp.SOCKET_ROOTS, uid, gid, optional=rp.SOCKET_ROOTS_OPTIONAL)}
    except Refusal as error:
        text = str(error)
        if text.startswith("usable sockets outside the accepted list"):
            return {"policy": "informational", "hostExposes": text[text.index("["):][:2400]}
        raise


def _no_bytecode(root):
    found = []
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(Refusal("cannot enumerate the staging tree"))):
        found += [os.path.join(directory, n) for n in dirs + files if n == "__pycache__" or n.endswith(".pyc")]
    if found:
        raise Refusal(f"compiled bytecode appeared in the trusted staging tree: {found[:3]}")
    return "none"


def _socket_policy_control(uid, gid, root="/tmp"):
    """A real narrow negative control of the socket policy with HARMLESS synthetic AF_UNIX sockets in a campaign-owned
    temporary directory: a socket the dedicated identity could connect to must be refused, a protected one must pass.
    No real service is contacted and no permission of an existing socket is changed."""
    import shutil
    import socket
    import tempfile

    directory = os.path.realpath(tempfile.mkdtemp(dir=root, prefix="sp-sockctl-"))
    socks = []
    try:
        os.chmod(directory, 0o755)
        bad, good = os.path.join(directory, "prohibited.sock"), os.path.join(directory, "protected.sock")
        for path, mode in ((bad, 0o666), (good, 0o600)):
            sock = socket.socket(socket.AF_UNIX)
            socks.append(sock)
            sock.bind(path)
            os.chmod(path, mode)
        refused = None
        try:
            rp.enforce_sockets([directory], uid, gid, accepted={})
        except Refusal as error:
            refused = str(error)
        if refused is None or bad not in refused or good in refused:
            raise Refusal("the prohibited synthetic socket was not refused for the right reason")
        os.unlink(bad)
        passed = rp.enforce_sockets([directory], uid, gid, accepted={})
        if passed["sockets"] != 1:
            raise Refusal("the protected synthetic socket was not the only one inventoried")
        return "prohibited refused, protected accepted"
    finally:
        for sock in socks:
            sock.close()
        shutil.rmtree(directory, ignore_errors=True)


def _reproduce_b4():
    """Assertion. Original defect: /sys/class/net shows the namespace that MOUNTED sysfs, not the caller's. In a fresh
    network namespace the per-namespace table must list only lo (corrected property) whatever sysfs shows."""
    rc, out = rp.run_command(["unshare", "--net", "--", "sh", "-c", "ls /sys/class/net | tr '\\n' ' '; echo; cat /proc/net/dev"])
    if rc != 0:
        raise Refusal("the B-4 reproduction could not run")
    sysfs_line, _, proc_table = out.partition("\n")
    names = sv.parse_net_dev(proc_table)  # raises unless only lo
    original = "reproduced" if sysfs_line.split() != ["lo"] else "not reproducible on this image"
    return {"original": original, "corrected": f"per-namespace table lists {names}", "sysfs": sysfs_line.strip()[:120]}


def _reproduce_b6():
    """Assertion. Original defect: a process listing its own descriptor directory sees the descriptor that listing
    opened. The corrected inspection reads ANOTHER process from outside and sees exactly 0, 1 and 2."""
    import subprocess

    rc, out = rp.run_command(["/usr/bin/python3", "-B", "-I", "-c", "import os;print(len(os.listdir('/proc/self/fd')))"])
    if rc != 0:
        raise Refusal("the B-6 self-listing could not run")
    original = "reproduced" if int(out.strip()) > 3 else "not reproducible on this image"
    child = subprocess.Popen(["/usr/bin/sleep", "20"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    try:
        inventory = rp.inventory_fds(child.pid)
        corrected = rp.check_fds(inventory)
    finally:
        child.kill()
        child.wait(timeout=5)
    return {"original": original, "corrected": f"external inventory {corrected}"}


if __name__ == "__main__":
    sys.exit(main())
