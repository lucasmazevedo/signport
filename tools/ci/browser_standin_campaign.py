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
import json
import os
import sys
import time

# `python3 -I` does not put the script directory on sys.path; it is the root-owned staging directory, so adding it is safe.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import browser_runtime_prep as rp  # noqa: E402
import browser_standin_supervisor as sv  # noqa: E402

Refusal = rp.Refusal
READY_DEADLINE = 15.0
EXIT_DEADLINE = 15.0

# name, stand-in mode, isolated, expectation, checks that MUST fail for a rejection, release even if rejected
CASES = (
    ("positive-isolated", "normal", True, "pass", (), False),
    ("negative-not-isolated", "normal", False, "reject", ("namespace-net",), False),
    ("negative-forged-claim-not-isolated", "forge", False, "reject", ("namespace-net",), True),
    ("negative-forced-preflight-denial", "normal", True, "reject", ("forced-denial",), False),
    ("negative-missing-handshake", "silent", True, "launch-failure", (), False),
    ("negative-early-exit", "exit", True, "launch-failure", (), False),
)


class Ops:
    """The operations a case needs. The real implementation is below; tests substitute harmless ones."""

    uid = gid = runner_uid = None

    def argv(self, mode, isolated):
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


def run_case(case, ops, sleep=time.sleep):
    """One supervised case. Returns an outcome with the trusted verdict, the lifecycle facts and the untrusted claim."""
    name, mode, isolated, expect, must_fail, release_anyway = case
    outcome = {"case": name, "expect": expect, "released": False, "claim": None, "claimPresentAfterDenial": None}
    ops.reset_claims()
    supervised = sv.Supervised(ops.argv(mode, isolated), ops.environment())
    verdict = {"ok": False, "failed": []}
    try:
        try:
            supervised.start()
            supervised.wait_ready(READY_DEADLINE)
        except Refusal as error:
            outcome["lifecycle"] = f"refused: {error}"
            verdict = {"ok": expect == "launch-failure", "failed": ["handshake"]}
            return _finish(outcome, verdict, supervised, ops, expect, None)
        if expect == "launch-failure":
            outcome["lifecycle"] = "READY was reported although the case expected a launch failure"
            supervised.deny()
            return _finish(outcome, {"ok": False, "failed": []}, supervised, ops, expect, None)
        extra = {"forced-denial": _always_refuse} if name == "negative-forced-preflight-denial" else {}
        try:
            identity = ops.bind(supervised)
            results = ops.evaluate(identity, extra)
            verdict = sv.verdict(results, "pass" if expect == "pass" else "reject", must_fail)
            outcome["checks"] = {k: {"ok": v["ok"], "detail": _bounded(v["detail"])} for k, v in results.items()}
        except Refusal as error:
            outcome["lifecycle"] = f"binding or inspection refused: {error}"
            verdict = {"ok": False, "failed": ["inspection"]}
            supervised.deny()
            return _finish(outcome, verdict, supervised, ops, expect, None)
        if (verdict["ok"] and expect == "pass") or release_anyway:
            # A normal pass is released. A harmless forged-claim stand-in is released on purpose, to prove its claim
            # cannot change the trusted verdict; it is the stand-in's own code, with no authority.
            supervised.release()
            outcome["released"] = True
            supervised.wait_exit(EXIT_DEADLINE)
        else:
            supervised.deny()
            supervised.wait_exit(EXIT_DEADLINE)
        return _finish(outcome, verdict, supervised, ops, expect, name)
    except Refusal as error:
        outcome["lifecycle"] = f"refused: {error}"
        return _finish(outcome, {"ok": False, "failed": ["lifecycle"]}, supervised, ops, expect, None)
    finally:
        if supervised.child is not None:
            supervised.kill_group()
            supervised.close()


def _always_refuse():
    raise Refusal("a deliberate denial: the stand-in must not be released")


def _bounded(value):
    text = json.dumps(value, default=str)
    return text if len(text) <= 400 else text[:400] + "..."


def _finish(outcome, verdict, supervised, ops, expect, name):
    """Case bookkeeping after the stand-in exited or was refused. The claim is read only after the process boundary is
    confirmed inactive by the caller's cleanup; here the stand-in has exited or been killed."""
    supervised.kill_group()
    outcome["trusted"] = verdict
    outcome["claimPresentAfterDenial"] = ops.claims_present() if not outcome["released"] else None
    ok = verdict["ok"]
    if not outcome["released"] and expect != "launch-failure" and outcome["claimPresentAfterDenial"]:
        ok = False  # a denied stand-in ran its body anyway
        outcome["lifecycle"] = "a denied stand-in wrote a claim: it was released or ran without the release"
    outcome["ok"] = bool(ok)
    return outcome


def collect_claims(outcome, ops):
    """Only after the case's boundary is gone. A refused claim read is recorded, not fatal and not trusted."""
    if outcome.get("released"):
        try:
            outcome["claim"] = ops.read_claims()
        except Refusal as error:
            outcome["claim"] = {"unreadable": str(error)[:200]}
    return outcome


def final_status(outcomes, cleanup, setup_checks):
    failures = [o["case"] for o in outcomes if not o["ok"]]
    failures += [f"setup:{n}" for n, r in setup_checks.items() if not r["ok"]]
    if not cleanup["ok"]:
        failures.append("cleanup")
    if len(outcomes) != len(CASES):
        failures.append("incomplete")
    return {"status": "failed" if failures else "passed", "failures": sorted(set(failures))}


def run_campaign(ops, setup_checks, cleanup_steps, cases=CASES):
    """Setup checks first (a failing setup check fails the campaign but the cases still run, so one run reports all),
    then the cases, then cleanup, then the claims, then the report."""
    outcomes = []
    for case in cases:
        try:
            outcomes.append(run_case(case, ops))
        except Exception as error:  # an unexpected failure of one case is a recorded failure of that case
            outcomes.append({"case": case[0], "ok": False, "lifecycle": f"unexpected {type(error).__name__}"})
    cleanup = sv.run_cleanup(cleanup_steps)
    if cleanup["ok"]:
        for outcome in outcomes:
            collect_claims(outcome, ops)
    return {"schema": 1, "outcomes": outcomes, "setup": setup_checks, "cleanup": cleanup, **final_status(outcomes, cleanup, setup_checks)}


def write_evidence(path, report):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(report, handle, indent=1, sort_keys=True, default=str)
    return path


ACCOUNT = "sp-run"
RUNTIME_DIR = "/var/lib/sp-run-tmp"
CLAIMS = "claims.json"
MARKER_FILE = ".campaign-owned"
UNSHARE = ("unshare", "--pid", "--fork", "--kill-child", "--mount-proc")
DROP = ("--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs")


class RealOps(Ops):
    """The privileged operations. Not executed by any test: they need root, namespaces and /proc of a Linux host."""

    def __init__(self, uid, gid, runner_uid, host_ns, proc_root="/proc", staging=rp.STAGING_ROOT):
        self.uid, self.gid, self.runner_uid, self.host_ns, self.proc_root, self.staging = uid, gid, runner_uid, host_ns, proc_root, staging

    def argv(self, mode, isolated):
        head = ["unshare", *(["--net"] if isolated else []), *UNSHARE[1:]]
        return head + ["--", "setpriv", f"--reuid={self.uid}", f"--regid={self.gid}", *DROP, "--",
                       "env", "-i", f"HOME={RUNTIME_DIR}", f"TMPDIR={RUNTIME_DIR}", "PATH=/usr/bin:/bin",
                       f"SIGNPORT_HOST_NETNS={self.host_ns['net']}", "/usr/bin/python3", "-I", f"{self.staging}/tools/ci/browser_standin.py", mode]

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
        helpers.update(extra)
        return sv.evaluate_standin(identity, self.host_ns, self.uid, self.gid, self.runner_uid, self.proc_root, helpers)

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

    return [
        ("terminate-processes", terminate, ()),
        ("no-residual-processes", none_left, ("terminate-processes",)),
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
    if os.path.isdir(RUNTIME_DIR):
        gate = ("no-residual-processes",) if entry is not None else ()
        steps.append(("remove-runtime-data", lambda: shutil.rmtree(RUNTIME_DIR) or "removed", gate))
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


def main(argv=None):
    import pwd
    import shutil
    import subprocess

    if argv is None:
        argv = sys.argv[1:]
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
        except (Refusal, OSError, subprocess.SubprocessError) as error:
            setup[name] = {"ok": False, "detail": str(error)[:300]}

    # The account must not exist yet; the owner marker proves the staging tree is ours to remove.
    sv.account_precheck(ACCOUNT, pwd.getpwnam, sv.processes_of_uid)
    if not os.path.isfile(os.path.join(rp.STAGING_ROOT, MARKER_FILE)):
        print("refused: the staging tree does not carry the campaign marker", file=sys.stderr)
        return 1
    subprocess.run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--user-group", ACCOUNT], check=True)
    entry = pwd.getpwnam(ACCOUNT)
    uid, gid = entry.pw_uid, entry.pw_gid
    os.makedirs(RUNTIME_DIR, mode=0o700)
    os.chown(RUNTIME_DIR, uid, gid)
    host_ns = {kind: rp.read_namespace(1, kind) for kind in ("net", "pid", "user")}
    ops = RealOps(uid, gid, args.runner_uid, host_ns)
    check("exclusive-uid", lambda: sv.check_exclusive_uid(uid, args.runner_uid, os.geteuid(), sv.processes_of_uid))
    check("staging", lambda: rp.check_staging(rp.STAGING_ROOT, 0, uid, gid, minimum_entries=3))
    start_inventory = rp.staging_inventory(rp.STAGING_ROOT)[0]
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
            rc, out = rp.run_command(["setpriv", f"--reuid={uid}", f"--regid={gid}", *DROP, python, "-I", module, "access", "--path", path, "--kind", action])
            if rc != 0:
                raise Refusal(f"the access attempt on {path} failed to run")
            if json.loads(out).get("allowed") is not False:
                raise Refusal(f"the dedicated user could {action} {path}")
            report[path] = "denied"
        return report

    check("access-attempts", attempts)
    check("sockets", lambda: rp.enforce_sockets(rp.SOCKET_ROOTS, uid, gid))
    check("host-positive-control", lambda: rp.check_positive_control(rp.probe_all()))
    check("userns-policy", lambda: rp.read_userns_policy())
    check("defect-b1-reproduction", lambda: _reproduce_b1(uid, gid))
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


def _reproduce_b1(uid, gid):
    """Assertion, not a printout. Original defect: an unprivileged user cannot read /proc/1/ns/net, so the old comparison
    saw an empty value and passed. The corrected reader must REFUSE for that identity."""
    rc, out = rp.run_command(["setpriv", f"--reuid={uid}", f"--regid={gid}", *DROP, "/usr/bin/python3", "-I", "-c",
                              "import os;\ntry:\n print('readable:'+os.readlink('/proc/1/ns/net'))\nexcept OSError as e:\n print('unreadable')"])
    if rc != 0:
        raise Refusal("the B-1 reproduction could not run")
    original = "reproduced" if out.strip() == "unreadable" else "not reproducible on this image"
    # corrected behaviour: the same read through read_namespace must be refused for that identity (simulated by a missing link)
    try:
        rp.read_namespace("999999999", "net")
    except Refusal:
        return {"original": original, "corrected": "unreadable or missing link is refused"}
    raise Refusal("the corrected reader accepted a missing namespace link")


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

    rc, out = rp.run_command(["/usr/bin/python3", "-I", "-c", "import os;print(len(os.listdir('/proc/self/fd')))"])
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
