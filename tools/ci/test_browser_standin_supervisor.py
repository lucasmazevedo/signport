# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Behavioural controls for the stand-in supervisor and the campaign control flow.

What runs here: harmless LOCAL subprocesses (python scripts that follow the READY/GO protocol), real pipes, process
groups and signals, and fake /proc trees written to a temporary directory. What does NOT run here, and is therefore
not validated by these tests: unshare, setpriv, nsenter, useradd, real namespaces, the real /proc of a Linux host,
AppArmor. They are exercised only by the future authorized campaign."""
import errno
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import browser_runtime_prep as rp  # noqa: E402
import browser_standin_campaign as camp  # noqa: E402
import browser_standin_supervisor as sv  # noqa: E402

STANDIN = os.path.join(HERE, "browser_standin.py")
PY = sys.executable


def standin(mode, tmp):
    return [PY, "-I", STANDIN, mode], {"TMPDIR": tmp, "PATH": "/usr/bin:/bin"}


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.tmp]))

    def start(self, mode, **kw):
        argv, env = standin(mode, self.tmp)
        supervised = sv.Supervised(argv, env, **kw).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        return supervised

    def claims(self):
        return os.path.exists(os.path.join(self.tmp, "claims.json"))

    def test_handshake_then_release_runs_the_stand_in_exactly_once(self):
        supervised = self.start("forge")
        self.assertTrue(supervised.wait_ready(10))
        self.assertFalse(self.claims())  # blocked at the synchronization point: nothing ran past it
        supervised.release()
        self.assertEqual(supervised.wait_exit(10), 0)
        self.assertTrue(self.claims())

    def test_denial_exits_without_running_the_body(self):
        supervised = self.start("forge")
        supervised.wait_ready(10)
        supervised.deny()
        self.assertEqual(supervised.wait_exit(10), 3)
        self.assertFalse(self.claims())
        with self.assertRaises(rp.Refusal):
            supervised.release()

    def test_missing_handshake_is_refused_at_the_deadline(self):
        supervised = self.start("silent")
        started = time.monotonic()
        with self.assertRaises(rp.Refusal) as caught:
            supervised.wait_ready(1.0)
        self.assertIn("in time", str(caught.exception))
        self.assertLess(time.monotonic() - started, 5)

    def test_unexpected_early_exit_is_refused(self):
        supervised = self.start("exit")
        with self.assertRaises(rp.Refusal) as caught:
            supervised.wait_ready(10)
        self.assertRegex(str(caught.exception), "exited|closed")

    def test_a_wrong_handshake_is_refused(self):
        script = "import sys,time;sys.stdout.write('HELLO\\n');sys.stdout.flush();time.sleep(30)"
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        with self.assertRaises(rp.Refusal):
            supervised.wait_ready(5)

    def test_an_oversized_handshake_is_refused(self):
        script = "import sys,time;sys.stdout.write('R'*100000);sys.stdout.flush();time.sleep(30)"
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        with self.assertRaises(rp.Refusal):
            supervised.wait_ready(5)

    def test_launch_failure_is_a_refusal(self):
        supervised = sv.Supervised(["/nonexistent/binary"], {})
        with self.assertRaises(rp.Refusal):
            supervised.start()

    def test_a_deadline_uses_the_injected_clock(self):
        ticks = iter([0.0, 5.0, 10.0, 20.0, 30.0])
        argv, env = standin("silent", self.tmp)
        supervised = sv.Supervised(argv, env, clock=lambda: next(ticks)).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        with self.assertRaises(rp.Refusal):
            supervised.wait_ready(8)

    def test_only_the_three_standard_descriptors_reach_the_child(self):
        """The synchronization uses anonymous pipes on 0 and 1, so the descriptor policy and the handshake agree."""
        script = "import os,sys;sys.stdout.write('READY\\n');sys.stdout.flush();print(sorted(os.listdir('/dev/fd')) if os.path.isdir('/dev/fd') else [],file=sys.stderr);sys.stdin.readline()"
        extra_fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, extra_fd)
        os.set_inheritable(extra_fd, True)
        supervised = sv.Supervised([PY, "-I", "-c", "import os,sys,time;sys.stdout.write('READY\\n');sys.stdout.flush();sys.stdin.readline();sys.stdout.write(','.join(str(n) for n in range(3,64) if os.path.exists('/dev/fd/%d'%n)))"], {"PATH": "/usr/bin"}).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        supervised.wait_ready(10)
        supervised.release()
        supervised.wait_exit(10)
        leaked = supervised.drain_output().decode()
        self.assertNotIn(str(extra_fd), leaked.split(","))

    def test_a_descendant_holding_stdout_does_not_block_the_supervisor(self):
        """N-12: the supervisor owns the pipe and never waits for EOF on it; bounded reads return at once."""
        script = (
            "import os,subprocess,sys;sys.stdout.write('READY\\n');sys.stdout.flush();sys.stdin.readline();"
            "subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(30)'],stdout=sys.stdout);sys.stdout.write('x'*70000);sys.stdout.flush()"
        )
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        self.addCleanup(lambda: (supervised.kill_group(), supervised.close()))
        supervised.wait_ready(10)
        supervised.release()
        supervised.wait_exit(10)
        started = time.monotonic()
        data = supervised.drain_output()
        self.assertLess(time.monotonic() - started, 3)
        self.assertLessEqual(len(data), sv.MAX_OUTPUT_BYTES)
        supervised.kill_group()  # the lingering descendant dies with the group

    def test_kill_group_removes_the_whole_supervised_tree_and_tolerates_a_dead_group(self):
        script = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(60)']);sys.stdout.write('READY\\n');sys.stdout.flush();time.sleep(60)"
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        supervised.wait_ready(10)
        group = supervised.pid
        supervised.kill_group()
        supervised.close()
        time.sleep(0.3)
        with self.assertRaises(ProcessLookupError):
            os.killpg(group, 0)
        supervised.kill_group()  # a second kill on a dead group is not an error


def fake_proc(base, pid, ppid, uid, start=100, comm="python", state="S", exe="/usr/bin/python3"):
    d = os.path.join(base, str(pid))
    os.makedirs(d, exist_ok=True)
    stat_fields = [state, str(ppid)] + ["0"] * 17 + [str(start)] + ["0"] * 10
    open(os.path.join(d, "stat"), "w").write(f"{pid} ({comm}) " + " ".join(stat_fields) + "\n")
    open(os.path.join(d, "status"), "w").write(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    link = os.path.join(d, "exe")
    if os.path.lexists(link):
        os.unlink(link)
    os.symlink(exe, link)


class Binding(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.proc]))

    def test_the_wrapper_chain_is_skipped_and_the_one_dedicated_process_is_bound(self):
        fake_proc(self.proc, 100, 1, 0, comm="unshare")
        fake_proc(self.proc, 101, 100, 0, comm="unshare")
        fake_proc(self.proc, 102, 101, 1500, comm="python", start=777)
        fake_proc(self.proc, 200, 1, 1500, comm="unrelated-same-uid")  # not below the launcher
        identity = sv.bind_standin(100, 1500, self.proc)
        self.assertEqual((identity["pid"], identity["starttime"], identity["uid"]), (102, 777, 1500))

    def test_zero_or_several_candidates_are_ambiguity_not_a_guess(self):
        fake_proc(self.proc, 100, 1, 0)
        with self.assertRaises(rp.Refusal):
            sv.bind_standin(100, 1500, self.proc)
        fake_proc(self.proc, 101, 100, 1500)
        fake_proc(self.proc, 102, 100, 1500)
        with self.assertRaises(rp.Refusal) as caught:
            sv.bind_standin(100, 1500, self.proc)
        self.assertIn("found 2", str(caught.exception))

    def test_a_comm_with_spaces_and_parentheses_cannot_confuse_the_stat_parser(self):
        fake_proc(self.proc, 300, 1, 1500, comm="a) S 1 (b c", start=4242)
        self.assertEqual(sv.snapshot(300, self.proc)["starttime"], 4242)
        self.assertEqual(sv.snapshot(300, self.proc)["ppid"], 1)

    def test_process_disappearance_reuse_and_zombie_are_refused(self):
        fake_proc(self.proc, 400, 1, 1500, start=10)
        identity = sv.snapshot(400, self.proc)
        sv.same_process(identity, self.proc)
        fake_proc(self.proc, 400, 1, 1500, start=11)  # same pid, different start time: a reused pid
        with self.assertRaises(rp.Refusal):
            sv.same_process(identity, self.proc)
        fake_proc(self.proc, 400, 1, 1500, start=10, exe="/usr/bin/other")
        with self.assertRaises(rp.Refusal):
            sv.same_process(identity, self.proc)
        subprocess.run(["rm", "-rf", os.path.join(self.proc, "400")])
        with self.assertRaises(rp.Refusal):
            sv.same_process(identity, self.proc)
        fake_proc(self.proc, 401, 1, 1500, state="Z")
        with self.assertRaises(rp.Refusal):
            sv.snapshot(401, self.proc)

    def test_malformed_stat_records_are_refused(self):
        for text in ("", "1 (x", "1 (x) S", "garbage"):
            with self.assertRaises(rp.Refusal):
                sv.parse_stat(text)

    def test_processes_of_a_uid_are_listed_from_proc_by_any_id_slot(self):
        fake_proc(self.proc, 500, 1, 1500)
        fake_proc(self.proc, 501, 1, 0)
        open(os.path.join(self.proc, "501", "status"), "w").write("Uid:\t0\t1500\t0\t0\n")
        self.assertEqual(sv.processes_of_uid(1500, self.proc), [500, 501])

    def test_account_exclusivity_checks(self):
        sv.account_precheck("sp-run", lambda n: (_ for _ in ()).throw(KeyError(n)), lambda u: [])
        with self.assertRaises(rp.Refusal):
            sv.account_precheck("sp-run", lambda n: object(), lambda u: [])
        sv.check_exclusive_uid(998, 1001, 0, lambda u: [])
        for uid, runner, procs in ((0, 1001, []), (1001, 1001, []), (998, 1001, [4242])):
            with self.assertRaises(rp.Refusal):
                sv.check_exclusive_uid(uid, runner, 0, lambda u, p=procs: p)


NET_DEV = "Inter-|   Receive\n face |bytes\n    lo: 1 1\n"
ROUTE4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
ROUTE6 = ""
HOST = {"net": "net:[1]", "pid": "pid:[2]", "user": "user:[3]"}


def full_proc(base, pid=900, uid=1500, gid=1500, net="net:[10]", pidns="pid:[20]", user="user:[3]", route4=ROUTE4, route6=ROUTE6, dev=NET_DEV, groups="", fds=(0, 1, 2), environ=b"HOME=/h\0PATH=/usr/bin:/bin\0TMPDIR=/t\0"):
    fake_proc(base, pid, 1, uid, start=500)
    d = os.path.join(base, str(pid))
    open(os.path.join(d, "status"), "w").write(
        f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n"
        + "".join(f"{c}:\t{0:016x}\n" for c in rp.CAPABILITY_FIELDS) + "NoNewPrivs:\t1\nSeccomp:\t0\n"
    )
    open(os.path.join(d, "uid_map"), "w").write("0 0 4294967295\n")
    open(os.path.join(d, "environ"), "wb").write(environ)
    os.makedirs(os.path.join(d, "ns"), exist_ok=True)
    for kind, value in (("net", net), ("pid", pidns), ("user", user)):
        link = os.path.join(d, "ns", kind)
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(value, link)
    os.makedirs(os.path.join(d, "fd"), exist_ok=True)
    for fd in fds:
        link = os.path.join(d, "fd", str(fd))
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink("/dev/null" if fd else "pipe:[1]", link)
    os.makedirs(os.path.join(d, "net"), exist_ok=True)
    open(os.path.join(d, "net", "dev"), "w").write(dev)
    open(os.path.join(d, "net", "route"), "w").write(route4)
    open(os.path.join(d, "net", "ipv6_route"), "w").write(route6)
    for name in ("tcp", "tcp6", "udp", "udp6"):
        open(os.path.join(d, "net", name), "w").write("  sl local_address rem_address st\n")
    return sv.snapshot(pid, base)


class ExternalInspection(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.proc]))

    def evaluate(self, identity, **kw):
        return sv.evaluate_standin(identity, HOST, 1500, 1500, 1001, self.proc, kw.get("extra"))

    def failed(self, results):
        return sorted(n for n, r in results.items() if not r["ok"])

    def test_a_correctly_isolated_process_passes_every_trusted_check(self):
        results = self.evaluate(full_proc(self.proc))
        self.assertEqual(self.failed(results), [])
        self.assertTrue(sv.verdict(results)["ok"])

    def test_the_host_network_namespace_identity_is_rejected(self):
        results = self.evaluate(full_proc(self.proc, net=HOST["net"]))
        self.assertIn("namespace-net", self.failed(results))
        self.assertFalse(sv.verdict(results)["ok"])

    def test_the_host_pid_namespace_and_a_foreign_user_namespace_are_rejected(self):
        self.assertIn("namespace-pid", self.failed(self.evaluate(full_proc(self.proc, pidns=HOST["pid"]))))
        self.assertIn("namespace-user", self.failed(self.evaluate(full_proc(self.proc, user="user:[99]"))))

    def test_an_inaccessible_or_malformed_namespace_is_a_failure_not_a_pass(self):
        identity = full_proc(self.proc)
        os.unlink(os.path.join(self.proc, "900", "ns", "net"))
        self.assertIn("namespace-net", self.failed(self.evaluate(identity)))
        os.symlink("garbage", os.path.join(self.proc, "900", "ns", "net"))
        self.assertIn("namespace-net", self.failed(self.evaluate(identity)))

    def test_an_external_interface_a_default_route_a_gateway_and_an_off_loopback_route_are_rejected(self):
        for kw in (
            {"dev": NET_DEV + "  eth0: 1 1\n"},
            {"route4": ROUTE4 + "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\n"},
            {"route4": ROUTE4 + "lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n"},
            {"route4": ROUTE4 + "lo\t0000007F\t0100000A\t0003\t0\t0\t0\t000000FF\n"},
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000100 00000001 00000000 00000003 eth0\n"},
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"},
        ):
            identity = full_proc(self.proc, **kw)
            self.assertIn("network-proc", self.failed(self.evaluate(identity)), kw)

    def test_legitimate_loopback_routes_are_accepted(self):
        route4 = ROUTE4 + "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\n"
        route6 = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo\n"
        self.assertEqual(self.failed(self.evaluate(full_proc(self.proc, route4=route4, route6=route6))), [])

    def test_missing_route_tables_or_header_fail_closed(self):
        identity = full_proc(self.proc, route4="")
        self.assertIn("network-proc", self.failed(self.evaluate(identity)))
        os.unlink(os.path.join(self.proc, "900", "net", "ipv6_route"))
        self.assertIn("network-proc", self.failed(self.evaluate(identity)))

    def test_listening_sockets_in_the_target_namespace_are_rejected(self):
        identity = full_proc(self.proc)
        open(os.path.join(self.proc, "900", "net", "tcp"), "w").write("  sl local_address rem_address st\n   0: 0100007F:1F90 00000000:0000 0A 0\n")
        self.assertIn("network-proc", self.failed(self.evaluate(identity)))

    def test_credentials_groups_environment_and_descriptors_are_checked_externally(self):
        self.assertIn("credentials", self.failed(self.evaluate(full_proc(self.proc, groups="27"))))
        self.assertIn("credentials", self.failed(self.evaluate(full_proc(self.proc, uid=1001))))
        self.assertIn("environment", self.failed(self.evaluate(full_proc(self.proc, environ=b"GITHUB_TOKEN=x\0PATH=/usr/bin:/bin\0"))))
        self.assertIn("descriptors", self.failed(self.evaluate(full_proc(self.proc, fds=(0, 1, 2, 3)))))

    def test_a_process_that_changes_identity_during_inspection_voids_the_inspection(self):
        identity = full_proc(self.proc)

        def swap():
            fake_proc(self.proc, 900, 1, 1500, start=501)  # same pid, new process
            return "swapped"

        results = self.evaluate(identity, extra={"swap": swap})
        self.assertIn("identity-after", self.failed(results))

    def test_a_vanished_process_fails_the_identity_checks(self):
        identity = full_proc(self.proc)
        subprocess.run(["rm", "-rf", os.path.join(self.proc, "900")])
        results = self.evaluate(identity)
        self.assertIn("identity", self.failed(results))
        self.assertIn("identity-after", self.failed(results))

    def test_a_forged_success_claim_never_enters_the_verdict(self):
        identity = full_proc(self.proc, net=HOST["net"])
        results = self.evaluate(identity)
        claim = {"verdict": "passed", "isolation": "ok", "preflight": {"namespace": "ok"}}
        report = rp.build_report("a" * 40, {"archiveSha256": "b" * 64, "treeDigest": "c" * 64}, "x", {"pid": 900},
                                 {n: {"ok": r["ok"]} for n, r in results.items()}, claim)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["untrustedClaims"]["verdict"], "passed")

    def test_a_negative_control_that_is_accepted_is_a_campaign_failure(self):
        accepted = self.evaluate(full_proc(self.proc))
        self.assertFalse(sv.verdict(accepted, "reject", ("namespace-net",))["ok"])
        rejected = self.evaluate(full_proc(self.proc, net=HOST["net"], pid=901))
        self.assertTrue(sv.verdict(rejected, "reject", ("namespace-net",))["ok"])
        self.assertFalse(sv.verdict(rejected, "reject", ("namespace-net", "credentials"))["ok"])  # a missing expected failure

    def test_probe_helper_output_is_validated_not_trusted(self):
        import json

        keys = {f"{h}:{p}": "no-route" for _f, h, p in rp.PROBE_TARGETS}
        good = lambda argv, timeout=10: (0, json.dumps(keys))
        self.assertEqual(sv.run_probes(["x"], good), keys)
        for out in ("not json", json.dumps({"1.1.1.1:443": "no-route"}), json.dumps(dict(keys, **{next(iter(keys)): "FORGED-OK"})), "x" * 100000):
            with self.assertRaises(rp.Refusal):
                sv.run_probes(["x"], lambda argv, timeout=10, o=out: (0, o))
        with self.assertRaises(rp.Refusal):
            sv.run_probes(["x"], lambda argv, timeout=10: (1, "{}"))
        argv = sv.probe_argv(900, 1500, 1500, "/usr/bin/python3", "/opt/m.py")
        self.assertEqual(argv[:3], ["nsenter", "--net=/proc/900/ns/net", "--"])
        self.assertIn("--bounding-set=-all", argv)
        self.assertIn("--no-new-privs", argv)

    def test_nsenter_inspection_runs_the_loopback_checks_in_the_target_namespace(self):
        calls = []
        dev = os.path.join(self.proc, "900", "net")
        full_proc(self.proc)

        def run(argv, timeout=10):
            calls.append(argv)
            if "link" in argv:
                return 0, "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
            return 0, "local 127.0.0.0/8 dev lo table local\n" if "-4" in argv else "::1 dev lo proto kernel\n"

        original = rp.inspect_network
        seen = {}
        rp.inspect_network = lambda run_, ip, net_dev: (seen.update(net_dev=net_dev) or original(run_, ip, os.path.join(dev, "dev")))
        try:
            result = sv.inspect_ip_through_nsenter(900, run, "/usr/sbin/ip")
        finally:
            rp.inspect_network = original
        self.assertEqual(result["interfaces"], ["lo"])
        self.assertTrue(all(c[:3] == ["nsenter", "--net=/proc/900/ns/net", "--"] for c in calls))
        self.assertEqual(seen["net_dev"], "/proc/900/net/dev")


class Cleanup(unittest.TestCase):
    def test_steps_run_independently_and_failures_are_not_hidden(self):
        order = []

        def good(name):
            return lambda: order.append(name) or name

        def bad():
            order.append("bad")
            raise RuntimeError("boom")

        result = sv.run_cleanup([("a", good("a"), ()), ("b", bad, ()), ("c", good("c"), ())])
        self.assertEqual(order, ["a", "bad", "c"])
        self.assertFalse(result["ok"])
        self.assertEqual([s["ok"] for s in result["steps"]], [True, False, True])

    def test_destructive_steps_are_blocked_when_processes_may_remain(self):
        executed = []
        steps = [
            ("terminate", lambda: (_ for _ in ()).throw(rp.Refusal("still running")), ()),
            ("no-residual", lambda: executed.append("no-residual"), ("terminate",)),
            ("remove-staging", lambda: executed.append("remove-staging"), ("no-residual",)),
            ("remove-runtime-data", lambda: executed.append("remove-runtime-data"), ("no-residual",)),
            ("independent", lambda: executed.append("independent"), ()),
        ]
        result = sv.run_cleanup(steps)
        self.assertEqual(executed, ["independent"])
        self.assertFalse(result["ok"])
        blocked = [s for s in result["steps"] if "blocked" in str(s["detail"])]
        self.assertEqual([s["step"] for s in blocked], ["no-residual", "remove-staging", "remove-runtime-data"])

    def test_termination_confirms_the_observed_empty_list_and_survives_kill_races(self):
        alive = {10, 11}
        listing = lambda uid: sorted(alive)

        def kill(pid):
            alive.discard(pid)
            if pid == 11:
                raise ProcessLookupError()

        self.assertTrue(sv.terminate_dedicated(1500, lambda: None, listing, kill, lambda s: None, lambda: 0.0))
        stubborn = lambda uid: [99]
        clock = iter(x * 6.0 for x in range(100))
        with self.assertRaises(rp.Refusal):
            sv.terminate_dedicated(1500, lambda: None, stubborn, lambda pid: None, lambda s: None, lambda: next(clock), timeout=10)
        with self.assertRaises(rp.Refusal):
            sv.terminate_dedicated(0, lambda: None, listing, kill)

    def test_a_real_orphan_group_is_killed_without_touching_an_unrelated_process(self):
        bystander = subprocess.Popen([PY, "-I", "-c", "import time;time.sleep(60)"])
        self.addCleanup(lambda: (bystander.kill(), bystander.wait()))
        script = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(60)']);sys.stdout.write('READY\\n');sys.stdout.flush();time.sleep(60)"
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        supervised.wait_ready(10)
        supervised.kill_group()
        supervised.close()
        time.sleep(0.3)
        self.assertIsNone(bystander.poll())  # untouched
        with self.assertRaises(ProcessLookupError):
            os.killpg(supervised.pid, 0)


class FakeOps(camp.Ops):
    """Harmless local operations: the stand-in runs unprivileged and unisolated; inspection results are scripted."""

    uid, gid, runner_uid = 1500, 1500, 1001

    def __init__(self, tmp, results):
        self.tmp, self.results = tmp, results

    def argv(self, mode, isolated):
        self.last = (mode, isolated)
        return [PY, "-I", STANDIN, mode]

    def environment(self):
        return {"TMPDIR": self.tmp, "PATH": "/usr/bin:/bin"}

    def bind(self, supervised):
        return {"pid": supervised.pid}

    def evaluate(self, identity, extra):
        merged = dict(self.results(self.last))
        for name, fn in extra.items():
            try:
                fn()
                merged[name] = {"ok": True, "detail": ""}
            except rp.Refusal as error:
                merged[name] = {"ok": False, "detail": str(error)}
        return merged

    def read_claims(self):
        return rp.read_untrusted_claims(self.tmp, "claims.json", trusted_ancestors=False)

    def claims_present(self):
        return os.path.exists(os.path.join(self.tmp, "claims.json"))

    def reset_claims(self):
        try:
            os.unlink(os.path.join(self.tmp, "claims.json"))
        except FileNotFoundError:
            pass

    def processes(self):
        return []


def scripted(last):
    mode, isolated = last
    base = {"credentials": {"ok": True, "detail": ""}, "network-proc": {"ok": True, "detail": ""}}
    base["namespace-net"] = {"ok": bool(isolated), "detail": "" if isolated else "shares the host namespace"}
    return base


class CampaignFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.tmp]))
        self.ops = FakeOps(self.tmp, scripted)
        self.ok_cleanup = [("terminate", lambda: "ok", ()), ("no-residue", lambda: "none", ("terminate",))]

    def case(self, name):
        return next(c for c in camp.CASES if c[0] == name)

    def test_the_positive_case_is_released_and_its_claim_is_untrusted_data(self):
        outcome = camp.run_case(self.case("positive-isolated"), self.ops)
        self.assertTrue(outcome["ok"])
        self.assertTrue(outcome["released"])
        camp.collect_claims(outcome, self.ops)
        self.assertIsNotNone(outcome["claim"])

    def test_a_non_isolated_stand_in_is_rejected_and_never_released(self):
        outcome = camp.run_case(self.case("negative-not-isolated"), self.ops)
        self.assertTrue(outcome["ok"])  # the REJECTION is the expected outcome
        self.assertFalse(outcome["released"])
        self.assertFalse(outcome["claimPresentAfterDenial"])
        self.assertIn("namespace-net", outcome["trusted"]["failed"])

    def test_the_forged_claim_case_is_released_on_purpose_and_the_verdict_still_stands(self):
        outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), self.ops)
        self.assertTrue(outcome["ok"])
        self.assertTrue(outcome["released"])
        camp.collect_claims(outcome, self.ops)
        self.assertEqual(outcome["claim"]["verdict"], "passed")  # the forged text is reported ...
        self.assertIn("namespace-net", outcome["trusted"]["failed"])  # ... and the trusted verdict is unchanged

    def test_a_forced_preflight_denial_terminates_the_stand_in_without_running_it(self):
        outcome = camp.run_case(self.case("negative-forced-preflight-denial"), self.ops)
        self.assertTrue(outcome["ok"])
        self.assertFalse(outcome["released"])
        self.assertFalse(outcome["claimPresentAfterDenial"])
        self.assertIn("forced-denial", outcome["trusted"]["failed"])

    def test_missing_handshake_and_early_exit_are_the_expected_launch_failures(self):
        original = camp.READY_DEADLINE
        camp.READY_DEADLINE = 1.0
        try:
            for name in ("negative-missing-handshake", "negative-early-exit"):
                outcome = camp.run_case(self.case(name), self.ops)
                self.assertTrue(outcome["ok"], name)
                self.assertIn("refused", outcome["lifecycle"])
        finally:
            camp.READY_DEADLINE = original

    def test_a_negative_control_that_the_supervisor_accepts_fails_the_case(self):
        accepting = FakeOps(self.tmp, lambda last: {"namespace-net": {"ok": True, "detail": ""}})
        outcome = camp.run_case(self.case("negative-not-isolated"), accepting)
        self.assertFalse(outcome["ok"])

    def test_a_positive_case_with_a_failed_check_fails_and_is_denied(self):
        failing = FakeOps(self.tmp, lambda last: {"credentials": {"ok": False, "detail": "uid mismatch"}})
        outcome = camp.run_case(self.case("positive-isolated"), failing)
        self.assertFalse(outcome["ok"])
        self.assertFalse(outcome["released"])
        self.assertFalse(outcome["claimPresentAfterDenial"])

    def test_a_denied_stand_in_that_nevertheless_wrote_a_claim_fails_the_case(self):
        class Leaky(FakeOps):
            def claims_present(self):
                return True

        outcome = camp.run_case(self.case("negative-not-isolated"), Leaky(self.tmp, scripted))
        self.assertFalse(outcome["ok"])

    def test_the_full_campaign_passes_only_when_every_case_cleanup_and_setup_check_pass(self):
        original = camp.READY_DEADLINE
        camp.READY_DEADLINE = 1.0
        try:
            report = camp.run_campaign(self.ops, {"staging": {"ok": True, "detail": ""}}, self.ok_cleanup)
            self.assertEqual((report["status"], report["failures"]), ("passed", []))
            self.assertEqual(len(report["outcomes"]), len(camp.CASES))
            failed_setup = camp.run_campaign(self.ops, {"staging": {"ok": False, "detail": "x"}}, self.ok_cleanup)
            self.assertEqual(failed_setup["failures"], ["setup:staging"])
            bad_cleanup = camp.run_campaign(self.ops, {}, [("terminate", lambda: (_ for _ in ()).throw(rp.Refusal("x")), ())])
            self.assertEqual((bad_cleanup["status"], bad_cleanup["failures"]), ("failed", ["cleanup"]))
        finally:
            camp.READY_DEADLINE = original

    def test_a_campaign_that_ran_fewer_cases_than_planned_is_incomplete(self):
        original = camp.READY_DEADLINE
        camp.READY_DEADLINE = 1.0
        try:
            report = camp.run_campaign(self.ops, {}, self.ok_cleanup, cases=camp.CASES[:2])
        finally:
            camp.READY_DEADLINE = original
        self.assertEqual(report["status"], "failed")
        self.assertIn("incomplete", report["failures"])

    def test_claims_are_not_collected_when_cleanup_failed(self):
        original = camp.READY_DEADLINE
        camp.READY_DEADLINE = 1.0
        try:
            report = camp.run_campaign(self.ops, {}, [("terminate", lambda: (_ for _ in ()).throw(rp.Refusal("x")), ())])
            positive = next(o for o in report["outcomes"] if o["case"] == "positive-isolated")
            self.assertIsNone(positive["claim"])
        finally:
            camp.READY_DEADLINE = original

    def test_an_unexpected_exception_in_a_case_is_a_recorded_failure_not_a_crash(self):
        class Exploding(FakeOps):
            def argv(self, mode, isolated):
                raise ValueError("boom")

        report = camp.run_campaign(Exploding(self.tmp, scripted), {}, self.ok_cleanup)
        self.assertEqual(report["status"], "failed")
        self.assertTrue(all("unexpected ValueError" in o["lifecycle"] for o in report["outcomes"]))

    def test_the_cleanup_plan_orders_and_gates_destructive_steps(self):
        class Ops2(FakeOps):
            staging = "/nonexistent"

            def processes(self):
                return [4242]

        ops = Ops2(self.tmp, scripted)
        removed = []
        steps = camp.cleanup_steps(ops, "digest", lambda: removed.append("data"), lambda: removed.append("account"), lambda: removed.append("staging"), lambda: True, kill_group=lambda: None)
        self.assertEqual([s[0] for s in steps], ["terminate-processes", "no-residual-processes", "staging-unchanged", "remove-runtime-data", "remove-account", "remove-staging", "no-account-residue"])
        for name, _fn, needs in steps:
            if name.startswith("remove-"):
                self.assertIn("no-residual-processes", needs)
        self.assertIn("staging-unchanged", steps[5][2])
        result = sv.run_cleanup([(n, (lambda: (_ for _ in ()).throw(rp.Refusal("processes remain")) if n == "no-residual-processes" else "ok") if False else f, needs) for n, f, needs in steps[1:2] + steps[3:6]])
        self.assertFalse(result["ok"])
        self.assertEqual(removed, [])

    def test_evidence_is_written_exclusively_and_never_through_a_link(self):
        path = os.path.join(self.tmp, "evidence.json")
        camp.write_evidence(path, {"status": "x"})
        with self.assertRaises(FileExistsError):
            camp.write_evidence(path, {"status": "y"})
        os.symlink(os.path.join(self.tmp, "victim"), os.path.join(self.tmp, "link.json"))
        with self.assertRaises(OSError):
            camp.write_evidence(os.path.join(self.tmp, "link.json"), {})
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "victim")))

    def test_the_real_main_refuses_without_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        args = ["--evidence", "/x", "--runner-uid", "1001", "--runner-home", "/h", "--workspace", "/w", "--runner-temp", "/t", "--marker", "/m"] + [a for v in rp.FILE_COMMAND_VARIABLES for a in (f"--{v.lower().replace('_', '-')}", "/f")]
        self.assertEqual(camp.main(args), 1)


class IsolatedInterpreter(unittest.TestCase):
    def test_the_driver_imports_its_siblings_under_python_dash_i_and_refuses_without_root(self):
        """`python3 -I` drops the script directory from sys.path; the staged driver must still find its modules."""
        if os.geteuid() == 0:
            self.skipTest("running as root")
        for argv in (["--fallback-cleanup"],):
            done = subprocess.run([PY, "-I", os.path.join(HERE, "browser_standin_campaign.py"), *argv], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 1, done.stderr[-300:])
            self.assertIn("must run as root", done.stderr)

    def test_the_stand_in_imports_the_preflight_module_under_python_dash_i(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            argv = [PY, "-I", STANDIN, "normal"]
            supervised = sv.Supervised(argv, {"TMPDIR": tmp, "PATH": "/usr/bin:/bin"}).start()
            supervised.wait_ready(10)
            supervised.release()
            self.assertEqual(supervised.wait_exit(30), 0)
            claim = rp.read_untrusted_claims(tmp, "claims.json", trusted_ancestors=False)
            supervised.close()
        self.assertEqual(claim["mode"], "normal")
        self.assertTrue({"preflight", "refused", "error"} & set(claim))  # on this machine the preflight is refused: it is only a claim


class StandInProtocol(unittest.TestCase):
    def test_the_stand_in_has_no_browser_no_shell_and_no_network_code(self):
        source = open(STANDIN, encoding="utf-8").read()
        code = "\n".join(l for l in source.splitlines() if not l.lstrip().startswith("#"))
        for forbidden in ("subprocess", "os.system", "socket", "chrome", "playwright", "eval(", "exec(", "shell=True"):
            self.assertNotIn(forbidden, code, forbidden)

    def test_claims_are_created_exclusively_and_never_follow_a_planted_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.symlink(os.path.join(tmp, "victim"), os.path.join(tmp, "claims.json"))
            argv, env = standin("forge", tmp)
            supervised = sv.Supervised(argv, env).start()
            supervised.wait_ready(10)
            supervised.release()
            self.assertNotEqual(supervised.wait_exit(10), 0)
            self.assertFalse(os.path.exists(os.path.join(tmp, "victim")))
            supervised.close()


if __name__ == "__main__":
    unittest.main()
