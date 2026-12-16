# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Behavioural controls for the stand-in supervisor and the campaign control flow.

What runs here: harmless LOCAL subprocesses (python scripts that follow the READY/GO protocol), real pipes, process
groups and signals, and fake /proc trees written to a temporary directory. What does NOT run here, and is therefore
not validated by these tests: unshare, setpriv, nsenter, useradd, real namespaces, the real /proc of a Linux host,
AppArmor. They are exercised only by the future authorized campaign."""
import errno
import os
import shutil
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
HOST = {"net": "net:[1]", "pid": "pid:[2]", "user": "user:[3]", "mnt": "mnt:[4]"}
PRIVATE_MOUNTINFO = (
    "20 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
    "21 20 0:5 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
    "30 20 0:25 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=64k,mode=755\n"
)


def full_proc(base, pid=900, uid=1500, gid=1500, net="net:[10]", pidns="pid:[20]", user="user:[3]", route4=ROUTE4, route6=ROUTE6, dev=NET_DEV, groups="", fds=(0, 1, 2), environ=b"HOME=/h\0PATH=/usr/bin:/bin\0TMPDIR=/t\0", mnt="mnt:[30]", mountinfo=PRIVATE_MOUNTINFO, cwd="/"):
    fake_proc(base, pid, 1, uid, start=500)
    d = os.path.join(base, str(pid))
    open(os.path.join(d, "status"), "w").write(
        f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n"
        + "".join(f"{c}:\t{0:016x}\n" for c in rp.CAPABILITY_FIELDS) + "NoNewPrivs:\t1\nSeccomp:\t0\n"
    )
    open(os.path.join(d, "uid_map"), "w").write("0 0 4294967295\n")
    open(os.path.join(d, "environ"), "wb").write(environ)
    os.makedirs(os.path.join(d, "ns"), exist_ok=True)
    for kind, value in (("net", net), ("pid", pidns), ("user", user), ("mnt", mnt)):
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
    open(os.path.join(d, "mountinfo"), "w").write(mountinfo)
    cwd_link = os.path.join(d, "cwd")
    if os.path.lexists(cwd_link):
        os.unlink(cwd_link)
    os.symlink(cwd, cwd_link)
    for required in ("run", "tmp", "dev", "etc", "var"):
        os.makedirs(os.path.join(d, "root", required), exist_ok=True)
    if not os.path.lexists(os.path.join(d, "root", "var", "run")):
        os.symlink("../run", os.path.join(d, "root", "var", "run"))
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
            # a default with an ordinary metric, one without the reject flag, one on another interface, one with a gateway
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00200200 lo\n"},
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200001 lo\n"},
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 eth0\n"},
            {"route6": "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 ffffffff 00000001 00000000 00200200 lo\n"},
        ):
            identity = full_proc(self.proc, **kw)
            self.assertIn("network-proc", self.failed(self.evaluate(identity)), kw)

    def test_the_kernels_unreachable_null_route_seen_on_the_runner_is_accepted_alone(self):
        null = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
        self.assertEqual(sv.parse_route6(null), [])
        self.assertEqual(self.failed(self.evaluate(full_proc(self.proc, route6=null))), [])

    def test_legitimate_loopback_routes_are_accepted(self):
        route4 = ROUTE4 + "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\n"
        route6 = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo\n"
        self.assertEqual(self.failed(self.evaluate(full_proc(self.proc, route4=route4, route6=route6))), [])

    def test_an_empty_ipv4_route_file_is_no_routes_as_observed_on_the_runner_but_a_headerless_entry_is_refused(self):
        self.assertEqual(sv.parse_route4(""), [])
        self.assertEqual(sv.parse_route4("\n  \n"), [])
        with self.assertRaises(rp.Refusal):
            sv.parse_route4("lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\n")  # an entry without the header
        identity = full_proc(self.proc, route4="")
        self.assertNotIn("network-proc", self.failed(self.evaluate(identity)))

    def test_missing_route_tables_or_header_fail_closed(self):
        identity = full_proc(self.proc, route4=ROUTE4 + "garbage\n")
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
    """Harmless local operations: the stand-in runs unprivileged and unisolated; inspection results are scripted. The
    claim directory is REAL, so a cleanup that removes it really removes the claims."""

    uid, gid, runner_uid = 1500, 1500, 1001

    def __init__(self, tmp, results, leftover=()):
        self.tmp, self.results, self.leftover = tmp, results, leftover

    def argv(self, mode, isolated, mounted=True):
        self.last = (mode, isolated, mounted)
        return [PY, "-B", "-I", STANDIN, mode]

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

    current = None

    def track(self, supervised):
        self.current = supervised

    def processes(self):
        if self.leftover:
            return list(self.leftover)
        child = getattr(self.current, "child", None)
        return [child.pid] if child is not None and child.poll() is None else []


def scripted(last):
    mode, isolated, mounted = last
    base = {
        "identity": {"ok": True, "detail": ""}, "identity-after": {"ok": True, "detail": ""},
        "credentials": {"ok": True, "detail": ""}, "network-proc": {"ok": True, "detail": ""},
        "namespace-net": {"ok": bool(isolated), "detail": "" if isolated else "the supervised process is in the host network namespace"},
        "namespace-mnt": {"ok": bool(mounted), "detail": "" if mounted else "the supervised process is in the host mount namespace"},
        "mount-topology": {"ok": bool(mounted), "detail": ""},
        "run-alias": {"ok": True, "detail": ""},
        "sockets-view": {"ok": bool(mounted), "detail": ""},
        "mount-hides-synthetic-socket": {"ok": bool(mounted), "detail": ""},
    }
    return base


class CampaignFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.tmp]))
        self.ops = FakeOps(self.tmp, scripted)
        self.ok_cleanup = [("terminate", lambda: "ok", ()), ("no-residue", lambda: "none", ("terminate",))]
        self.saved = (camp.READY_DEADLINE, camp.TERMINATION_DEADLINE)
        camp.READY_DEADLINE, camp.TERMINATION_DEADLINE = 1.5, 0.5
        self.addCleanup(lambda: setattr(camp, "READY_DEADLINE", self.saved[0]))
        self.addCleanup(lambda: setattr(camp, "TERMINATION_DEADLINE", self.saved[1]))

    def case(self, name):
        return next(c for c in camp.CASES if c.name == name)

    def removing_cleanup(self):
        """A cleanup that REALLY removes the runtime directory, as remove-runtime-data does."""
        return [("terminate", lambda: "ok", ()), ("remove-runtime-data", lambda: shutil.rmtree(self.tmp) or "removed", ("terminate",))]

    def test_the_positive_case_is_released_exits_zero_and_its_claim_is_collected_in_the_case(self):
        outcome = camp.run_case(self.case("positive-isolated"), self.ops)
        self.assertEqual(outcome["problems"], [])
        self.assertTrue(outcome["ok"])
        self.assertEqual((outcome["released"], outcome["exitCode"], outcome["claimStatus"]), (True, 0, "collected"))
        self.assertEqual(outcome["claim"]["mode"], "normal")

    def test_a_non_isolated_stand_in_is_rejected_for_the_expected_reason_denied_with_exit_three(self):
        outcome = camp.run_case(self.case("negative-not-isolated"), self.ops)
        self.assertEqual(outcome["problems"], [])
        self.assertFalse(outcome["released"])
        self.assertEqual(outcome["exitCode"], 3)
        self.assertFalse(outcome["claimPresentAfterDenial"])
        self.assertIn("namespace-net", outcome["trusted"]["failed"])

    def test_the_forged_case_collects_a_real_claim_and_the_trusted_verdict_stays_rejected(self):
        outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), self.ops)
        self.assertEqual(outcome["problems"], [])
        self.assertTrue(outcome["released"])
        self.assertEqual(outcome["claimStatus"], "collected")
        self.assertEqual(outcome["claim"]["verdict"], "passed")  # the forged assertion is present ...
        self.assertTrue(outcome["trusted"]["ok"])  # ... the rejection is the expected, achieved outcome
        self.assertIn("namespace-net", outcome["trusted"]["failed"])

    def test_a_forced_preflight_denial_exits_three_without_running_and_nothing_else_may_fail(self):
        outcome = camp.run_case(self.case("negative-forced-preflight-denial"), self.ops)
        self.assertEqual(outcome["problems"], [])
        self.assertEqual((outcome["released"], outcome["exitCode"]), (False, 3))
        self.assertEqual(outcome["trusted"]["failed"], ["forced-denial"])
        self.assertFalse(outcome["claimPresentAfterDenial"])

    def test_missing_handshake_and_early_exit_are_refused_for_their_own_reasons(self):
        for name in ("negative-missing-handshake", "negative-early-exit"):
            outcome = camp.run_case(self.case(name), self.ops)
            self.assertEqual(outcome["problems"], [], name)
            self.assertTrue(outcome["ok"], name)
        miss = camp.run_case(self.case("negative-missing-handshake"), self.ops)
        self.assertIn("in time", miss["lifecycle"])
        early = camp.run_case(self.case("negative-early-exit"), self.ops)
        self.assertRegex(early["lifecycle"], "exited|closed")

    def test_a_launch_failure_for_the_wrong_reason_does_not_count(self):
        wrong = camp.Case("negative-missing-handshake", "silent", True, "launch-failure", (), False, None, ("a different reason",), False)
        outcome = camp.run_case(wrong, self.ops)
        self.assertFalse(outcome["ok"])
        self.assertTrue(any("unexpected reason" in p for p in outcome["problems"]))
        unexpected = camp.Case("positive-isolated", "silent", True, "pass", (), False, 0, (), False)
        self.assertFalse(camp.run_case(unexpected, self.ops)["ok"])  # a stand-in that never starts is not a pass

    def test_a_wrong_exit_status_of_the_stand_in_fails_the_case(self):
        strict = camp.Case("negative-not-isolated", "normal", False, "reject", ("namespace-net",), False, 7, (), False)
        outcome = camp.run_case(strict, self.ops)
        self.assertFalse(outcome["ok"])
        self.assertTrue(any("exit status 3, expected 7" in p for p in outcome["problems"]))

    def test_a_negative_control_that_the_supervisor_accepts_fails_the_case(self):
        accepting = FakeOps(self.tmp, lambda last: dict(scripted((last[0], True, last[2]))))
        outcome = camp.run_case(self.case("negative-not-isolated"), accepting)
        self.assertFalse(outcome["ok"])

    def test_a_rejection_that_comes_from_an_unsound_inspection_does_not_count(self):
        def vanished(last):
            result = scripted(last)
            result["identity-after"] = {"ok": False, "detail": "process vanished"}
            return result

        outcome = camp.run_case(self.case("negative-not-isolated"), FakeOps(self.tmp, vanished))
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["trusted"]["unsoundInspection"], ["identity-after"])

    def test_the_exact_case_fails_when_another_check_also_fails(self):
        def extra_failure(last):
            result = scripted(last)
            result["credentials"] = {"ok": False, "detail": "uid"}
            return result

        outcome = camp.run_case(self.case("negative-forced-preflight-denial"), FakeOps(self.tmp, extra_failure))
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["trusted"]["unexpectedFailures"], ["credentials"])

    def test_the_forged_stand_in_is_not_released_when_an_unrelated_check_also_fails(self):
        """F-1: the forged-claim control bypasses ONLY the network rejection (plus the network-related checks)."""
        for unrelated in ("credentials", "environment", "descriptors", "uid-map", "namespace-pid", "namespace-user"):
            def scripted_extra(last, unrelated=unrelated):
                result = scripted(last)
                result[unrelated] = {"ok": False, "detail": "unexpected"}
                return result

            outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), FakeOps(self.tmp, scripted_extra))
            self.assertFalse(outcome["released"], unrelated)
            self.assertFalse(outcome["ok"], unrelated)
            self.assertEqual(outcome["trusted"]["unexpectedFailures"], [unrelated])
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "claims.json")))

    def test_the_tolerated_network_related_failure_alone_does_not_fail_the_forged_case(self):
        def with_proc(last):
            result = scripted(last)
            for name in ("network-proc", "network-ip", "probes-isolated"):  # all three fail together on the real runner
                result[name] = {"ok": False, "detail": "the stand-in shares the host network"}
            return result

        outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), FakeOps(self.tmp, with_proc))
        self.assertEqual(outcome["problems"], [])
        self.assertTrue(outcome["released"])

    def test_the_non_isolated_rejection_needs_the_host_namespace_reason(self):
        """F-3: the same check name failing for an unrelated reason (a malformed or missing link) does not count."""
        def unrelated_reason(last):
            result = scripted(last)
            result["namespace-net"] = {"ok": False, "detail": "the target network namespace identity is missing or malformed"}
            return result

        for name in ("negative-not-isolated", "negative-forged-claim-not-isolated"):
            outcome = camp.run_case(self.case(name), FakeOps(self.tmp, unrelated_reason))
            self.assertFalse(outcome["ok"], name)
            self.assertFalse(outcome["released"], name)
            self.assertEqual(outcome["trusted"]["wrongReason"], ["namespace-net"])

    def test_the_forced_denial_needs_its_own_reason(self):
        original = camp._always_refuse
        camp._always_refuse = lambda: (_ for _ in ()).throw(rp.Refusal("something else broke"))
        self.addCleanup(lambda: setattr(camp, "_always_refuse", original))
        outcome = camp.run_case(self.case("negative-forced-preflight-denial"), self.ops)
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["trusted"]["wrongReason"], ["forced-denial"])

    def test_an_early_exit_must_be_the_stand_ins_own_exit_status(self):
        """F-2: a launcher that fails early (status 1) does not satisfy the early-exit control; the stand-in's own is 4."""
        class Launcher(FakeOps):
            def argv(self, mode, isolated, mounted=True):
                return ["/usr/bin/false"]

        failing = camp.run_case(self.case("negative-early-exit"), Launcher(self.tmp, scripted))
        self.assertFalse(failing["ok"])
        self.assertTrue(any("exit status 1, expected 4" in p for p in failing["problems"]))
        genuine = camp.run_case(self.case("negative-early-exit"), self.ops)
        self.assertEqual((genuine["problems"], genuine["exitCode"]), ([], 4))

    def test_a_missing_handshake_needs_a_live_campaign_process_at_the_refusal(self):
        class NoProcess(FakeOps):
            def processes(self):
                return []

        outcome = camp.run_case(self.case("negative-missing-handshake"), NoProcess(self.tmp, scripted))
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["processAtRefusal"], 0)
        genuine = camp.run_case(self.case("negative-missing-handshake"), self.ops)
        self.assertEqual((genuine["problems"], genuine["processAtRefusal"]), ([], 1))

    def test_an_unexpected_driver_exception_leaves_failure_evidence_and_a_nonzero_status(self):
        import json
        from unittest import mock

        path = os.path.join(self.tmp, "driver-evidence.json")
        with mock.patch.object(camp, "_main", side_effect=ValueError("bad json from a helper")):
            self.assertEqual(camp.main(["--evidence", path]), 1)
        record = json.load(open(path, encoding="utf-8"))
        self.assertEqual((record["status"], record["failures"]), ("failed", ["driver-exception"]))
        self.assertIn("ValueError", record["driverException"])
        with mock.patch.object(camp, "_main", side_effect=ValueError("again")):
            self.assertEqual(camp.main(["--evidence", path]), 1)  # an existing evidence file is never overwritten
        with mock.patch.object(camp, "_main", side_effect=KeyError("no evidence argument")):
            self.assertEqual(camp.main([]), 1)

    def test_a_positive_case_with_a_failed_check_fails_and_is_denied(self):
        failing = FakeOps(self.tmp, lambda last: dict(scripted(last), credentials={"ok": False, "detail": "uid mismatch"}))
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

    def test_a_required_claim_that_is_missing_unreadable_or_foreign_fails_the_case(self):
        class Missing(FakeOps):
            def read_claims(self):
                raise rp.Refusal("the claims file cannot be opened: ENOENT")

        outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), Missing(self.tmp, scripted))
        self.assertFalse(outcome["ok"])  # ENOENT is never proof that a forged claim was ignored
        self.assertIn("unreadable", outcome["claimStatus"])

        class Foreign(FakeOps):
            def read_claims(self):
                return {"mode": "normal"}

        self.assertTrue(any("does not belong" in p for p in camp.run_case(self.case("negative-forged-claim-not-isolated"), Foreign(self.tmp, scripted))["problems"]))

        class NotForged(FakeOps):
            def read_claims(self):
                return {"mode": "forge", "verdict": "failed"}

        self.assertTrue(any("forged success" in p for p in camp.run_case(self.case("negative-forged-claim-not-isolated"), NotForged(self.tmp, scripted))["problems"]))

    def test_no_claim_is_read_while_a_campaign_process_remains(self):
        read = []

        class Alive(FakeOps):
            def read_claims(self):
                read.append(1)
                return super().read_claims()

        outcome = camp.run_case(self.case("positive-isolated"), Alive(self.tmp, scripted, leftover=[4242]))
        self.assertFalse(outcome["ok"])
        self.assertEqual(read, [])
        self.assertTrue(outcome["claimStatus"].startswith("not-collected"))

    def test_end_to_end_claims_survive_a_cleanup_that_really_removes_the_runtime_directory(self):
        """The regression for M-1. With the previous order (claims collected AFTER the cleanup, one shared file reset
        at the start of every case) the positive and forged claims were gone."""
        report = camp.run_campaign(self.ops, {"staging": {"ok": True, "detail": ""}}, self.removing_cleanup())
        self.assertEqual((report["status"], report["failures"]), ("passed", []))
        self.assertFalse(os.path.exists(self.tmp))  # the runtime directory was really removed
        by_name = {o["case"]: o for o in report["outcomes"]}
        positive, forged = by_name["positive-isolated"], by_name["negative-forged-claim-not-isolated"]
        self.assertEqual((positive["claimStatus"], positive["claim"]["mode"]), ("collected", "normal"))
        self.assertEqual((forged["claimStatus"], forged["claim"]["mode"], forged["claim"]["verdict"]), ("collected", "forge", "passed"))
        self.assertTrue(forged["trusted"]["ok"] and "namespace-net" in forged["trusted"]["failed"])  # rejected externally
        self.assertTrue(report["cleanup"]["ok"])
        # what the old order would have read: the directory is gone, so a post-cleanup read can only fail
        with self.assertRaises(rp.Refusal):
            self.ops.read_claims()
        for name in ("negative-not-isolated", "negative-forced-preflight-denial"):
            self.assertIsNone(by_name[name]["claim"])

    def test_each_case_keeps_its_own_claim_and_a_later_case_cannot_replace_it(self):
        report = camp.run_campaign(self.ops, {}, self.ok_cleanup)
        by_name = {o["case"]: o for o in report["outcomes"]}
        self.assertEqual(by_name["positive-isolated"]["claim"]["mode"], "normal")
        self.assertEqual(by_name["negative-forged-claim-not-isolated"]["claim"]["mode"], "forge")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "claims.json")) and by_name["negative-forced-preflight-denial"]["claim"])

    def test_a_claim_reader_failure_does_not_skip_cleanup(self):
        ran = []

        class Missing(FakeOps):
            def read_claims(self):
                raise rp.Refusal("unreadable")

        steps = [("terminate", lambda: ran.append("terminate"), ()), ("remove-runtime-data", lambda: ran.append("remove") or "removed", ("terminate",))]
        report = camp.run_campaign(Missing(self.tmp, scripted), {}, steps)
        self.assertEqual(ran, ["terminate", "remove"])
        self.assertEqual(report["status"], "failed")
        self.assertTrue(report["cleanup"]["ok"])

    def test_a_failed_setup_prevents_every_release_and_is_never_a_successful_negative_control(self):
        report = camp.run_campaign(self.ops, {"access-attempts": {"ok": False, "detail": "the dedicated user could read the marker"}}, self.ok_cleanup)
        self.assertFalse(report["released"])
        self.assertEqual(report["status"], "failed")
        self.assertIn("setup:access-attempts", report["failures"])
        by_name = {o["case"]: o for o in report["outcomes"]}
        for name in ("positive-isolated", "negative-forged-claim-not-isolated"):
            self.assertFalse(by_name[name]["released"], name)
            self.assertFalse(by_name[name]["ok"], name)
            self.assertTrue(any("release withheld" in p for p in by_name[name]["problems"]), name)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "claims.json")))  # nothing ran

    def test_the_forged_stand_in_is_never_released_when_the_rejection_was_not_achieved(self):
        accepting = FakeOps(self.tmp, lambda last: dict(scripted((last[0], True, last[2]))))
        outcome = camp.run_case(self.case("negative-forged-claim-not-isolated"), accepting)
        self.assertFalse(outcome["released"])
        self.assertFalse(outcome["ok"])

    def test_the_full_campaign_passes_only_when_every_case_cleanup_and_setup_check_pass(self):
        report = camp.run_campaign(self.ops, {"staging": {"ok": True, "detail": ""}}, self.ok_cleanup)
        self.assertEqual((report["status"], report["failures"]), ("passed", []))
        self.assertEqual(len(report["outcomes"]), len(camp.CASES))
        bad_cleanup = camp.run_campaign(self.ops, {}, [("terminate", lambda: (_ for _ in ()).throw(rp.Refusal("x")), ())])
        self.assertEqual((bad_cleanup["status"], bad_cleanup["failures"]), ("failed", ["cleanup"]))

    def test_a_campaign_that_ran_fewer_cases_than_planned_is_incomplete(self):
        report = camp.run_campaign(self.ops, {}, self.ok_cleanup, cases=camp.CASES[:2])
        self.assertEqual(report["status"], "failed")
        self.assertIn("incomplete", report["failures"])

    def test_an_unexpected_exception_in_a_case_is_a_recorded_failure_not_a_crash(self):
        class Exploding(FakeOps):
            def argv(self, mode, isolated, mounted=True):
                raise ValueError("boom")

        report = camp.run_campaign(Exploding(self.tmp, scripted), {}, self.ok_cleanup)
        self.assertEqual(report["status"], "failed")
        self.assertTrue(all("unexpected ValueError" in o["lifecycle"] for o in report["outcomes"]))

    def test_the_cleanup_plan_orders_and_gates_destructive_steps(self):
        class Ops2(FakeOps):
            staging = "/nonexistent"

            def processes(self):
                return [4242]

        steps = camp.cleanup_steps(Ops2(self.tmp, scripted), "digest", lambda: None, lambda: None, lambda: None, lambda: True, kill_group=lambda: None)
        self.assertEqual([s[0] for s in steps], ["terminate-processes", "no-residual-processes", "staging-unchanged", "remove-runtime-data", "remove-account", "remove-staging", "no-account-residue"])
        for name, _fn, needs in steps:
            if name.startswith("remove-"):
                self.assertIn("no-residual-processes", needs)
        self.assertIn("staging-unchanged", steps[5][2])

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
        self.assertEqual(camp.main(self.argv()), 1)

    def argv(self):
        return ["--evidence", "/x", "--runner-uid", "1001", "--runner-home", "/h", "--workspace", "/w", "--runner-temp", "/t", "--marker", "/m"] + [a for v in rp.FILE_COMMAND_VARIABLES for a in (f"--{v.lower().replace('_', '-')}", "/f")]

    def test_the_driver_refuses_before_creating_an_account_when_a_prerequisite_is_missing(self):
        """M-5: a pre-existing runtime directory, a missing campaign marker or an untrusted parent stop the run BEFORE
        useradd. Nothing unrelated is reused or deleted."""
        import pwd
        from unittest import mock

        staging = os.path.join(self.tmp, "stage")
        os.mkdir(staging)
        open(os.path.join(staging, camp.MARKER_FILE), "w").close()
        existing = os.path.join(self.tmp, "runtime")
        os.mkdir(existing)
        created = []
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(rp, "STAGING_ROOT", staging), \
                mock.patch.object(camp, "RUNTIME_DIR", existing), mock.patch.object(pwd, "getpwnam", side_effect=KeyError), \
                mock.patch("subprocess.run", side_effect=lambda *a, **k: created.append(a)):
            self.assertEqual(camp.main(self.argv()), 1)  # the runtime directory pre-exists
            os.rmdir(existing)
            self.assertEqual(camp.main(self.argv()), 1)  # its parent is not root-owned
            os.unlink(os.path.join(staging, camp.MARKER_FILE))
            self.assertEqual(camp.main(self.argv()), 1)  # no campaign marker
        self.assertEqual(created, [])  # useradd never ran

    def test_the_fallback_never_deletes_a_runtime_directory_it_does_not_own(self):
        import pwd
        from unittest import mock

        victim = os.path.join(self.tmp, "runtime")
        os.mkdir(victim)
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(camp, "RUNTIME_DIR", victim), \
                mock.patch.object(rp, "STAGING_ROOT", os.path.join(self.tmp, "no-stage")), mock.patch.object(pwd, "getpwnam", side_effect=KeyError):
            self.assertEqual(camp.fallback_cleanup(), 1)
        self.assertTrue(os.path.isdir(victim))


class CorrectedChecks(unittest.TestCase):
    def test_wait_exit_enforces_the_absolute_deadline_while_the_child_keeps_writing(self):
        script = "import sys,time;sys.stdout.write('READY\\n');sys.stdout.flush();sys.stdin.readline();\nwhile True:\n sys.stdout.write('x'*4096);sys.stdout.flush()"
        supervised = sv.Supervised([PY, "-I", "-c", script], {"PATH": "/usr/bin"}).start()
        try:
            supervised.wait_ready(10)
            supervised.release()
            started = time.monotonic()
            with self.assertRaises(rp.Refusal) as caught:
                supervised.wait_exit(1.0)
            self.assertIn("in time", str(caught.exception))
            self.assertLess(time.monotonic() - started, 5)
            self.assertLessEqual(len(supervised.drain_output()), sv.MAX_OUTPUT_BYTES)
            supervised.kill_group()
            supervised.child.wait(timeout=10)  # the child is really terminated after the timeout
            self.assertIsNotNone(supervised.child.returncode)
        finally:
            supervised.kill_group()
            supervised.close()

    def test_b1_reproduction_asserts_the_corrected_comparison_on_the_real_host_identity(self):
        import json

        host = "net:[4026531840]"
        refused = lambda argv, timeout=10: (0, json.dumps({"result": "refused", "error": "EACCES"}))
        same = lambda argv, timeout=10: (0, json.dumps({"result": "identity", "value": host}))
        result = camp._reproduce_b1(1500, 1500, host, refused)
        self.assertIn("reproduced", result["original"])
        self.assertIn("distinct identity accepted", result["corrected"])
        self.assertIn("not reproducible", camp._reproduce_b1(1500, 1500, host, same)["original"])
        for bad in (lambda a, timeout=10: (1, ""), lambda a, timeout=10: (0, "not json"), lambda a, timeout=10: (0, json.dumps({"result": "identity", "value": "net:[1]"})), lambda a, timeout=10: (0, json.dumps({"result": "weird"}))):
            with self.assertRaises(rp.Refusal):
                camp._reproduce_b1(1500, 1500, host, bad)
        with self.assertRaises(rp.Refusal):
            camp._reproduce_b1(1500, 1500, "", refused)  # the supervisor could not obtain the host identity

    def test_the_corrected_comparison_assertion_fails_when_the_checker_regresses(self):
        from unittest import mock

        with mock.patch.object(rp, "check_namespace_isolated", lambda host, target: {"host": host, "target": target}):
            with self.assertRaises(rp.Refusal):
                camp._assert_namespace_logic("net:[10]")  # a checker that accepts equal evidence is caught

    def test_the_namespace_helper_reports_identity_or_refusal(self):
        proc = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", proc]))
        os.makedirs(os.path.join(proc, "1", "ns"))
        os.symlink("net:[7]", os.path.join(proc, "1", "ns", "net"))
        self.assertEqual(rp.namespace_read_attempt("1", "net", proc), {"result": "identity", "value": "net:[7]"})
        self.assertEqual(rp.namespace_read_attempt("2", "net", proc)["result"], "refused")

    def test_the_socket_policy_control_uses_real_synthetic_sockets_and_leaves_nothing_behind(self):
        from unittest import mock

        before = {n for n in os.listdir("/tmp") if n.startswith("sp-sockctl-")}
        self.assertEqual(camp._socket_policy_control(os.getuid() + 7000, 65000), "prohibited refused, protected accepted")
        self.assertEqual({n for n in os.listdir("/tmp") if n.startswith("sp-sockctl-")}, before)
        with mock.patch.object(rp, "enforce_sockets", lambda *a, **k: {"sockets": 1, "acceptedExposure": {}}):
            with self.assertRaises(rp.Refusal):  # a policy that accepts the prohibited socket fails the control
                camp._socket_policy_control(os.getuid() + 7000, 65000)

    def test_bytecode_in_the_trusted_staging_tree_is_detected(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", tmp]))
        self.assertEqual(camp._no_bytecode(tmp), "none")
        os.mkdir(os.path.join(tmp, "__pycache__"))
        with self.assertRaises(rp.Refusal):
            camp._no_bytecode(tmp)

    def test_privileged_invocations_use_explicit_interpreters_and_never_write_bytecode(self):
        source = open(os.path.join(HERE, "browser_standin_campaign.py"), encoding="utf-8").read()
        self.assertNotIn('"python3"', source)  # no PATH or secure_path resolution of the interpreter
        self.assertIn('"/usr/bin/python3", "-B", "-I"', source)
        text = open(os.path.join(HERE, "..", "..", ".github/workflows/standin-campaign.yml"), encoding="utf-8").read()
        for line in text.splitlines():
            if "browser_standin_campaign.py" in line and "sudo" in line:
                self.assertIn("sudo /usr/bin/python3 -B -I", line)
        self.assertNotIn("sudo python3", text)


class MountBoundary(unittest.TestCase):
    """The private mount namespace with an empty /run. Local tests with fake /proc trees and harmless local sockets: they
    show the logic of the checks and of the launch line, not that any Linux kernel behaves as assumed."""

    def setUp(self):
        self.proc = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.proc]))

    # ---- mountinfo -----------------------------------------------------------------------------------------------
    def test_a_private_read_only_tmpfs_over_run_with_nothing_below_it_is_accepted(self):
        self.assertEqual(rp.check_mount_topology(PRIVATE_MOUNTINFO)["tmpfsId"], 30)

    def test_the_top_mount_at_run_is_what_counts_not_the_covered_host_mount(self):
        covered = "15 20 0:20 / /run rw,nosuid - tmpfs tmpfs rw\n16 15 0:21 / /run/user/1001 rw - tmpfs tmpfs rw\n"
        stacked = PRIVATE_MOUNTINFO.replace("30 20 0:25", "30 15 0:25")  # the private tmpfs sits ON the host's /run mount
        self.assertEqual(rp.check_mount_topology(covered + stacked)["tmpfsId"], 30)

    def test_the_stack_is_read_by_parentage_not_by_mount_id_order(self):
        """R-2: ids are recycled, so the private tmpfs may have a SMALLER id than the host /run mount it covers."""
        text = (
            "20 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
            "25 20 0:20 / /run rw,nosuid - tmpfs tmpfs rw\n"
            "26 25 0:21 / /run/user/1001 rw - tmpfs tmpfs rw\n"
            "12 25 0:25 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=64k\n"
        )
        self.assertEqual(rp.check_mount_topology(text)["tmpfsId"], 12)
        with self.assertRaises(rp.Refusal):  # two /run mounts with no stacking relation are ambiguous
            rp.check_mount_topology(text.replace("12 25 0:25", "12 20 0:25"))
        with self.assertRaises(rp.Refusal):  # the host's writable /run on top of the tmpfs is not private
            rp.check_mount_topology(text + "13 12 0:30 / /run rw - tmpfs tmpfs rw\n")

    def test_every_way_the_private_view_can_be_missing_or_leaky_is_refused(self):
        base = PRIVATE_MOUNTINFO
        for broken in (
            base.replace("30 20 0:25 / /run ro,nosuid,nodev,noexec - tmpfs", "30 20 0:25 / /other ro,nosuid,nodev,noexec - tmpfs"),  # nothing at /run
            base.replace(" ro,nosuid,nodev,noexec - tmpfs tmpfs", " ro,nosuid,nodev,noexec - ext4 /dev/sdb1"),  # not tmpfs
            base.replace("/run ro,nosuid", "/run rw,nosuid"),  # writable
            base.replace("nosuid,nodev,noexec - tmpfs tmpfs", "nodev,noexec - tmpfs tmpfs"),  # suid allowed
            base.replace("nodev,noexec - tmpfs tmpfs", "noexec - tmpfs tmpfs"),  # devices allowed
            base.replace("noexec - tmpfs tmpfs", "- tmpfs tmpfs", 1).replace("ro,nosuid,nodev,- tmpfs", "ro,nosuid,nodev - tmpfs"),  # exec allowed
            base + "31 30 0:30 / /run/sub rw - tmpfs tmpfs rw\n",  # a mount below the private tmpfs
            base.replace("20 1 8:1 / / rw,relatime - ext4", "20 1 8:1 / / rw,relatime shared:1 - ext4"),  # propagates out
            base.replace("21 20 0:5 / /proc rw,nosuid,nodev,noexec,relatime - proc", "21 20 0:5 / /proc rw,nosuid,nodev,noexec,relatime master:2 - proc"),  # imports
            "",
            "garbage\n",
        ):
            with self.assertRaises(rp.Refusal, msg=broken):
                rp.check_mount_topology(broken)

    def test_the_host_mount_table_comparison_ignores_ids_but_not_content(self):
        a = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n21 20 0:5 / /proc rw - proc proc rw\n"
        b = "120 100 8:1 / / rw - ext4 /dev/sda1 rw\n121 120 0:5 / /proc rw - proc proc rw\n"
        self.assertEqual(rp.normalize_mounts(a), rp.normalize_mounts(b))
        self.assertNotEqual(rp.normalize_mounts(a), rp.normalize_mounts(b + "122 120 0:9 / /run rw - tmpfs tmpfs rw\n"))

    # ---- resolution and scanning in the process's own view ---------------------------------------------------------
    def make_view(self):
        view = os.path.join(self.proc, "root")
        for d in ("run", "tmp", "dev", "etc", "var", "elsewhere"):
            os.makedirs(os.path.join(view, d))
            os.chmod(os.path.join(view, d), 0o755)
        os.chmod(view, 0o755)
        return view

    def test_an_absolute_link_in_the_view_restarts_at_the_views_root_not_the_hosts(self):
        view = self.make_view()
        os.symlink("/elsewhere", os.path.join(view, "var", "run"))  # absolute: must resolve under the VIEW
        self.assertEqual(rp.view_resolve(view, "/var/run"), "/elsewhere")
        with self.assertRaises(rp.Refusal):
            os.symlink("/run", os.path.join(view, "elsewhere", "loop"))
            os.symlink("/elsewhere/loop", os.path.join(view, "elsewhere", "loop2"))
            os.unlink(os.path.join(view, "elsewhere", "loop"))
            os.symlink("/elsewhere/loop2", os.path.join(view, "elsewhere", "loop"))
            rp.view_resolve(view, "/elsewhere/loop")

    def test_the_run_alias_must_resolve_to_run_in_the_view(self):
        view = self.make_view()
        self.assertEqual(rp.check_run_alias(view), "absent")
        os.symlink("../run", os.path.join(view, "var", "run"))
        self.assertEqual(rp.check_run_alias(view), "/run")
        os.unlink(os.path.join(view, "var", "run"))
        os.symlink("../elsewhere", os.path.join(view, "var", "run"))
        with self.assertRaises(rp.Refusal):
            rp.check_run_alias(view)

    def bind_socket(self, path, mode=0o666):
        import socket

        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        cwd = os.getcwd()
        os.chdir(os.path.dirname(path))
        try:
            sock.bind(os.path.basename(path))
        finally:
            os.chdir(cwd)
        os.chmod(path, mode)

    def test_the_socket_scan_reads_the_processs_view_and_names_in_view_paths(self):
        view = self.make_view()
        self.bind_socket(os.path.join(view, "elsewhere", "x.sock"))
        os.makedirs(os.path.join(view, "var", "lib"))
        os.chmod(os.path.join(view, "var", "lib"), 0o755)
        self.bind_socket(os.path.join(view, "var", "lib", "y.sock"))
        with self.assertRaises(rp.Refusal) as caught:
            rp.enforce_sockets_in_view(view, ("/run", "/tmp", "/dev", "/etc", "/var"), 1500, 1500, accepted={})
        self.assertIn("/var/lib/y.sock", str(caught.exception))
        self.assertNotIn(view, str(caught.exception))  # the supervisor's own prefix never reaches the verdict
        self.assertNotIn("/elsewhere/x.sock", str(caught.exception))  # outside the scanned roots: the roots decide, not luck

    def test_an_empty_private_run_has_nothing_to_report_and_a_protected_socket_is_not_usable(self):
        view = self.make_view()
        self.assertEqual(rp.enforce_sockets_in_view(view, rp.SOCKET_ROOTS, 1500, 1500, accepted={})["sockets"], 0)
        self.bind_socket(os.path.join(view, "tmp", "z.sock"), 0o600)  # owned by the test user, not by uid 1500
        self.assertEqual(rp.enforce_sockets_in_view(view, rp.SOCKET_ROOTS, 1500, 1500, accepted={})["sockets"], 1)

    def test_a_missing_required_root_in_the_view_is_a_refusal_but_an_optional_one_is_not(self):
        view = self.make_view()
        os.rmdir(os.path.join(view, "etc"))
        with self.assertRaises(rp.Refusal):
            rp.enforce_sockets_in_view(view, rp.SOCKET_ROOTS, 1500, 1500, accepted={})
        os.mkdir(os.path.join(view, "etc"))
        self.assertIn("/home", rp.enforce_sockets_in_view(view, rp.SOCKET_ROOTS, 1500, 1500, accepted={})["absentRoots"])

    def test_a_directory_the_identity_cannot_traverse_is_not_walked_and_its_sockets_are_unreachable(self):
        view = self.make_view()
        hidden = os.path.join(view, "var", "private")
        os.makedirs(hidden)
        self.bind_socket(os.path.join(hidden, "s.sock"))
        os.chmod(hidden, 0o700)  # not traversable by uid 1500
        visited = []
        real_walk = rp.view_operations(view)["walk"]

        def spying(base, followlinks=False, onerror=None):
            for directory, dirs, files in real_walk(base, followlinks, onerror):
                visited.append(directory)
                yield directory, dirs, files

        ops = rp.view_operations(view)
        ops["walk"] = spying
        self.assertEqual(rp.enforce_sockets(["/var"], 1500, 1500, accepted={}, **ops)["sockets"], 0)
        self.assertNotIn("/var/private", visited)

    def test_the_synthetic_socket_connect_helper_reports_connected_or_the_errno(self):
        import socket

        path = os.path.join(self.proc, "c.sock")
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        cwd = os.getcwd()
        os.chdir(self.proc)
        try:
            server.bind("c.sock")
        finally:
            os.chdir(cwd)
        server.listen(2)
        self.assertEqual(rp.connect_attempt(path), {"result": "connected"})
        self.assertEqual(rp.connect_attempt(os.path.join(self.proc, "missing.sock")), {"result": "error", "errno": "ENOENT"})

    # ---- the trusted verdict ---------------------------------------------------------------------------------------
    def evaluate(self, identity, host=HOST):
        return sv.evaluate_standin(identity, host, 1500, 1500, 1001, self.proc)

    def test_a_process_in_the_host_mount_namespace_fails_with_the_host_namespace_reason(self):
        identity = full_proc(self.proc, mnt=HOST["mnt"])
        result = self.evaluate(identity)
        self.assertFalse(result["namespace-mnt"]["ok"])
        self.assertIn("in the host mount namespace", result["namespace-mnt"]["detail"])

    def test_missing_unreadable_or_malformed_mount_evidence_is_never_a_pass(self):
        identity = full_proc(self.proc)
        os.unlink(os.path.join(self.proc, "900", "mountinfo"))
        self.assertFalse(self.evaluate(identity)["mount-topology"]["ok"])
        os.unlink(os.path.join(self.proc, "900", "ns", "mnt"))
        self.assertFalse(self.evaluate(identity)["namespace-mnt"]["ok"])

    def test_a_process_whose_view_still_shows_host_sockets_fails_the_view_scan_not_a_host_scan(self):
        identity = full_proc(self.proc)
        view = os.path.join(self.proc, "900", "root")
        os.chmod(view, 0o755)
        for d in ("run", "tmp", "dev", "etc", "var"):
            os.chmod(os.path.join(view, d), 0o755)
        self.bind_socket(os.path.join(view, "run", "journal.sock"))
        result = self.evaluate(identity)
        self.assertFalse(result["sockets-view"]["ok"])
        self.assertIn("/run/journal.sock", result["sockets-view"]["detail"])

    def test_a_correctly_isolated_process_passes_the_mount_checks_too(self):
        identity = full_proc(self.proc)
        result = self.evaluate(identity)
        for name in ("namespace-mnt", "mount-topology", "run-alias", "sockets-view"):
            self.assertTrue(result[name]["ok"], (name, result[name]))

    # ---- launch line -----------------------------------------------------------------------------------------------
    def test_the_launch_line_mounts_the_private_run_before_dropping_privileges_and_only_for_mounted_cases(self):
        ops = camp.RealOps(1500, 1500, 1001, {"net": "net:[1]"})
        mounted = ops.argv("normal", True, True)
        plain = ops.argv("normal", True, False)
        self.assertIn("--mount", mounted)
        self.assertEqual(mounted[mounted.index("--propagation") + 1], "private")
        self.assertLess(mounted.index("--mount-proc"), mounted.index("--"))
        script_at = mounted.index("/bin/sh")
        self.assertLess(script_at, mounted.index("setpriv"))  # the mount runs as root, before the identity is dropped
        script = mounted[script_at + 2]
        self.assertEqual(script, 'set -e; /usr/bin/mount -t tmpfs -o ro,nosuid,nodev,noexec,mode=0755,size=64k tmpfs /run; exec "$@"')
        self.assertEqual(mounted[script_at + 3], "sh")
        self.assertEqual(mounted[script_at + 4], "setpriv")
        for flag in ("--mount", "--propagation", "--mount-proc", "/bin/sh", "/usr/bin/mount"):
            self.assertNotIn(flag, plain)
        self.assertIn("--bounding-set=-all", mounted)
        self.assertIn("--no-new-privs", mounted)
        self.assertEqual(mounted[mounted.index("--net") - 1] if "--net" in mounted else None, "--kill-child")

    def test_the_private_run_script_is_a_constant_with_no_interpolated_data(self):
        for argv in (camp.RealOps(1500, 1500, 1001, {"net": "net:[1]; touch /x"}).argv("normal; id", True, True),):
            scripts = [a for a in argv if "/usr/bin/mount" in a]
            self.assertEqual(scripts, [camp.PRIVATE_RUN_SHELL[2]])
            self.assertNotIn("touch", scripts[0])
        self.assertNotIn("{", camp.PRIVATE_RUN_SHELL[2])

    # ---- the campaign: the seventh case and the cleanup ------------------------------------------------------------
    def test_the_mount_negative_control_is_a_mandatory_case_with_the_host_mount_reason(self):
        names = [c.name for c in camp.CASES]
        self.assertEqual(len(camp.CASES), 7)
        case = camp.CASES[names.index("negative-not-mount-isolated")]
        self.assertEqual((case.mounted, case.isolated, case.expect, case.must_fail), (False, True, "reject", ("namespace-mnt",)))
        self.assertIn(("namespace-mnt", "in the host mount namespace"), case.why)
        for c in camp.CASES:
            if c.name != "negative-not-mount-isolated":
                self.assertTrue(c.mounted, c.name)

    def test_the_mount_negative_control_is_rejected_denied_and_needs_the_right_reason(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", tmp]))
        ops = FakeOps(tmp, scripted)
        case = next(c for c in camp.CASES if c.name == "negative-not-mount-isolated")
        outcome = camp.run_case(case, ops)
        self.assertEqual(outcome["problems"], [])
        self.assertEqual((outcome["released"], outcome["exitCode"]), (False, 3))
        self.assertTrue(set(outcome["trusted"]["failed"]) <= {"namespace-mnt", *camp.MOUNT_NEGATIVE_TOLERATED})

        def wrong(last):
            result = scripted(last)
            result["namespace-mnt"] = {"ok": False, "detail": "the target mount namespace identity is missing or malformed"}
            return result

        self.assertFalse(camp.run_case(case, FakeOps(tmp, wrong))["ok"])

        def accepted(last):  # the supervisor wrongly accepts the host view
            return scripted((last[0], last[1], True))

        self.assertFalse(camp.run_case(case, FakeOps(tmp, accepted))["ok"])

    def test_a_mount_failure_in_a_mounted_case_withholds_release(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", tmp]))
        for broken in ("namespace-mnt", "mount-topology", "sockets-view", "mount-hides-synthetic-socket"):
            def scripted_broken(last, broken=broken):
                result = scripted(last)
                result[broken] = {"ok": False, "detail": "unexpected"}
                return result

            for name in ("positive-isolated", "negative-forged-claim-not-isolated"):
                case = next(c for c in camp.CASES if c.name == name)
                outcome = camp.run_case(case, FakeOps(tmp, scripted_broken))
                self.assertFalse(outcome["released"], (name, broken))
                self.assertFalse(outcome["ok"], (name, broken))

    def test_the_cleanup_plan_checks_namespaces_host_mounts_and_removes_the_control_socket(self):
        class Ops2(FakeOps):
            staging = "/nonexistent"

            def namespace_residue(self):
                return "none"

            def host_mounts_unchanged(self):
                return "same"

            def remove_mount_control(self):
                return "removed"

        steps = camp.cleanup_steps(Ops2(self.proc, scripted), "d", lambda: None, lambda: None, lambda: None, lambda: True, kill_group=lambda: None)
        names = [s[0] for s in steps]
        for needed in ("no-namespace-residue", "host-mounts-unchanged", "remove-mount-control"):
            self.assertIn(needed, names)
        by = {s[0]: s[2] for s in steps}
        self.assertIn("no-residual-processes", by["no-namespace-residue"])
        self.assertIn("no-namespace-residue", by["host-mounts-unchanged"])

    def real_ops(self):
        ops = camp.RealOps(1500, 1500, 1001, HOST, proc_root=self.proc)
        return ops

    def test_a_process_that_still_holds_a_campaign_mount_namespace_fails_the_residue_step(self):
        ops = self.real_ops()
        ops.seen_mount_namespaces.add("mnt:[30]")
        self.assertEqual(ops.namespace_residue()["namespacesSeen"], 1)
        full_proc(self.proc, pid=901)  # its mnt link is mnt:[30]
        with self.assertRaises(rp.Refusal):
            ops.namespace_residue()

    def test_the_launcher_of_a_case_that_never_reaches_inspection_is_noted_for_the_residue_check(self):
        """R-3: unshare holds the new mount namespace itself; a silent or early-exit case never reaches evaluate."""
        ops = self.real_ops()
        full_proc(self.proc, pid=950, mnt="mnt:[77]")

        class Child:
            pid = 950

            def poll(self):
                return None

        class Supervised:
            child = Child()

        ops.observe_launcher(Supervised())
        self.assertEqual(ops.seen_mount_namespaces, {"mnt:[77]"})
        Supervised.child.poll = lambda: 0  # an exited launcher holds nothing
        full_proc(self.proc, pid=951, mnt="mnt:[78]")
        Child.pid = 951
        ops.observe_launcher(Supervised())
        self.assertEqual(ops.seen_mount_namespaces, {"mnt:[77]"})
        host = full_proc(self.proc, pid=952, mnt=HOST["mnt"])
        Child.pid = 952
        Supervised.child.poll = lambda: None
        ops.observe_launcher(Supervised())
        self.assertEqual(ops.seen_mount_namespaces, {"mnt:[77]"})  # the host's own namespace is never recorded
        # and the case runner calls it for the real silent case, before the kill
        calls = []

        class Spy(FakeOps):
            def observe_launcher(self, supervised):
                calls.append(supervised.child is not None)

        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", tmp]))
        camp.run_case(next(c for c in camp.CASES if c.name == "negative-missing-handshake"), Spy(tmp, scripted))
        self.assertEqual(calls, [True])

    def test_the_stand_in_starts_in_the_root_directory_and_a_workspace_cwd_is_refused(self):
        """R-1: a held working directory inside the runner workspace would bypass the absolute-path protection evidence."""
        seen = {}

        def popen(argv, **kwargs):
            seen.update(kwargs)
            raise OSError("not started")

        with self.assertRaises(rp.Refusal):
            sv.Supervised(["/bin/true"], {}, popen=popen).start()
        self.assertEqual(seen.get("cwd"), "/")
        self.assertTrue(self.evaluate(full_proc(self.proc))["cwd"]["ok"])
        bad = self.evaluate(full_proc(self.proc, pid=960, cwd="/home/runner/work/signport/signport"))
        self.assertFalse(bad["cwd"]["ok"])
        self.assertIn("/home/runner/work", bad["cwd"]["detail"])
        identity = full_proc(self.proc, pid=961)
        os.unlink(os.path.join(self.proc, "961", "cwd"))
        self.assertFalse(self.evaluate(identity)["cwd"]["ok"])  # an unreadable working directory is no pass

    def test_the_host_mount_namespace_is_never_recorded_as_a_campaign_namespace(self):
        """Observed on the runner: the mount negative control runs IN the host namespace, which every host process holds."""
        ops = self.real_ops()
        identity = full_proc(self.proc, mnt=HOST["mnt"])
        ops.evaluate(identity, {})  # the checks themselves fail for the host namespace; the point is what is recorded
        self.assertEqual(ops.seen_mount_namespaces, set())
        ops.evaluate(full_proc(self.proc, pid=903, mnt="mnt:[31]"), {})
        self.assertEqual(ops.seen_mount_namespaces, {"mnt:[31]"})
        with self.assertRaises(rp.Refusal):  # pid 903 still holds the campaign namespace it was recorded in
            ops.namespace_residue()
        import shutil

        shutil.rmtree(os.path.join(self.proc, "903"))
        self.assertEqual(ops.namespace_residue()["namespacesSeen"], 1)  # gone: no holder, and the host's pids never count

    def test_a_changed_host_mount_table_fails_the_unchanged_step(self):
        ops = self.real_ops()
        os.makedirs(os.path.join(self.proc, "self"))
        open(os.path.join(self.proc, "self", "mountinfo"), "w").write("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
        ops.host_mounts_before = rp.normalize_mounts("90 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
        self.assertEqual(ops.host_mounts_unchanged(), {"mounts": 1})
        open(os.path.join(self.proc, "self", "mountinfo"), "a").write("21 20 0:9 / /run rw - tmpfs tmpfs rw\n")
        with self.assertRaises(rp.Refusal):
            ops.host_mounts_unchanged()

    def test_the_synthetic_socket_check_needs_the_enoent_inside_the_view(self):
        ops = self.real_ops()
        outcomes = iter([{"result": "error", "errno": "ENOENT"}])
        ops._connect_as_dedicated = lambda prefix: next(outcomes)
        self.assertEqual(ops._synthetic_socket_hidden(900), {"result": "error", "errno": "ENOENT"})
        for bad in ({"result": "connected"}, {"result": "error", "errno": "EACCES"}, {"result": "error", "errno": "ECONNREFUSED"}):
            ops._connect_as_dedicated = lambda prefix, bad=bad: bad
            with self.assertRaises(rp.Refusal):
                ops._synthetic_socket_hidden(900)

    def test_the_synthetic_socket_helper_output_is_validated(self):
        ops = self.real_ops()
        from unittest import mock

        for bad in ((1, ""), (0, "not json"), (0, '{"result": "connected", "extra": 1}'), (0, "[1]")):
            with mock.patch.object(rp, "run_command", return_value=bad):
                with self.assertRaises(rp.Refusal):
                    ops._connect_as_dedicated([])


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
