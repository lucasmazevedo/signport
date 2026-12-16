# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Behavioural controls for tools/ci/browser_runtime_prep.py with controlled substitutes (a fake /proc tree, stat
results, command output). They show the LOGIC fails closed; they do not show that any Linux isolation works: that
needs the separately authorized browser-free campaign. Nothing here starts a browser, loads AppArmor or needs root."""
import errno
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import browser_runtime_prep as rp  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
TEMPLATE = os.path.join(ROOT, "apps/extension/tests/browser/linux/signport-cft.apparmor.in")
HOST_NS = "net:[4026531840]"
OWN_NS = "net:[4026532999]"


def status(uid=1500, gid=1500, groups="", inh=0, prm=0, eff=0, bnd=0, amb=0, nnp=1, seccomp=0):
    return (
        f"Name:\tnode\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n"
        f"CapInh:\t{inh:016x}\nCapPrm:\t{prm:016x}\nCapEff:\t{eff:016x}\nCapBnd:\t{bnd:016x}\nCapAmb:\t{amb:016x}\n"
        f"NoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\n"
    )


def fake_proc(base, pid, ns_net=None):
    path = os.path.join(base, str(pid), "ns")
    os.makedirs(path, exist_ok=True)
    if ns_net is not None:
        os.symlink(ns_net, os.path.join(path, "net"))
    return base


class Namespaces(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def test_distinct_namespaces_are_accepted(self):
        proc = fake_proc(self.dir.name, 1, HOST_NS)
        fake_proc(proc, 4242, OWN_NS)
        host, own = rp.read_namespace(1, "net", proc), rp.read_namespace(4242, "net", proc)
        self.assertEqual(rp.check_namespace_isolated(host, own), {"host": HOST_NS, "target": OWN_NS})

    def test_same_namespace_is_refused(self):
        with self.assertRaises(rp.Refusal):
            rp.check_namespace_isolated(HOST_NS, HOST_NS)

    def test_unreadable_link_is_refused_not_passed(self):
        """The original defect: for an unprivileged user readlink fails, the comparison saw an empty value and passed."""
        proc = fake_proc(self.dir.name, 1, HOST_NS)
        with mock.patch("os.readlink", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(rp.Refusal) as caught:
                rp.read_namespace(1, "net", proc)
        self.assertIn("EACCES", str(caught.exception))

    def test_missing_link_malformed_and_empty_values_are_refused(self):
        proc = fake_proc(self.dir.name, 7)
        with self.assertRaises(rp.Refusal):
            rp.read_namespace(7, "net", proc)
        fake_proc(proc, 8, "garbage")
        with self.assertRaises(rp.Refusal):
            rp.read_namespace(8, "net", proc)
        fake_proc(proc, 9, "pid:[4026531836]")
        with self.assertRaises(rp.Refusal):
            rp.read_namespace(9, "net", proc)
        for host, own in (("", OWN_NS), (HOST_NS, ""), ("", ""), (None, OWN_NS), (HOST_NS, "x")):
            with self.assertRaises(rp.Refusal):
                rp.check_namespace_isolated(host, own)

    def test_process_that_terminated_early_is_refused(self):
        proc = fake_proc(self.dir.name, 1, HOST_NS)
        with self.assertRaises(rp.Refusal):
            rp.read_namespace(31337, "net", proc)  # the supervised pid no longer exists


LINK_LO = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"
NET_DEV_LO = "Inter-|   Receive\n face |bytes\n    lo: 0 0\n"
ROUTES4 = "local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1\nlocal 127.0.0.1 dev lo table local proto kernel scope host\nbroadcast 127.255.255.255 dev lo table local\n"
ROUTES6 = "::1 dev lo proto kernel metric 256 pref medium\nlocal ::1 dev lo table local proto kernel metric 0 pref medium\n"


class Network(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.net_dev = os.path.join(self.dir.name, "dev")
        open(self.net_dev, "w").write(NET_DEV_LO)

    def runner(self, link=LINK_LO, r4=ROUTES4, r6=ROUTES6, rc=0):
        def run(argv, timeout=10):
            if "link" in argv:
                return rc, link
            return rc, r4 if "-4" in argv else r6

        return run

    def inspect(self, **kw):
        return rp.inspect_network(self.runner(**kw), ip="/sbin/ip", net_dev=self.net_dev)

    def test_loopback_only_is_accepted_and_reports_the_state(self):
        result = self.inspect()
        self.assertEqual((result["interfaces"], result["loopbackUp"]), (["lo"], True))
        self.assertEqual(self.inspect(link="1: lo: <LOOPBACK> mtu 65536 state DOWN\n")["loopbackUp"], False)

    def test_external_interface_is_refused(self):
        with self.assertRaises(rp.Refusal):
            self.inspect(link=LINK_LO + "2: eth0: <BROADCAST,UP> mtu 1500\n")

    def test_the_per_namespace_table_must_agree(self):
        open(self.net_dev, "w").write(NET_DEV_LO + "  eth0: 1 1\n")
        with self.assertRaises(rp.Refusal):
            self.inspect()

    def test_command_failure_and_empty_output_are_refused_not_empty_success(self):
        for kwargs in ({"rc": 1}, {"link": ""}):
            with self.assertRaises(rp.Refusal):
                self.inspect(**kwargs)

    def test_route_failure_is_refused(self):
        calls = []

        def run(argv, timeout=10):
            calls.append(argv)
            return (0, LINK_LO) if "link" in argv else (2, "")

        with self.assertRaises(rp.Refusal):
            rp.inspect_network(run, ip="/sbin/ip", net_dev=self.net_dev)

    def test_unexpected_routes_are_refused(self):
        for bad in ("default via 10.0.0.1 dev eth0\n", "10.0.0.0/24 dev eth0 scope link\n", "192.168.0.0/16 via 127.0.0.1 dev lo\n", "blackhole 10.0.0.0/8\n"):
            with self.assertRaises(rp.Refusal, msg=bad):
                self.inspect(r4=ROUTES4 + bad)
            with self.assertRaises(rp.Refusal, msg=bad):
                self.inspect(r6=ROUTES6 + bad)

    def test_a_missing_ip_tool_is_refused(self):
        with self.assertRaises(rp.Refusal):
            rp.find_ip(exists=lambda p: False)
        self.assertEqual(rp.find_ip(exists=lambda p: p == "/usr/bin/ip"), "/usr/bin/ip")

    def test_real_command_runner_turns_a_missing_tool_into_a_refusal(self):
        with self.assertRaises(rp.Refusal):
            rp.run_command(["/nonexistent/ip", "link"])

    def test_probes_must_fail_for_want_of_a_route(self):
        def connector_for(outcome):
            def connect(family, host, port, timeout):
                if outcome == "ok":
                    return
                raise outcome

            return connect

        no_route = OSError(errno.ENETUNREACH, "unreachable")
        results = rp.probe_all(connector_for(no_route))
        self.assertEqual(set(results.values()), {"no-route"})
        rp.check_probes_isolated(results)
        for outcome in (OSError(errno.ECONNREFUSED, "refused"), socket.timeout(), "ok", OSError(errno.EPERM, "x")):
            with self.assertRaises(rp.Refusal):
                rp.check_probes_isolated(rp.probe_all(connector_for(outcome)))
        self.assertIn("168.63.129.16:32526", results)
        self.assertIn("2606:4700:4700::1111:443", results)

    def test_positive_control_is_required(self):
        with self.assertRaises(rp.Refusal):
            rp.check_positive_control({"1.1.1.1:443": "timeout", "8.8.8.8:53": "no-route"})
        reached = rp.check_positive_control({"1.1.1.1:443": "connected", "2606:4700:4700::1111:443": "no-route"})
        self.assertIn("unavailable", reached["ipv6"])
        both = rp.check_positive_control({"1.1.1.1:443": "connected", "2606:4700:4700::1111:443": "connected"})
        self.assertEqual(both["ipv6"], "reached")

    def test_listeners_are_reported(self):
        tcp = "  sl local_address rem_address st\n   0: 0100007F:1F90 00000000:0000 0A 0\n   1: 0100007F:1F91 0100007F:0001 01 0\n"
        for name in ("tcp", "tcp6", "udp", "udp6"):
            open(os.path.join(self.dir.name, name), "w").write("  sl local_address rem_address st\n")
        self.assertEqual(rp.listeners(self.dir.name), [])
        open(os.path.join(self.dir.name, "tcp"), "w").write(tcp)
        self.assertEqual(rp.listeners(self.dir.name), ["tcp:0100007F:1F90"])
        os.unlink(os.path.join(self.dir.name, "udp6"))
        with self.assertRaises(rp.Refusal):
            rp.listeners(self.dir.name)


class Descriptors(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def proc_with(self, pid, links):
        base = os.path.join(self.dir.name, str(pid), "fd")
        os.makedirs(base)
        for fd, target in links.items():
            os.symlink(target, os.path.join(base, str(fd)))
        return self.dir.name

    def test_expected_standard_descriptors_are_accepted(self):
        proc = self.proc_with(10, {0: "/dev/null", 1: "pipe:[123]", 2: "pipe:[124]"})
        self.assertEqual(rp.check_fds(rp.inventory_fds(10, proc)), [0, 1, 2])

    def test_unexpected_inherited_descriptor_is_refused(self):
        proc = self.proc_with(11, {0: "/dev/null", 1: "/dev/null", 2: "/dev/null", 3: "/home/runner/.credentials"})
        with self.assertRaises(rp.Refusal):
            rp.check_fds(rp.inventory_fds(11, proc))

    def test_an_extra_descriptor_is_refused_even_when_its_target_looks_harmless(self):
        proc = self.proc_with(13, {0: "/dev/null", 1: "/dev/null", 2: "/dev/null", 3: "/dev/null"})
        with self.assertRaises(rp.Refusal):
            rp.check_fds(rp.inventory_fds(13, proc))

    def test_sockets_and_unexpected_targets_are_refused(self):
        for links in ({0: "socket:[99]"}, {1: "/home/runner/work/out.log"}, {2: "anon_inode:[eventfd]"}):
            proc = self.proc_with(12 + len(links) + hash(str(links)) % 1000, links)
            pid = [p for p in os.listdir(proc) if p not in ("fd",)][-1]
            with self.assertRaises(rp.Refusal):
                rp.check_fds(rp.inventory_fds(pid, proc))

    def test_inspecting_another_process_adds_no_descriptor_to_it(self):
        """The defect was a shell listing its own descriptors, including the one opened to list them."""
        proc = self.proc_with(20, {0: "/dev/null", 1: "/dev/null", 2: "/dev/null"})
        before = rp.inventory_fds(20, proc)
        rp.check_fds(before)
        self.assertEqual(rp.inventory_fds(20, proc), before)

    def test_unreadable_inventory_is_refused(self):
        with self.assertRaises(rp.Refusal):
            rp.inventory_fds(99999, self.dir.name)
        with mock.patch("os.listdir", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(rp.Refusal):
                rp.inventory_fds(1, self.dir.name)


class Credentials(unittest.TestCase):
    def check(self, text, **kw):
        kw.setdefault("uid", 1500)
        kw.setdefault("gid", 1500)
        return rp.check_credentials(text, runner_uid=1001, **kw)

    def test_dedicated_identity_is_accepted(self):
        result = self.check(status())
        self.assertEqual((result["uid"], result["noNewPrivs"]), (1500, 1))

    def test_wrong_or_mixed_ids_are_refused(self):
        for text in (status(uid=0), status(uid=1001), status(gid=0)):
            with self.assertRaises(rp.Refusal):
                rp.check_credentials(text, 0 if "Uid:\t0" in text else 1001 if "Uid:\t1001" in text else 1500, 0 if "Gid:\t0" in text else 1500, runner_uid=1001)
        mixed = status().replace("Uid:\t1500\t1500\t1500\t1500", "Uid:\t1500\t1500\t0\t1500")
        with self.assertRaises(rp.Refusal):
            self.check(mixed)
        with self.assertRaises(rp.Refusal):
            self.check(status(uid=1500), uid=1600)

    def test_supplementary_groups_and_capabilities_are_refused(self):
        for text in (status(groups="999"), status(groups="1500"), status(prm=1), status(eff=1 << 21), status(inh=1), status(amb=1)):
            with self.assertRaises(rp.Refusal):
                self.check(text)

    def test_no_new_privs_and_seccomp_state(self):
        with self.assertRaises(rp.Refusal):
            self.check(status(nnp=0))
        with self.assertRaises(rp.Refusal):
            self.check(status(seccomp=2))

    def test_bounding_set_must_be_zero_and_no_record_only_policy_exists(self):
        with self.assertRaises(rp.Refusal):
            self.check(status(bnd=0x1FFFFFFFFFF))
        for policy in ("record", "", None, "ZERO"):
            with self.assertRaises(rp.Refusal):
                self.check(status(), bounding=policy)
        self.assertEqual(self.check(status())["capBnd"], f"{0:016x}")

    def test_missing_groups_field_and_malformed_fields_are_refused(self):
        without_groups = "".join(l + "\n" for l in status().splitlines() if not l.startswith("Groups"))
        for text in (without_groups, status().replace("Groups:\t", "Groups:\tabc"), status().replace("CapEff:\t0000000000000000", "CapEff:\t0"),
                     status() + "Uid:\t1500\t1500\t1500\t1500\n", status().replace("NoNewPrivs:", "NoNewPriv:")):
            with self.assertRaises(rp.Refusal):
                self.check(text)

    def test_negative_ids_and_the_runner_identity_are_refused(self):
        with self.assertRaises(rp.Refusal):
            rp.check_credentials(status(uid=1001), 1001, 1500, runner_uid=1001)

    def test_malformed_status_is_refused(self):
        for text in ("", "Uid:\tx\n", status().replace("NoNewPrivs:\t1\n", "")):
            with self.assertRaises(rp.Refusal):
                self.check(text)

    def test_user_namespace_must_be_the_initial_one(self):
        rp.check_uid_map("         0          0 4294967295\n")
        for text in ("0 1000 1\n", "", "1000 0 1\n"):
            with self.assertRaises(rp.Refusal):
                rp.check_uid_map(text)


class Environment(unittest.TestCase):
    def raw(self, **items):
        return b"".join(f"{k}={v}".encode() + b"\0" for k, v in items.items())

    def test_allow_listed_environment_is_accepted_and_values_are_not_reported(self):
        names = rp.check_environ(self.raw(HOME="/h", PATH="/usr/bin:/bin", TMPDIR="/t"))
        self.assertEqual(names, ["HOME", "PATH", "TMPDIR"])

    def test_every_forbidden_family_is_refused_by_name_without_echoing_values(self):
        for name in ("GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "RUNNER_TEMP", "INPUT_X", "LD_PRELOAD", "NODE_OPTIONS", "BASH_ENV", "SSH_AUTH_SOCK", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY", "AWS_SECRET_ACCESS_KEY"):
            with self.assertRaises(rp.Refusal) as caught:
                rp.check_environ(self.raw(HOME="/h", PATH="/usr/bin:/bin", **{name: "super-secret-value"}))
            self.assertNotIn("super-secret-value", str(caught.exception))
            self.assertIn(name, str(caught.exception))

    def test_path_duplicates_and_malformed_entries(self):
        for raw in (self.raw(PATH="/usr/local/bin:/usr/bin"), b"HOME=/a\0HOME=/b\0", b"NOEQUALS\0", b"\xff=1\0", b"A" * (1 << 17)):
            with self.assertRaises(rp.Refusal):
                rp.check_environ(raw)


class KernelPolicy(unittest.TestCase):
    def write(self, base, rel, value):
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").write(value)

    def test_policy_is_recorded_and_absent_knobs_are_not_assumed(self):
        with tempfile.TemporaryDirectory() as base:
            self.write(base, "sys/kernel/apparmor_restrict_unprivileged_userns", "1\n")
            self.write(base, "sys/user/max_user_namespaces", "62000\n")
            policy = rp.read_userns_policy(base)
            self.assertTrue(policy["profileRequired"])
            self.assertIsNone(policy["unprivileged_userns_clone"])  # does not exist on Ubuntu 24.04: recorded, not required
            self.assertEqual(policy["max_user_namespaces"], "62000")
            self.write(base, "sys/kernel/apparmor_restrict_unprivileged_userns", "0\n")
            self.assertFalse(rp.read_userns_policy(base)["profileRequired"])
            self.assertFalse(rp.read_userns_policy(os.path.join(base, "none"))["profileRequired"])


def st(mode, uid=0, gid=0):
    return types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


class Permissions(unittest.TestCase):
    def test_owner_group_other_without_supplementary_groups(self):
        self.assertTrue(rp.permission_allows(st(stat.S_IFREG | 0o600, 5, 5), 5, 9, 4))
        self.assertFalse(rp.permission_allows(st(stat.S_IFREG | 0o600, 5, 5), 6, 5, 4))
        self.assertTrue(rp.permission_allows(st(stat.S_IFREG | 0o060, 5, 5), 6, 5, 4))
        self.assertFalse(rp.permission_allows(st(stat.S_IFREG | 0o640, 5, 5), 6, 9, 4))
        self.assertTrue(rp.permission_allows(st(stat.S_IFREG | 0o604, 5, 5), 6, 9, 4))
        self.assertTrue(rp.permission_allows(st(stat.S_IFREG | 0o000, 5, 5), 0, 0, 7))

    def fake_lstat(self, table):
        def lstat(path):
            if path not in table:
                raise FileNotFoundError(path)
            return table[path]

        return lstat

    def test_protected_resources_unreachable_without_traversal(self):
        table = {
            "/": st(stat.S_IFDIR | 0o755),
            "/home": st(stat.S_IFDIR | 0o755),
            "/home/runner": st(stat.S_IFDIR | 0o750, 1001, 1001),
            "/home/runner/.ssh": st(stat.S_IFDIR | 0o755, 1001, 1001),
            "/home/runner/work": st(stat.S_IFDIR | 0o755, 1001, 1001),
        }
        lstat = self.fake_lstat(table)
        report = rp.check_protected([("/home/runner/.ssh", "no-read"), ("/home/runner/nothing", "no-write", False)], 1500, 1500, lstat)
        self.assertEqual(report["/home/runner/.ssh"], "protected")
        self.assertEqual(report["/home/runner/nothing"], "absent (optional)")
        table["/home/runner"] = st(stat.S_IFDIR | 0o755, 1001, 1001)
        with self.assertRaises(rp.Refusal):
            rp.check_protected([("/home/runner/.ssh", "no-read")], 1500, 1500, lstat)

    def test_a_required_protected_path_that_is_absent_is_a_refusal_not_a_pass(self):
        lstat = self.fake_lstat({"/": st(stat.S_IFDIR | 0o755)})
        for spec in (("/nonexistent", "no-write"), ("/nonexistent", "no-write", True)):
            with self.assertRaises(rp.Refusal):
                rp.check_protected([spec], 1500, 1500, lstat)
        for bad in (("relative", "no-write"), ("/x", "no-such-kind"), ("", "no-write")):
            with self.assertRaises(rp.Refusal):
                rp.check_protected([bad], 1500, 1500, lstat)

    def test_file_commands_must_not_be_writable(self):
        table = {
            "/": st(stat.S_IFDIR | 0o755),
            "/home": st(stat.S_IFDIR | 0o755),
            "/home/runner": st(stat.S_IFDIR | 0o755, 1001, 1001),
            "/home/runner/_temp": st(stat.S_IFDIR | 0o755, 1001, 1001),
            "/home/runner/_temp/set_env": st(stat.S_IFREG | 0o644, 1001, 1001),
        }
        spec = [("/home/runner/_temp/set_env", "no-write", True)]
        rp.check_protected(spec, 1500, 1500, self.fake_lstat(table))
        table["/home/runner/_temp/set_env"] = st(stat.S_IFREG | 0o666, 1001, 1001)
        with self.assertRaises(rp.Refusal):
            rp.check_protected(spec, 1500, 1500, self.fake_lstat(table))

    def test_a_symlink_in_the_chain_is_a_refusal_never_an_implicit_pass(self):
        """/var/run is a symlink to /run on Ubuntu. The old code answered "not reachable" for any link, so the path was
        reported protected without being evaluated. Now the unresolved path is refused; resolved paths are evaluated."""
        table = {"/": st(stat.S_IFDIR | 0o755), "/x": st(stat.S_IFLNK | 0o777), "/x/f": st(stat.S_IFREG | 0o666)}
        with self.assertRaises(rp.Refusal):
            rp.can_reach("/x/f", 1500, 1500, 2, self.fake_lstat(table))
        table2 = {"/": st(stat.S_IFDIR | 0o755), "/run": st(stat.S_IFDIR | 0o755), "/run/docker.sock": st(stat.S_IFSOCK | 0o666)}
        self.assertTrue(rp.can_reach("/run/docker.sock", 1500, 1500, 2, self.fake_lstat(table2)))
        with self.assertRaises(rp.Refusal):
            rp.check_protected([("/var/run/docker.sock", "no-write")], 1500, 1500, self.fake_lstat({"/": st(stat.S_IFDIR | 0o755), "/var": st(stat.S_IFDIR | 0o755), "/var/run": st(stat.S_IFLNK | 0o777), "/var/run/docker.sock": st(stat.S_IFSOCK | 0o666)}))


class Staging(unittest.TestCase):
    """Run as the current user standing in for the trusted owner; the real owner is root on the runner."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.base]))
        os.chmod(self.base, 0o755)
        self.me = os.getuid()
        self.root = os.path.join(self.base, "run")
        os.makedirs(os.path.join(self.root, "sub"), mode=0o755)
        for rel, mode in (("a", 0o644), ("sub/b", 0o755)):
            path = os.path.join(self.root, rel)
            open(path, "w").write("x")
            os.chmod(path, mode)
        os.chmod(self.root, 0o755)
        os.chmod(os.path.join(self.root, "sub"), 0o755)
        self.noxattr = lambda path, name: (_ for _ in ()).throw(OSError(errno.ENODATA, "none"))

    def check(self, **kw):
        # The runtime identity must be someone else: the owner always has write permission on its own files.
        kw.setdefault("uid", self.me + 7000)
        kw.setdefault("gid", 65000)
        return rp.check_staging(self.root, self.me, getxattr=self.noxattr, ancestors_from=self.base, **kw)

    def test_the_hierarchy_must_be_a_plain_canonical_path(self):
        with self.assertRaises(rp.Refusal):
            rp.check_staging("relative/path", self.me, 1, 1)

    def test_clean_tree_is_accepted_with_a_counted_inventory(self):
        original = rp.ATTACH_PATH
        rp.ATTACH_PATH = rp.re.compile(r"^/.*$")
        try:
            self.assertEqual(self.check()["entries"], 3)
        finally:
            rp.ATTACH_PATH = original

    def run_with_permissive_path(self, mutate):
        original = rp.ATTACH_PATH
        rp.ATTACH_PATH = rp.re.compile(r"^/.*$")
        try:
            mutate()
            with self.assertRaises(rp.Refusal):
                self.check()
        finally:
            rp.ATTACH_PATH = original

    def test_writable_symlink_setuid_capability_and_foreign_owner_are_refused(self):
        a = os.path.join(self.root, "a")
        self.run_with_permissive_path(lambda: os.chmod(a, 0o666))
        os.chmod(a, 0o644)
        self.run_with_permissive_path(lambda: os.chmod(a, 0o4755))
        os.chmod(a, 0o644)
        self.run_with_permissive_path(lambda: os.symlink("a", os.path.join(self.root, "link")))
        os.unlink(os.path.join(self.root, "link"))
        self.run_with_permissive_path(lambda: os.chmod(self.root, 0o775))
        os.chmod(self.root, 0o755)
        original, rp.ATTACH_PATH = rp.ATTACH_PATH, rp.re.compile(r"^/.*$")
        try:
            with self.assertRaises(rp.Refusal):
                rp.check_staging(self.root, self.me + 1, 7001, 65000, getxattr=self.noxattr, ancestors_from=self.base)
            with self.assertRaises(rp.Refusal):
                rp.check_staging(self.root, self.me, 7001, 65000, getxattr=lambda p, n: b"cap", ancestors_from=self.base)
        finally:
            rp.ATTACH_PATH = original

    def test_unreadable_for_the_runtime_identity_is_refused(self):
        self.run_with_permissive_path(lambda: os.chmod(os.path.join(self.root, "a"), 0o600))

    def test_staging_mode_plan_touches_only_the_two_owner_only_files(self):
        files = {"chrome-linux64/chrome": 0o755, "chrome-linux64/data.pak": 0o644, "chrome-linux64/deb.deps": 0o600, "chrome-linux64/rpm.deps": 0o600}
        self.assertEqual(rp.plan_staging_modes(files), [("chrome-linux64/deb.deps", 0o600, 0o644), ("chrome-linux64/rpm.deps", 0o600, 0o644)])
        for bad in ({"chrome-linux64/other": 0o600}, {"chrome-linux64/deb.deps": 0o640}, {"chrome-linux64/x": 0o664}, {"chrome-linux64/y": 0o4755}):
            with self.assertRaises(rp.Refusal):
                rp.plan_staging_modes(bad)

    def test_proposed_mode_change_leaves_content_identical(self):
        import hashlib

        path = os.path.join(self.root, "deb.deps")
        open(path, "wb").write(b"dependencies")
        os.chmod(path, 0o600)
        before = hashlib.sha256(open(path, "rb").read()).hexdigest()
        for _p, _old, new in rp.plan_staging_modes({"chrome-linux64/deb.deps": 0o600}):
            os.chmod(path, new)
        self.assertEqual(hashlib.sha256(open(path, "rb").read()).hexdigest(), before)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)


class Sockets(unittest.TestCase):
    """Harmless synthetic AF_UNIX sockets in a temporary directory; no real privileged service is contacted."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(lambda: (os.chmod(self.base, 0o755), subprocess.run(["rm", "-rf", self.base])))
        os.chmod(self.base, 0o755)
        self.other = os.getuid() + 7000

    def make(self, name, mode):
        path = os.path.join(self.base, name)
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(path)
        self.addCleanup(sock.close)
        os.chmod(path, mode)
        return path

    def test_a_usable_unlisted_socket_is_a_refusal(self):
        self.make("open.sock", 0o666)
        with self.assertRaises(rp.Refusal) as caught:
            rp.enforce_sockets([self.base], self.other, 65000, accepted={})
        self.assertIn("open.sock", str(caught.exception))

    def test_a_protected_socket_passes_and_an_accepted_one_is_reported_not_hidden(self):
        self.make("closed.sock", 0o600)
        allowed = self.make("allowed.sock", 0o666)
        report = rp.enforce_sockets([self.base], self.other, 65000, accepted={allowed: "synthetic accepted exposure"})
        self.assertEqual(report["sockets"], 2)
        self.assertEqual(report["acceptedExposure"], {allowed: "synthetic accepted exposure"})

    def test_an_untraversable_parent_hides_the_socket(self):
        sub = os.path.join(self.base, "sub")
        os.mkdir(sub)
        path = os.path.join(sub, "s.sock")
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(path)
        self.addCleanup(sock.close)
        os.chmod(path, 0o666)
        os.chmod(sub, 0o700)
        self.assertEqual(rp.enforce_sockets([self.base], self.other, 65000, accepted={}, walk=lambda r, followlinks=False, onerror=None: [(self.base, ["sub"], []), (sub, [], ["s.sock"])])["sockets"], 1)

    def test_a_scan_failure_is_a_refusal_not_an_empty_inventory(self):
        def failing_walk(root, followlinks=False, onerror=None):
            onerror(PermissionError(errno.EACCES, "denied", root))
            return iter(())

        with self.assertRaises(rp.Refusal):
            rp.enforce_sockets([self.base], self.other, 65000, accepted={}, walk=failing_walk)
        with self.assertRaises(rp.Refusal):
            rp.enforce_sockets([os.path.join(self.base, "missing")], self.other, 65000, accepted={})

    def test_the_default_policy_lists_every_accepted_exposure_with_a_reason(self):
        self.assertTrue(all(isinstance(v, str) and len(v) > 20 for v in rp.ACCEPTED_SOCKET_EXPOSURE.values()))
        self.assertNotIn("/run/docker.sock", rp.ACCEPTED_SOCKET_EXPOSURE)


class AppArmorProfile(unittest.TestCase):
    ROOT = "/var/lib/signport-run/cft/802495a3"

    def template(self):
        return open(TEMPLATE, encoding="utf-8").read()

    def test_exact_rules_are_rendered_for_a_valid_path(self):
        rendered = rp.render_profile(self.template(), self.ROOT, resolve=False)
        self.assertIn(f"profile signport-cft {self.ROOT}/chrome-linux64/chrome flags=(unconfined) {{", rendered)
        self.assertEqual(rendered.count("userns,"), 1)
        self.assertNotIn(rp.PLACEHOLDER, rendered)

    def test_hostile_paths_are_refused(self):
        bad = [
            "/var/lib/signport-run/a b", "/var/lib/signport-run/a\nb", "/var/lib/signport-run/a,b", '/var/lib/signport-run/a"b', "/var/lib/signport-run/@{x}",
            "/var/lib/signport-run/*", "/var/lib/signport-run/a?b", "/var/lib/signport-run/[a]", "/var/lib/signport-run/{a,b}", "/var/lib/signport-run/a^b",
            "/var/lib/signport-run//x", "/var/lib/signport-run/./x", "/var/lib/signport-run/../x", "/var/lib/signport-run/x/", "relative/x",
            "/opt/other/x", "/var/lib/signport-run", "/var/lib/signport-run/" + "a" * 300, "/var/lib/signport-run/a\x00b", "/var/lib/signport-run/é",
        ]
        for path in bad:
            with self.assertRaises(rp.Refusal, msg=repr(path)):
                rp.render_profile(self.template(), path, resolve=False)

    def test_the_path_must_be_the_resolved_path(self):
        with tempfile.TemporaryDirectory() as base:
            real = os.path.join(base, "real")
            os.makedirs(real)
            link = os.path.join(base, "link")
            os.symlink(real, link)
            with self.assertRaises(rp.Refusal):
                rp.validate_attach_path(link, staging_root=base)
            self.assertEqual(rp.validate_attach_path(os.path.realpath(real), staging_root=os.path.realpath(base)), os.path.realpath(real))

    def test_template_without_exactly_one_placeholder_or_with_extra_rules_is_refused(self):
        body = self.template()
        for broken in (body.replace(rp.PLACEHOLDER, "/x"), body + f"\n# {rp.PLACEHOLDER}\n", body.replace("userns,", "userns,\n  capability sys_admin,"), body.replace("userns,", "userns,\n  / rw,"), body.replace("flags=(unconfined)", "flags=(complain)")):
            with self.assertRaises(rp.Refusal):
                rp.render_profile(broken, self.ROOT, resolve=False)

    def test_cli_renders_and_refuses(self):
        script = os.path.join(HERE, "browser_runtime_prep.py")
        if os.path.realpath(rp.STAGING_ROOT) == rp.STAGING_ROOT:  # on macOS /var is a symlink: the positive CLI case needs Linux
            ok = subprocess.run([sys.executable, "-I", script, "render-profile", "--template", TEMPLATE, "--root", self.ROOT], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn(f"profile signport-cft {self.ROOT}/chrome-linux64/chrome", ok.stdout)
        bad = subprocess.run([sys.executable, "-I", script, "render-profile", "--template", TEMPLATE, "--root", "/var/lib/signport-run/a b"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stdout, "")


class Supervision(unittest.TestCase):
    def test_cleanup_confirms_an_empty_boundary_before_evidence_is_collected(self):
        events = []
        alive = {10, 11}

        def kill(pid):
            events.append(f"kill {pid}")
            alive.discard(pid)

        def collect():
            events.append("collect")
            return {"checks": {}}

        report = rp.supervise(lambda: events.append("run"), lambda: rp.cleanup_processes(lambda: sorted(alive), kill, lambda s: None, lambda: 0.0), collect)
        self.assertEqual(events, ["run", "kill 10", "kill 11", "collect"])
        self.assertEqual((report["runStatus"], report["cleanup"]["ok"]), ("completed", True))

    def test_a_late_child_is_killed_too(self):
        generations = [[10], [10, 12], [12], []]
        killed = []
        clock = iter([x * 0.1 for x in range(100)])

        def list_pids():
            return generations.pop(0) if generations else []

        result = rp.cleanup_processes(list_pids, killed.append, lambda s: None, lambda: next(clock))
        self.assertTrue(result["ok"])
        self.assertIn(12, killed)

    def test_failed_termination_blocks_evidence(self):
        collected = []
        clock = iter(x * 5.0 for x in range(100))
        stubborn = lambda: rp.cleanup_processes(lambda: [99], lambda pid: None, lambda s: None, lambda: next(clock), timeout=10)
        with self.assertRaises(rp.Refusal):
            rp.supervise(lambda: None, stubborn, lambda: collected.append(1) or {})
        self.assertEqual(collected, [])

    def test_interrupted_run_is_cleaned_up_and_recorded_as_interrupted(self):
        order = []

        def run():
            order.append("run")
            raise KeyboardInterrupt

        report = rp.supervise(run, lambda: order.append("cleanup") or {"ok": True, "remaining": []}, lambda: order.append("collect") or {})
        self.assertEqual(order, ["run", "cleanup", "collect"])
        self.assertTrue(report["runStatus"].startswith("interrupted:"))


class Evidence(unittest.TestCase):
    SHA = "a" * 40
    IDENTITY = {"archiveSha256": "b" * 64, "treeDigest": "c" * 64}

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def claims_file(self, content, name="claims.json"):
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else json.dumps(content).encode())
        return path

    def test_untrusted_claims_never_decide_the_status(self):
        claims = rp.read_untrusted_claims(self.dir.name, os.path.basename(self.claims_file({"isolation": "ok", "status": "passed", "sandbox": True})), trusted_ancestors=False)
        report = rp.build_report(self.SHA, self.IDENTITY, "stand-in-1", {"pid": 1}, {"credentials": {"ok": False, "detail": "x"}}, claims)
        self.assertEqual((report["status"], report["trusted"]["failed"]), ("failed", ["credentials"]))
        self.assertEqual(report["untrustedClaims"]["status"], "passed")  # reported, not believed
        self.assertEqual(rp.build_report(self.SHA, self.IDENTITY, "c", {}, {"a": {"ok": True}}, claims)["status"], "passed")
        self.assertEqual(rp.build_report(self.SHA, self.IDENTITY, "c", {}, {}, claims)["status"], "failed")

    def test_report_binds_candidate_and_identity(self):
        for sha in ("main", "a" * 39, "A" * 40):
            with self.assertRaises(rp.Refusal):
                rp.build_report(sha, self.IDENTITY, "c", {}, {}, {})
        with self.assertRaises(rp.Refusal):
            rp.build_report(self.SHA, {"archiveSha256": "x", "treeDigest": "c" * 64}, "c", {}, {}, {})

    def read(self, name="claims.json", **kw):
        kw.setdefault("trusted_ancestors", False)
        return rp.read_untrusted_claims(self.dir.name, name, **kw)

    def test_a_valid_bounded_claim_is_read_through_a_descriptor(self):
        self.claims_file({"a": [1, {"b": 2}]})
        self.assertEqual(self.read(expected_uid=os.getuid()), {"a": [1, {"b": 2}]})

    def test_hostile_claims_files_are_refused(self):
        for content in (b"not json", b"[1,2]", b'{"a": NaN}', b"\xff\xfe", b"x" * ((1 << 20) + 1), b"{" * 5000):
            self.claims_file(content)
            with self.assertRaises(rp.Refusal):
                self.read()
        deep = {"a": 0}
        for _ in range(20):
            deep = {"a": deep}
        self.claims_file(deep)
        with self.assertRaises(rp.Refusal):
            self.read()
        with self.assertRaises(rp.Refusal):
            self.read("missing.json")

    def test_symlink_fifo_directory_and_owner_are_refused(self):
        victim = self.claims_file({"secret": "host file"}, "victim.json")
        os.symlink(victim, os.path.join(self.dir.name, "link.json"))
        with self.assertRaises(rp.Refusal) as caught:
            self.read("link.json")
        self.assertIn("ELOOP", str(caught.exception))
        os.mkfifo(os.path.join(self.dir.name, "fifo.json"))
        with self.assertRaises(rp.Refusal) as caught:  # opened non-blocking: must not hang, must be refused as not regular
            self.read("fifo.json")
        self.assertIn("not a regular file", str(caught.exception))
        os.mkdir(os.path.join(self.dir.name, "dir.json"))
        with self.assertRaises(rp.Refusal):
            self.read("dir.json")
        self.claims_file({"a": 1})
        with self.assertRaises(rp.Refusal):
            self.read(expected_uid=os.getuid() + 1)
        for bad in ("../x", "a/b", "", ".", ".."):
            with self.assertRaises(rp.Refusal):
                self.read(bad)

    def test_a_replacement_between_listing_and_open_is_not_followed(self):
        """The old reader checked with lstat and opened by path. Here the path is swapped for a symlink right before
        the open; O_NOFOLLOW makes the open itself refuse, so there is no window to exploit."""
        target = self.claims_file({"ok": True})
        secret = self.claims_file({"secret": 1}, "secret.json")
        real_open = os.open

        def swapping_open(path, flags, *args, **kwargs):
            if path == "claims.json":
                os.unlink(os.path.join(self.dir.name, "claims.json"))
                os.symlink(secret, os.path.join(self.dir.name, "claims.json"))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch("os.open", swapping_open):
            with self.assertRaises(rp.Refusal):
                self.read()
        self.assertEqual(json.load(open(secret)), {"secret": 1})

    def test_claim_directory_ancestors_must_be_root_owned_and_not_writable(self):
        self.claims_file({"a": 1})  # the file itself is fine: only the untrusted ancestors may cause the refusal
        resolved = os.path.realpath(self.dir.name)  # no symlink among the ancestors: the refusal must come from ownership or mode
        with self.assertRaises(rp.Refusal) as caught:
            rp.read_untrusted_claims(resolved, "claims.json")
        self.assertIn("not trusted", str(caught.exception))
        self.assertEqual(rp.read_untrusted_claims(self.dir.name, "claims.json", trusted_ancestors=False), {"a": 1})
        rp.ancestors_trusted("/usr/bin") if os.path.isdir("/usr") and os.lstat("/usr").st_uid == 0 else None

    def test_the_module_never_executes_or_sources_anything_from_the_runtime(self):
        source = open(os.path.join(HERE, "browser_runtime_prep.py"), encoding="utf-8").read()
        code = "\n".join(l for l in source.splitlines() if not l.lstrip().startswith("#"))
        for forbidden in ("shell=True", "eval(", "exec(", "os.system", "importlib", "pickle", "yaml", "source "):
            self.assertNotIn(forbidden, code, forbidden)
        self.assertEqual(code.count("subprocess.run("), 1)  # one fixed place, never with runtime-chosen arguments


class SandboxAssessment(unittest.TestCase):
    def proc(self, pid, kind=None, uid=1500, nnp=1, apparmor="signport-cft (unconfined)", seccomp=0, extra=()):
        cmd = ["/var/lib/signport-run/cft/chrome-linux64/chrome", *extra] + ([f"--type={kind}"] if kind else [])
        return {"pid": pid, "cmdline": cmd, "uid": uid, "noNewPrivs": nnp, "apparmor": apparmor, "seccomp": seccomp, "namespaces": {"net": "net:[1]"}}

    def test_clean_tree_is_observed_not_passed_without_approved_expectations(self):
        tree = [self.proc(1), self.proc(2, "zygote"), self.proc(3, "renderer", seccomp=2)]
        result = rp.assess_sandbox(tree, expected_profile="signport-cft (unconfined)", runtime_uid=1500)
        self.assertEqual(result["verdict"], "observed-only")
        self.assertEqual({o["type"] for o in result["observations"]}, {"browser", "zygote", "renderer"})

    def test_definite_failures(self):
        good = [self.proc(1), self.proc(3, "renderer")]
        for mutated in (
            [self.proc(1, extra=("--no-sandbox",)), self.proc(3, "renderer")],
            [self.proc(1), self.proc(3, "renderer", extra=("--disable-namespace-sandbox",))],
            [self.proc(1), self.proc(3, "renderer", extra=("--single-process",))],
            [self.proc(1, uid=0), self.proc(3, "renderer")],
            [self.proc(1, nnp=0), self.proc(3, "renderer")],
            [self.proc(1, apparmor="unconfined"), self.proc(3, "renderer")],
            [self.proc(1)],
        ):
            self.assertEqual(rp.assess_sandbox(mutated, "signport-cft (unconfined)", 1500)["verdict"], "failed")
        self.assertEqual(rp.assess_sandbox(good, "signport-cft (unconfined)", 1500)["verdict"], "observed-only")

    def test_approved_expectations_are_evaluated(self):
        tree = [self.proc(1), self.proc(3, "renderer", seccomp=2)]
        expectations = {"renderer": {"seccomp": 2}}
        self.assertEqual(rp.assess_sandbox(tree, "signport-cft (unconfined)", 1500, expectations)["verdict"], "passed")
        self.assertEqual(rp.assess_sandbox([self.proc(1), self.proc(3, "renderer", seccomp=0)], "signport-cft (unconfined)", 1500, expectations)["verdict"], "failed")


def uncommented(path):
    """Workflow text without YAML comment lines, so a comment that warns against a token does not trip the check."""
    return "\n".join(l for l in open(path, encoding="utf-8").read().splitlines() if not l.lstrip().startswith("#"))


CAMPAIGN_WORKFLOW = "standin-campaign.yml"
BROWSER_WORKFLOW = "browser-campaign.yml"
CAMPAIGN_ONLY_TOKENS = ("browser_runtime_prep", "browser_standin", "fallback-cleanup")
BROWSER_ONLY_TOKENS = (*CAMPAIGN_ONLY_TOKENS, "signport-cft")


class Boundaries(unittest.TestCase):
    def test_nothing_in_the_active_workflows_references_the_runtime_preparation(self):
        directory = os.path.join(ROOT, ".github/workflows")
        for name in os.listdir(directory):
            text = uncommented(os.path.join(directory, name))
            for token in ("browser_runtime_prep", "preflight.sh", "signport-cft", "apparmor_parser", "setpriv", "unshare", "aa-exec", "SIGNPORT_BROWSER_", "launchPersistentContext", "pnpm run browser", "useradd", "NOPASSWD", "browser_standin", "nsenter", "fallback-cleanup"):
                if name == CAMPAIGN_WORKFLOW and token in CAMPAIGN_ONLY_TOKENS:
                    continue  # the workflow that runs the harmless stand-in campaign; see the next tests
                if name == BROWSER_WORKFLOW and token in BROWSER_ONLY_TOKENS:
                    continue  # the Browser campaign workflow; scoped by test_the_browser_workflow_is_tightly_scoped
                self.assertNotIn(token, text, (name, token))

    def test_active_triggers_are_exactly_the_reviewed_set(self):
        directory = os.path.join(ROOT, ".github/workflows")
        for name in os.listdir(directory):
            text = uncommented(os.path.join(directory, name))
            self.assertNotIn("pull_request_target", text, name)
            self.assertNotIn("workflow_run", text, name)
            self.assertNotIn("self-hosted", text, name)

    def test_only_the_campaign_workflow_runs_the_stand_in_and_it_is_tightly_scoped(self):
        directory = os.path.join(ROOT, ".github/workflows")
        referencing = [n for n in os.listdir(directory) if "browser_standin" in uncommented(os.path.join(directory, n))]
        self.assertEqual(sorted(referencing), sorted([BROWSER_WORKFLOW, CAMPAIGN_WORKFLOW]))  # the browser one stages the shared supervisor modules
        path = os.path.join(directory, CAMPAIGN_WORKFLOW)
        text = uncommented(path)
        self.assertIn("  pull_request:\n    paths:", text)
        self.assertNotIn("workflow_dispatch", text)
        self.assertNotIn("workflow_call", text)
        self.assertIn("runs-on: ubuntu-24.04", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)
        self.assertEqual(text.count("permissions:"), 2)
        self.assertNotIn("write", text.replace("write nothing", ""))
        for forbidden in ("run.mjs", "chrome-linux64/chrome ", "--no-sandbox", "apparmor_parser", "aa-exec", "browser_acquire", "playwright", "SIGNPORT_BROWSER_", "secrets.", "GITHUB_TOKEN", "upload-artifact", "actions/cache", "setpriv", "unshare", "nsenter", "useradd", "NOPASSWD", "approved-browser"):
            self.assertNotIn(forbidden, text, forbidden)
        for line in text.splitlines():
            if "sudo" in line and "python3" in line:
                self.assertIn("sudo /usr/bin/python3 -B -I /var/lib/signport-run/tools/ci/browser_standin_campaign.py", line)
        self.assertNotIn("sudo python3", text)
        for other in ("milestone-ci.yml", "quick-ci.yml", "targeted-ci.yml", "scaffold.yml"):
            self.assertNotIn("standin-campaign", uncommented(os.path.join(directory, other)), other)
            self.assertNotIn("browser-campaign", uncommented(os.path.join(directory, other)), other)

    def test_the_browser_workflow_is_tightly_scoped(self):
        text = uncommented(os.path.join(ROOT, ".github/workflows", BROWSER_WORKFLOW))
        self.assertIn("  pull_request:\n    paths:", text)
        for absent in ("workflow_dispatch", "workflow_call", "pull_request_target", "self-hosted", "secrets.", "GITHUB_TOKEN", "upload-artifact",
                       "actions/cache", "--no-sandbox", "NOPASSWD", "docker", "contents: write", "id-token"):
            self.assertNotIn(absent, text, absent)
        self.assertEqual(text.count("runs-on: ubuntu-24.04"), 2)
        self.assertEqual(text.count("persist-credentials: false"), 2)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)
        self.assertEqual(text.count("permissions:"), 3)  # workflow level and one block per job, all `contents: read`
        self.assertEqual(text.count("contents: read"), 3)
        self.assertEqual(text.count("pnpm install --frozen-lockfile --ignore-scripts"), 2)
        self.assertNotIn("sudo python3", text)
        allowed = ("sudo install", "sudo tee", "sudo chmod", "sudo cat", "sudo grep", "sudo /usr/bin/python3 -B -I /var/lib/signport-run/tools/ci/browser_")
        for line in text.splitlines():
            if "sudo " in line and not line.lstrip().startswith(("echo", "#", "- name:")):
                self.assertTrue(any(token in line for token in allowed), line)

    def test_only_the_execution_job_is_behind_the_protected_environment(self):
        text = uncommented(os.path.join(ROOT, ".github/workflows", BROWSER_WORKFLOW))
        prep, run = text.split("  browser-preparation:\n", 1)[1].split("  chromium-runtime:\n", 1)
        self.assertNotIn("environment:", prep)
        self.assertEqual(prep.count("--prepare-only"), 1)
        self.assertEqual(run.count("environment: browser-runtime"), 1)
        self.assertNotIn("--prepare-only", run)
        self.assertEqual(text.count("environment:"), 1)
        for other in os.listdir(os.path.join(ROOT, ".github/workflows")):
            if other != BROWSER_WORKFLOW:
                self.assertNotIn("browser-runtime", uncommented(os.path.join(ROOT, ".github/workflows", other)), other)

    def test_the_old_campaign_proposal_no_longer_exists(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, "apps/extension/tests/browser/linux/campaign.proposal.yml")))



if __name__ == "__main__":
    unittest.main()


class TrustedPathCapture(unittest.TestCase):
    """N-4: the protected resources come from values the trusted setup captured explicitly, resolved, never placeholders."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.base]))
        self.values = {}
        for name in ("runner_home", "workspace", "runner_temp"):
            os.mkdir(os.path.join(self.base, name))
            self.values[name] = os.path.join(self.base, name)
        os.mkdir(os.path.join(self.base, "fc"))
        for variable in rp.FILE_COMMAND_VARIABLES:
            path = os.path.join(self.base, "fc", variable.lower())
            open(path, "w").close()
            self.values[variable.lower()] = path

    def test_every_mandatory_value_becomes_a_resolved_specification(self):
        specs = rp.capture_trusted_paths(self.values)
        paths = {s[0]: s[1] for s in specs}
        self.assertEqual(paths[self.values["runner_home"]], "no-traverse")
        self.assertEqual(paths[self.values["github_env"]], "no-write")
        self.assertEqual(paths[os.path.join(self.base, "fc")], "no-write")  # the directory holding the file commands
        self.assertTrue(all(s[2] for s in specs))

    def test_a_missing_or_placeholder_value_is_a_refusal_never_a_nonexistent_path(self):
        for name in list(self.values):
            broken = dict(self.values)
            del broken[name]
            with self.assertRaises(rp.Refusal, msg=name):
                rp.capture_trusted_paths(broken)
        for bad in ("", "relative/path", "/nonexistent", None):
            broken = dict(self.values, github_env=bad)
            with self.assertRaises(rp.Refusal, msg=repr(bad)):
                rp.capture_trusted_paths(broken)

    def test_a_symlink_value_is_resolved_to_its_target(self):
        link = os.path.join(self.base, "envlink")
        os.symlink(self.values["github_env"], link)
        specs = rp.capture_trusted_paths(dict(self.values, github_env=link))
        self.assertIn(self.values["github_env"], [s[0] for s in specs])
        self.assertNotIn(link, [s[0] for s in specs])

    def test_the_resolved_paths_feed_check_protected_so_a_var_run_style_link_cannot_pass_vacuously(self):
        specs = rp.capture_trusted_paths(self.values)
        for spec in specs:
            self.assertEqual(os.path.realpath(spec[0]), spec[0])
        os.chmod(self.values["runner_home"], 0o700)
        os.chmod(self.values["workspace"], 0o700)
        os.chmod(self.base, 0o755)
        for variable in rp.FILE_COMMAND_VARIABLES:
            os.chmod(self.values[variable.lower()], 0o644)
        os.chmod(os.path.join(self.base, "fc"), 0o755)
        os.chmod(self.values["runner_temp"], 0o755)
        other = os.getuid() + 7000
        report = rp.check_protected(specs, other, 65000)
        self.assertTrue(all(v == "protected" for v in report.values()))
        os.chmod(self.values["github_env"], 0o666)
        with self.assertRaises(rp.Refusal):
            rp.check_protected(specs, other, 65000)


class StagingCompleteness(unittest.TestCase):
    """N-10 and N-11: complete traversal, links only by an explicit internal policy."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.base]), subprocess.run(["rm", "-rf", self.base])))
        os.chmod(self.base, 0o755)
        self.me = os.getuid()
        self.root = os.path.join(self.base, "run")
        os.makedirs(os.path.join(self.root, "pkg", "dep"), mode=0o755)
        for rel in ("a.js", "pkg/dep/index.js"):
            path = os.path.join(self.root, rel)
            open(path, "w").write("x")
            os.chmod(path, 0o644)
        for d in (self.root, os.path.join(self.root, "pkg"), os.path.join(self.root, "pkg", "dep")):
            os.chmod(d, 0o755)
        self.patch = mock.patch.object(rp, "ATTACH_PATH", rp.re.compile(r"^/.*$"))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.noxattr = lambda path, name: (_ for _ in ()).throw(OSError(errno.ENODATA, "none"))

    def check(self, **kw):
        kw.setdefault("uid", self.me + 7000)
        kw.setdefault("gid", 65000)
        return rp.check_staging(self.root, self.me, getxattr=self.noxattr, ancestors_from=self.base, **kw)

    def test_a_complete_tree_is_inventoried(self):
        self.assertEqual(self.check(), {"entries": 4, "links": 0})

    def test_an_unreadable_directory_fails_the_traversal_instead_of_being_skipped(self):
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        os.chmod(os.path.join(self.root, "pkg", "dep"), 0)
        with self.assertRaises(rp.Refusal):
            self.check()

    def test_a_failed_enumeration_callback_and_an_empty_tree_are_refusals(self):
        def failing(root, followlinks=False, onerror=None):
            onerror(OSError(errno.EIO, "io", root))
            return iter(())

        with self.assertRaises(rp.Refusal):
            self.check(walk=failing)
        empty = os.path.join(self.base, "empty")
        os.mkdir(empty, 0o755)
        with self.assertRaises(rp.Refusal):
            rp.check_staging(empty, self.me, 7001, 65000, getxattr=self.noxattr, ancestors_from=self.base)

    def test_special_files_runtime_writable_ancestors_and_foreign_owner_are_refused(self):
        os.mkfifo(os.path.join(self.root, "fifo"))
        with self.assertRaises(rp.Refusal):
            self.check()
        os.unlink(os.path.join(self.root, "fifo"))
        os.chmod(self.root, 0o777)
        with self.assertRaises(rp.Refusal):
            self.check()
        os.chmod(self.root, 0o755)
        with self.assertRaises(rp.Refusal):
            rp.check_staging(self.root, self.me + 1, 7001, 65000, getxattr=self.noxattr, ancestors_from=self.base)

    def test_links_are_refused_by_default(self):
        os.symlink("a.js", os.path.join(self.root, "link"))
        with self.assertRaises(rp.Refusal):
            self.check()

    def test_internal_relative_links_are_accepted_under_the_explicit_policy(self):
        os.symlink("../a.js", os.path.join(self.root, "pkg", "to-a"))
        os.symlink("dep", os.path.join(self.root, "pkg", "dirlink"))
        self.assertEqual(self.check(allow_internal_links=True), {"entries": 6, "links": 2})

    def test_escaping_absolute_broken_and_cyclic_links_are_refused_even_under_the_policy(self):
        outside = os.path.join(self.base, "outside.js")
        open(outside, "w").write("x")
        for name, target in (("escape", "../outside.js"), ("absolute", self.root + "/a.js"), ("broken", "nowhere"), ("loop-a", "loop-b")):
            link = os.path.join(self.root, name)
            os.symlink(target, link)
            if name == "loop-a":
                os.symlink("loop-a", os.path.join(self.root, "loop-b"))
            with self.assertRaises(rp.Refusal, msg=name):
                self.check(allow_internal_links=True)
            os.unlink(link)
            if name == "loop-a":
                os.unlink(os.path.join(self.root, "loop-b"))

    def test_a_link_with_the_wrong_owner_is_refused_even_under_the_policy(self):
        os.symlink("a.js", os.path.join(self.root, "owned-by-someone"))
        real = os.lstat

        def lstat(path):
            st = real(path)
            if path.endswith("owned-by-someone"):
                return types.SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid + 1, st_gid=st.st_gid)
            return st

        with self.assertRaises(rp.Refusal) as caught:
            self.check(allow_internal_links=True, lstat=lstat)
        self.assertIn("wrong owner", str(caught.exception))

    def test_the_inventory_digest_detects_content_mode_and_link_changes(self):
        base_digest, count = rp.staging_inventory(self.root)
        self.assertEqual(count, 4)
        self.assertEqual(rp.staging_inventory(self.root)[0], base_digest)
        open(os.path.join(self.root, "a.js"), "w").write("changed")
        self.assertNotEqual(rp.staging_inventory(self.root)[0], base_digest)
        open(os.path.join(self.root, "a.js"), "w").write("x")
        self.assertEqual(rp.staging_inventory(self.root)[0], base_digest)
        os.chmod(os.path.join(self.root, "a.js"), 0o755)
        self.assertNotEqual(rp.staging_inventory(self.root)[0], base_digest)
        os.chmod(os.path.join(self.root, "a.js"), 0o644)
        os.symlink("a.js", os.path.join(self.root, "new-link"))
        self.assertNotEqual(rp.staging_inventory(self.root)[0], base_digest)

    def test_access_attempts_only_ask_the_kernel_and_never_modify(self):
        path = os.path.join(self.root, "a.js")
        before = os.stat(path)
        result = rp.access_attempt(path, "write")
        self.assertEqual(set(result), {"path", "kind", "allowed"})
        self.assertEqual(os.stat(path).st_mtime_ns, before.st_mtime_ns)
        with self.assertRaises(rp.Refusal):
            rp.access_attempt("relative", "read")
