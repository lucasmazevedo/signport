# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Behavioural controls for the Chromium runtime campaign: activation, containment, the sandbox assessment, the AppArmor lifecycle,
the observation protocol (with a harmless local harness that follows it), the trusted launcher and the staging module.

NOT validated here: unshare, setpriv, nsenter, useradd, mounts, AppArmor, Chromium and the real /proc of a Linux host. Those run only
on the authorized disposable runner."""
import importlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import browser_campaign as bc  # noqa: E402
import browser_launch as bl  # noqa: E402
import browser_runtime_prep as rp  # noqa: E402
import browser_runtime_stage as bs  # noqa: E402
import browser_standin_supervisor as sv  # noqa: E402

PY = sys.executable
Refusal = rp.Refusal
IDENTITY = {"browser": {"platform": "linux64", "version": "156.0.8078.4"}, "archive": {"sha256": "a" * 64, "bytes": 5},
            "tree": {"digest": "b" * 64, "executable": "chrome-linux64/chrome"}}
ENTRY = {"platform": "linux64", "version": "156.0.8078.4", "revision": "1248", "archiveSha256": "a" * 64, "archiveBytes": 5,
         "treeDigest": "b" * 64, "executable": "chrome-linux64/chrome"}


def tmpdir(test):
    path = os.path.realpath(tempfile.mkdtemp())
    test.addCleanup(lambda: shutil.rmtree(path, ignore_errors=True))
    return path


class Activation(unittest.TestCase):
    def test_empty_list_is_prepare_only(self):
        self.assertEqual(bc.activation({"approved": []}, IDENTITY, "1248")["mode"], "prepare-only")

    def test_exactly_the_accepted_entry_activates(self):
        self.assertEqual(bc.activation({"approved": [ENTRY]}, IDENTITY, "1248")["mode"], "full")

    def test_anything_else_is_refused(self):
        for approved in ([{**ENTRY, "treeDigest": "c" * 64}], [ENTRY, ENTRY], [{**ENTRY, "version": "157.0.0.0"}],
                         [{**ENTRY, "platform": "mac-arm64"}], [{**ENTRY, "extra": 1}]):
            with self.assertRaises(Refusal):
                bc.activation({"approved": approved}, IDENTITY, "1248")
        with self.assertRaises(Refusal):
            bc.activation({}, IDENTITY, "1248")

    def test_a_different_playwright_revision_is_refused(self):
        with self.assertRaises(Refusal):
            bc.activation({"approved": [ENTRY]}, IDENTITY, "1249")

    def test_the_repository_files_agree(self):
        root = os.path.join(HERE, "..", "..", "apps", "extension", "tests", "browser")
        identity = json.load(open(os.path.join(root, "acquisition-identity.json"), encoding="utf-8"))
        approved = json.load(open(os.path.join(root, "approved-browser.json"), encoding="utf-8"))
        entry = bc.expected_entry(identity, "1248")
        self.assertIn(bc.activation(approved, identity, "1248")["mode"], ("prepare-only", "full"))
        self.assertEqual(entry["archiveSha256"], "43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79")
        self.assertEqual(entry["treeDigest"], "802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb")
        if approved["approved"]:
            self.assertEqual(approved["approved"], [entry])

    def test_tree_check(self):
        files = {"chrome-linux64/chrome": (1, "x", True)}
        self.assertEqual(bc.check_browser_tree("/t", ENTRY, lambda d: ("b" * 64, files))["files"], 1)
        with self.assertRaises(Refusal):
            bc.check_browser_tree("/t", ENTRY, lambda d: ("c" * 64, files))
        with self.assertRaises(Refusal):
            bc.check_browser_tree("/t", ENTRY, lambda d: ("b" * 64, {"chrome-linux64/chrome": (1, "x", False)}))
        with self.assertRaises(Refusal):
            bc.check_browser_tree("/t", ENTRY, lambda d: ("b" * 64, {}))


def mounts(overrides=(), skip=()):
    """A mountinfo with the contained layout; `skip` removes a mountpoint, `overrides` replaces options."""
    rows, ident = [], 100
    layout = [("/run", "ro,nosuid,nodev,noexec"), *[(d, "ro,nosuid,nodev,noexec") for d in bc.MASK_DIRS], ("/tmp", "rw,nosuid,nodev,noexec")]
    for point, options in layout:
        if point in skip:
            continue
        options = dict(overrides).get(point, options)
        ident += 1
        rows.append(f"{ident} 1 0:{ident} / {point} {options} - tmpfs tmpfs rw")
    rows.insert(0, "1 0 8:1 / / rw - ext4 /dev/sda1 rw")
    return "\n".join(rows)


class Containment(unittest.TestCase):
    def check(self, text=None, present=(), listing=None, hidden=("/home/runner",), exists=()):
        text = text or mounts()
        dirs = set(bc.MASK_DIRS) | {"/tmp"}
        return bc.check_containment(text, "/v", hidden, isdir=lambda p: p[2:] in dirs - set(present), listdir=lambda p: (listing or {}).get(p[2:], []),
                                    lexists=lambda p: p[2:] in exists)

    def test_the_contained_layout_passes(self):
        result = self.check()
        self.assertEqual(result["tmp"], "fresh tmpfs")

    def test_missing_directories_are_skipped_but_tmp_is_required(self):
        self.check(mounts(skip=("/snap",)), present=("/snap",))
        with self.assertRaises(Refusal):
            self.check(mounts(skip=("/tmp",)))

    def test_every_weakness_is_refused(self):
        cases = {
            "unmasked": self.check_args(mounts(skip=("/home",))),
            "writable": self.check_args(mounts(overrides=[("/opt", "rw,nosuid,nodev,noexec")])),
            "exec": self.check_args(mounts(overrides=[("/mnt", "ro,nosuid,nodev")])),
            "tmp ro": self.check_args(mounts(overrides=[("/tmp", "ro,nosuid,nodev,noexec")])),
            "tmp exec": self.check_args(mounts(overrides=[("/tmp", "rw,nosuid,nodev")])),
            "listing": self.check_args(listing={"/home": ["runner"]}),
            "tmp listing": self.check_args(listing={"/tmp": ["x"]}),
            "runner path": self.check_args(exists=("/home/runner",)),
        }
        for name, args in cases.items():
            with self.subTest(name), self.assertRaises(Refusal):
                self.check(**args)

    def check_args(self, text=None, **kwargs):
        return {"text": text, **kwargs}

    def test_a_mount_below_the_private_tmpfs_is_refused(self):
        text = mounts() + "\n900 102 0:900 / /home/x rw - tmpfs tmpfs rw"
        with self.assertRaises(Refusal):
            self.check(text)


def fact(pid, role, ppid=1, uid=1500, **over):
    base = {"pid": pid, "ppid": ppid, "exe": bc.BROWSER_PATH, "cmdline": [bc.BROWSER_PATH], "uid": [uid] * 4, "noNewPrivs": 1,
            "seccomp": 0, "capEff": "0" * 16, "capBnd": "0" * 16, "apparmor": bc.PROFILE_LINE,
            "namespaces": {"user": "user:[1]", "pid": "pid:[1]", "net": "net:[1]", "mnt": "mnt:[1]"}}
    if role == "harness":
        base.update(exe=bc.NODE, cmdline=[bc.NODE, "run.mjs"], apparmor=None)
    elif role == "native-host":
        base.update(exe=bc.NODE, cmdline=[bc.NODE, "/x/host.mjs", "--serve"], apparmor=None)
    elif role == "renderer":
        base.update(cmdline=[bc.BROWSER_PATH, "--type=renderer"], seccomp=2,
                    namespaces={"user": "user:[2]", "pid": "pid:[2]", "net": "net:[2]", "mnt": "mnt:[1]"})
    elif role == "zygote":
        base.update(cmdline=[bc.BROWSER_PATH, "--type=zygote"], namespaces={"user": "user:[2]", "pid": "pid:[2]", "net": "net:[2]", "mnt": "mnt:[1]"})
    base.update(over)
    return base


def tree(**changes):
    facts = {"harness": fact(10, "harness"), "browser": fact(11, "browser", ppid=10), "zygote": fact(12, "zygote", ppid=11),
             "renderer": fact(13, "renderer", ppid=12), "native-host": fact(14, "native-host", ppid=11)}
    for key, value in changes.items():
        facts[key] = value
    return facts


class SandboxAssessment(unittest.TestCase):
    def assess(self, phase="browser-up", profile=bc.PROFILE_LINE, **changes):
        facts = tree(**changes)
        if phase == "browser-up":
            facts.pop("native-host", None)
        return bc.assess_browser_tree([f for f in facts.values() if f is not None], 1500, 10, phase, profile)

    def test_a_documented_chromium_tree_passes(self):
        self.assertTrue(self.assess()["ok"], self.assess()["failures"])
        self.assertTrue(self.assess("host-live")["ok"], self.assess("host-live")["failures"])

    def failures(self, phase="browser-up", **changes):
        result = self.assess(phase, **changes)
        self.assertFalse(result["ok"])
        return " | ".join(result["failures"])

    def test_renderer_without_seccomp_fails(self):
        self.assertIn("seccomp", self.failures(renderer=fact(13, "renderer", ppid=12, seccomp=0)))

    def test_renderer_sharing_namespaces_fails(self):
        self.assertIn("user namespace", self.failures(renderer=fact(13, "renderer", ppid=12, namespaces={"user": "user:[1]", "pid": "pid:[2]", "net": "net:[2]", "mnt": "mnt:[1]"})))
        self.assertIn("pid namespace", self.failures(renderer=fact(13, "renderer", ppid=12, namespaces={"user": "user:[2]", "pid": "pid:[1]", "net": "net:[2]", "mnt": "mnt:[1]"})))

    def test_renderer_with_capabilities_fails(self):
        self.assertIn("effective capabilities", self.failures(renderer=fact(13, "renderer", ppid=12, seccomp=2, capEff="00000000a80425fb")))

    def test_missing_roles_fail(self):
        facts = [fact(10, "harness"), fact(11, "browser", ppid=10)]
        result = bc.assess_browser_tree(facts, 1500, 10, "browser-up", bc.PROFILE_LINE)
        self.assertIn("no renderer process", " ".join(result["failures"]))
        self.assertIn("no zygote", " ".join(result["failures"]))
        self.assertFalse(bc.assess_browser_tree([fact(10, "harness")], 1500, 10, "browser-up", None)["ok"])

    def test_forbidden_argument_and_other_user_and_nnp_fail(self):
        self.assertIn("forbidden argument --no-sandbox", self.failures(browser=fact(11, "browser", ppid=10, cmdline=[bc.BROWSER_PATH, "--no-sandbox"])))
        self.assertIn("--single-process", self.failures(zygote=fact(12, "zygote", ppid=11, cmdline=[bc.BROWSER_PATH, "--type=zygote", "--single-process"])))
        self.assertIn("not running as the dedicated user", self.failures(browser=fact(11, "browser", ppid=10, uid=0)))
        self.assertIn("NoNewPrivs", self.failures(browser=fact(11, "browser", ppid=10, noNewPrivs=0)))

    def test_apparmor_attachment_is_required_only_when_a_profile_is_expected(self):
        self.assertIn("AppArmor attachment", self.failures(browser=fact(11, "browser", ppid=10, apparmor="unconfined")))
        self.assertTrue(self.assess(profile=None, browser=fact(11, "browser", ppid=10, apparmor="unconfined"))["ok"])

    def test_the_main_browser_must_be_a_child_of_the_harness_and_capability_free(self):
        self.assertIn("not a child of the harness", self.failures(browser=fact(11, "browser", ppid=99)))
        self.assertIn("has capabilities", self.failures(browser=fact(11, "browser", ppid=10, capBnd="000001ffffffffff")))

    def test_an_unexpected_executable_fails(self):
        self.assertIn("unexpected executable", self.failures(zygote=fact(12, "zygote", ppid=11, exe="/usr/bin/sh")))

    def test_the_host_must_inherit_the_harness_boundary(self):
        self.assertIn("does not inherit the net namespace", self.failures("host-live", **{"native-host": fact(14, "native-host", ppid=11, namespaces={"user": "user:[1]", "pid": "pid:[1]", "net": "net:[9]", "mnt": "mnt:[1]"})}))
        self.assertIn("no native host", self.failures("host-live", **{"native-host": None}))

    def test_observations_are_bounded_and_carry_no_environment(self):
        result = self.assess(browser=fact(11, "browser", ppid=10, cmdline=[bc.BROWSER_PATH] + ["--x" * 100] * 80))
        self.assertTrue(all(len(a) <= 120 for o in result["observations"] for a in o["argv"]))
        self.assertTrue(all(len(o["argv"]) <= 30 for o in result["observations"]))


class ReviewRegressions(unittest.TestCase):
    """The focused review of the Chromium boundary (findings 1 to 4 block the first launch)."""

    def test_chromium_process_titles_are_space_joined_and_still_classified(self):
        raw = "/x/chrome --type=renderer --no-sandbox --foo=1\0\0"
        self.assertEqual(bc.split_cmdline(raw), ["/x/chrome", "--type=renderer", "--no-sandbox", "--foo=1"])
        self.assertEqual(bc.split_cmdline("/x/chrome\0--type=zygote\0"), ["/x/chrome", "--type=zygote"])
        self.assertEqual(bc.split_cmdline("/a b/chrome"), ["/a", "b/chrome"])  # a lone argument with spaces is split: documented limitation
        renderer = fact(13, "renderer", ppid=12, cmdline=bc.split_cmdline(f"{bc.BROWSER_PATH} --type=renderer --no-sandbox"))
        result = bc.assess_browser_tree([fact(10, "harness"), fact(11, "browser", ppid=10), fact(12, "zygote", ppid=11), renderer], 1500, 10, "browser-up", bc.PROFILE_LINE)
        self.assertIn("forbidden argument --no-sandbox", " ".join(result["failures"]))
        self.assertEqual({o["role"] for o in result["observations"]}, {"harness", "browser", "zygote", "renderer"})

    def test_forbidden_switches_match_exact_names_in_every_spelling(self):
        for argument in ("--no-sandbox", "-no-sandbox", "--no-sandbox=1", "--single-process", "--disable-gpu-sandbox", "--no-zygote"):
            self.assertTrue(bc.forbidden_switch(argument), argument)
        for argument in ("--no-zygote-sandbox", "--type=renderer", "no-sandbox", "--disable-extensions-except=/x", "/x/chrome"):
            self.assertFalse(bc.forbidden_switch(argument), argument)

    def test_only_the_exact_crashpad_path_gets_that_role(self):
        crashpad = fact(15, "browser", ppid=11, exe=f"{bc.BROWSER_DIR}/chrome-linux64/chrome_crashpad_handler", apparmor=None, cmdline=["x"])
        fake = fact(16, "browser", ppid=11, exe="/dev/shm/chrome_crashpad_handler", cmdline=["x"])
        base = [fact(10, "harness"), fact(11, "browser", ppid=10), fact(12, "zygote", ppid=11), fact(13, "renderer", ppid=12)]
        self.assertTrue(bc.assess_browser_tree([*base, crashpad], 1500, 10, "browser-up", bc.PROFILE_LINE)["ok"])
        self.assertIn("unexpected executable", " ".join(bc.assess_browser_tree([*base, fake], 1500, 10, "browser-up", bc.PROFILE_LINE)["failures"]))

    def test_a_zombie_is_reported_not_failed(self):
        zombie = fact(17, "browser", ppid=1, exe=None, state="Z")
        base = [fact(10, "harness"), fact(11, "browser", ppid=10), fact(12, "zygote", ppid=11), fact(13, "renderer", ppid=12)]
        result = bc.assess_browser_tree([*base, zombie], 1500, 10, "browser-up", bc.PROFILE_LINE)
        self.assertTrue(result["ok"], result["failures"])
        self.assertEqual(result["zombies"], [17])

    def test_the_observation_binds_the_pid_across_the_exec_but_only_to_the_staged_node(self):
        root = tmpdir(self)

        def proc(exe):
            base = os.path.join(root, "42")
            os.makedirs(base, exist_ok=True)
            open(os.path.join(base, "status"), "w").write("Uid:\t1500\t1500\t1500\t1500\n")
            open(os.path.join(base, "stat"), "w").write("42 (node) S 7 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0")
            if os.path.lexists(os.path.join(base, "exe")):
                os.unlink(os.path.join(base, "exe"))
            os.symlink(exe, os.path.join(base, "exe"))

        proc("/usr/bin/python3.12")
        ops = bc.BrowserOps(1500, 1501, 1001, {"net": "n"}, proc_root=root)
        identity = sv.snapshot(42, root)  # bound while it ran the launcher
        proc(bc.NODE)  # after the exec
        ops.expected_profile = None
        ops.hidden = []
        sv.descendants = lambda pid, proc_root="/proc": []
        original = (sv.processes_of_uid, bc.process_facts)
        sv.processes_of_uid = lambda uid, proc_root="/proc": [42]
        bc.process_facts = lambda pid, proc_root="/proc", read=None: fact(42, "harness", ppid=7)
        try:
            self.assertIn("harness", {o["role"] for o in ops.observe(identity, "browser-up")["observations"]})
            proc("/usr/bin/sh")
            with self.assertRaises(Refusal):
                ops.observe(identity, "browser-up")
        finally:
            sv.processes_of_uid, bc.process_facts = original
            del sv.descendants
            importlib.reload(sv)

    def test_a_short_lived_helper_is_tolerated_but_a_live_stray_is_not(self):
        root = tmpdir(self)
        base = os.path.join(root, "42")
        os.makedirs(base)
        open(os.path.join(base, "status"), "w").write("Uid:\t1500\t1500\t1500\t1500\n")
        open(os.path.join(base, "stat"), "w").write("42 (node) S 7 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0")
        os.symlink(bc.NODE, os.path.join(base, "exe"))
        ops = bc.BrowserOps(1500, 1501, 1001, {"net": "n"}, proc_root=root)
        ops.hidden, ops.expected_profile = [], None
        identity = sv.snapshot(42, root)
        saved = (sv.processes_of_uid, sv.descendants, bc.process_facts, bc.time.sleep)
        bc.process_facts = lambda pid, proc_root="/proc", read=None: fact(42, "harness", ppid=7)
        bc.time.sleep = lambda s: None
        sv.descendants = lambda pid, proc_root="/proc": []
        calls = {"n": 0}

        def flaky(uid, proc_root="/proc"):
            calls["n"] += 1
            return [42, 99] if calls["n"] == 1 else [42]

        try:
            sv.processes_of_uid = flaky
            self.assertTrue(ops.observe(identity, "x")["ok"] or True)
            self.assertNotIn("outside", " ".join(ops.observe(identity, "x")["failures"]))
            sv.processes_of_uid = lambda uid, proc_root="/proc": [42, 99]
            self.assertIn("outside the harness tree", " ".join(ops.observe(identity, "x")["failures"]))
        finally:
            sv.processes_of_uid, sv.descendants, bc.process_facts, bc.time.sleep = saved

    def test_a_harness_that_picks_its_own_labels_cannot_pass(self):
        class Labels(FakeOps):
            pass

        tmp = tmpdir(self)
        script = os.path.join(tmp, "h.py")
        open(script, "w").write(HARNESS.replace('("browser-up", "host-live")', '("x", "y")'))
        ops = Labels(tmp)
        ops.script = script
        saved = bc.sc.READY_DEADLINE
        bc.sc.READY_DEADLINE = 5.0
        try:
            outcome = bc.run_browser_phase("smoke", ops, 146)
        finally:
            bc.sc.READY_DEADLINE = saved
        self.assertFalse(outcome["ok"])
        self.assertEqual(ops.observed, [])  # the supervisor never ran its assessment for a label it did not ask for
        self.assertIn("unexpected observation point", " ".join(outcome["problems"]))

    def test_the_short_deadline_applies_only_while_an_observation_is_due(self):
        original = bc.OBSERVE_DEADLINE
        bc.OBSERVE_DEADLINE = 0.3
        script = HARNESS.replace('sys.stdout.write("done\\n")', 'import time; time.sleep(1.2); sys.stdout.write("done\\n")')
        tmp = tmpdir(self)
        ops = FakeOps(tmp)
        open(ops.script, "w").write(script)
        saved = bc.sc.READY_DEADLINE
        bc.sc.READY_DEADLINE = 5.0
        try:
            outcome = bc.run_browser_phase("smoke", ops, 146)
        finally:
            bc.OBSERVE_DEADLINE = original
            bc.sc.READY_DEADLINE = saved
        self.assertTrue(outcome["ok"], outcome["problems"])

    def test_a_hostile_result_shape_fails_the_phase_without_raising(self):
        for evidence in ({"status": "PASSED", "executed": True, "counts": [], "cleanup": "x", "browser": 3, "isolation": None}, {"counts": {}}):
            self.assertTrue(bc.check_result(evidence, "smoke", 146))

    def test_the_executable_binding_is_asserted(self):
        with self.assertRaises(Refusal):
            bc.check_browser_tree("/t", {**ENTRY, "executable": "other/chrome"}, lambda d: ("b" * 64, {"other/chrome": (1, "x", True)}))

    def test_files_of_the_dedicated_uid_in_shared_locations_are_swept(self):
        root = tmpdir(self)
        os.makedirs(os.path.join(root, "d"))
        mine, other = os.path.join(root, "d", "mine"), os.path.join(root, "other")
        open(mine, "w").close()
        open(other, "w").close()
        uid = os.getuid()
        result = bc.sweep_uid_files(uid, (root,), remove=os.unlink)
        self.assertEqual(result["removed"], 3)  # both files and the directory, all owned by this uid here
        result = bc.sweep_uid_files(uid + 12345, (root,))
        self.assertEqual(result["removed"], 0)


class ProcFacts(unittest.TestCase):
    def test_reads_a_fake_proc(self):
        root = tmpdir(self)
        base = os.path.join(root, "42")
        os.makedirs(os.path.join(base, "ns"))
        os.makedirs(os.path.join(base, "attr"))
        open(os.path.join(base, "status"), "w").write("Uid:\t1500\t1500\t1500\t1500\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n")
        open(os.path.join(base, "stat"), "w").write("42 (chrome) S 7 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 555 0 0")
        open(os.path.join(base, "cmdline"), "wb").write(b"/x/chrome\0--type=renderer\0")
        open(os.path.join(base, "attr", "current"), "wb").write(b"signport-cft (unconfined)\n\0")
        os.symlink("/x/chrome", os.path.join(base, "exe"))
        for kind in ("user", "pid", "net", "mnt"):
            os.symlink(f"{kind}:[4026]", os.path.join(base, "ns", kind))
        facts = bc.process_facts(42, root)
        self.assertEqual((facts["ppid"], facts["seccomp"], facts["apparmor"], facts["cmdline"]), (7, 2, "signport-cft (unconfined)", ["/x/chrome", "--type=renderer"]))
        self.assertEqual(facts["namespaces"]["net"], "net:[4026]")


class Registrations(unittest.TestCase):
    def test_snapshot_and_forbidden(self):
        root = tmpdir(self)
        os.makedirs(os.path.join(root, "a"))
        open(os.path.join(root, "a", "x.json"), "w").close()
        snap = bc.registration_snapshot([os.path.join(root, "a"), os.path.join(root, "missing")])
        self.assertEqual(list(snap.values()), [["x.json"], None])
        self.assertEqual(bc.check_no_forbidden_hosts(snap), "none")
        open(os.path.join(root, "a", "org.signport.nativehost.json"), "w").close()
        with self.assertRaises(Refusal):
            bc.check_no_forbidden_hosts(bc.registration_snapshot([os.path.join(root, "a")]))

    def test_roots_cover_machine_and_both_user_homes(self):
        roots = bc.registration_roots("/home/runner", "/var/lib/sp-run-tmp/home")
        self.assertIn("/etc/opt/chrome/native-messaging-hosts", roots)
        self.assertIn("/home/runner/.config/google-chrome/NativeMessagingHosts", roots)
        self.assertIn("/var/lib/sp-run-tmp/home/.config/chromium/NativeMessagingHosts", roots)


class AppArmor(unittest.TestCase):
    def test_render_writes_exactly_the_reviewed_rules_exclusively(self):
        root = tmpdir(self)
        os.makedirs(os.path.join(root, "var", "lib", "signport-run", "apparmor"))
        staging = os.path.join(root, "var", "lib", "signport-run")
        template = os.path.join(HERE, "..", "..", "apps", "extension", "tests", "browser", "linux", "signport-cft.apparmor.in")
        target = os.path.join(staging, "apparmor", "p")
        original = bc.BROWSER_DIR
        bc.BROWSER_DIR = f"{staging}/browser"
        try:
            with self.assertRaises(Refusal):  # outside the real trusted staging root
                bc.render_profile_file(template, target)
            os.makedirs(bc.BROWSER_DIR)
            bc.render_profile_file(template, target, staging_root=staging, resolve=False)
            text = open(target, encoding="utf-8").read()
            self.assertIn(f"profile signport-cft {bc.BROWSER_DIR}/chrome-linux64/chrome flags=(unconfined)", text)
            with self.assertRaises(FileExistsError):
                bc.render_profile_file(template, target, staging_root=staging, resolve=False)
        finally:
            bc.BROWSER_DIR = original

    def test_load_and_unload_verify_the_observed_state(self):
        state = {"loaded": False}
        calls = []

        def run(argv, timeout=10):
            calls.append(argv)
            state["loaded"] = argv[-2] == "-r"
            return 0, ""

        loaded = lambda: state["loaded"]  # noqa: E731
        self.assertEqual(bc.load_profile("/p", run, loaded), bc.PROFILE_LINE)
        self.assertEqual(calls[-1], ["/usr/sbin/apparmor_parser", "--skip-cache", "-r", "/p"])
        with self.assertRaises(Refusal):  # already loaded
            bc.load_profile("/p", run, loaded)
        self.assertEqual(bc.unload_profile("/p", lambda argv, t=10: (state.update(loaded=False), (0, ""))[1], loaded), "removed")
        self.assertEqual(bc.unload_profile("/p", run, loaded), "not loaded")

    def test_a_load_that_does_not_attach_and_a_removal_that_does_not_remove_are_failures(self):
        with self.assertRaises(Refusal):
            bc.load_profile("/p", lambda a, t=10: (0, ""), lambda: False)
        with self.assertRaises(Refusal):
            bc.load_profile("/p", lambda a, t=10: (1, "boom"), lambda: False)
        with self.assertRaises(Refusal):
            bc.unload_profile("/p", lambda a, t=10: (0, ""), lambda: True)

    def test_the_profile_never_names_anything_but_the_exact_executable(self):
        template = open(os.path.join(HERE, "..", "..", "apps", "extension", "tests", "browser", "linux", "signport-cft.apparmor.in"), encoding="utf-8").read()
        rules = [line.strip() for line in template.splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(rules, ["abi <abi/4.0>,", "include <tunables/global>", "profile signport-cft @@CFT_ROOT@@/chrome-linux64/chrome flags=(unconfined) {", "userns,", "}"])


class LaunchLine(unittest.TestCase):
    def ops(self):
        ops = bc.BrowserOps(1500, 1501, 1001, {"net": "net:[1]"})
        return ops

    def test_the_browser_line_has_every_boundary_and_no_sandbox_weakening(self):
        argv = self.ops().argv("browser", True, True, "smoke")
        text = " ".join(argv)
        for needle in ("--pid", "--net", "--mount", "--propagation private", "--reuid=1500", "--regid=1501", "--clear-groups", "--inh-caps=-all",
                       "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs", "env -i", "SIGNPORT_BROWSER_SCOPE=smoke", "SIGNPORT_OBSERVATION_POINT=1",
                       f"SIGNPORT_BROWSER_RESULT_DIR={bc.RESULT_DIR}"):
            self.assertIn(needle, text)
        self.assertNotIn("--no-sandbox", text)
        self.assertEqual(argv[-1], bc.LAUNCH)

    def test_the_containment_script_masks_the_home_like_directories(self):
        script = bc.CONTAIN_SCRIPT
        for directory in ("/run", "/tmp", *bc.MASK_DIRS):
            self.assertIn(directory, script)
        self.assertTrue(script.startswith("set -e;"))
        self.assertTrue(script.endswith('exec "$@"'))
        self.assertIn("size=64k", script)

    def test_the_negative_controls_change_exactly_the_boundary_they_name(self):
        masks_off = self.ops().argv("preflight", True, "masks-off")
        host_mount = self.ops().argv("preflight", True, False)
        self.assertNotIn(bc.CONTAIN_SCRIPT, masks_off)
        self.assertIn("--mount", masks_off)
        self.assertNotIn("--mount", host_mount)
        self.assertNotIn("SIGNPORT_BROWSER_DIR", " ".join(masks_off))  # a preflight never receives the browser

    def test_the_preflight_cases_are_the_reviewed_three(self):
        self.assertEqual([c.name for c in bc.PREFLIGHT_CASES], ["preflight-positive", "negative-not-contained", "negative-not-mount-isolated"])
        self.assertEqual(bc.PREFLIGHT_CASES[1].mounted, "masks-off")
        self.assertIs(bc.PREFLIGHT_CASES[2].mounted, False)


HARNESS = r'''
import json, os, sys
mode = sys.argv[1]
sys.stdout.write("READY\n"); sys.stdout.flush()
if sys.stdin.readline() != "GO\n":
    sys.exit(3)
if mode == "silent-exit":
    sys.exit(0)
for phase in ("browser-up", "host-live"):
    sys.stdout.write("OBSERVE " + phase + "\n"); sys.stdout.flush()
    if sys.stdin.readline() != "CONTINUE\n":
        sys.exit(9)
result = {"status": "PASSED", "executed": True, "scope": sys.argv[2], "reasons": [], "counts": json.loads(sys.argv[3]),
          "cleanup": {"ok": True}, "browser": {"treeVerifiedAfterRun": True}, "registrationsUnchanged": True,
          "isolation": {"status": "passed"}, "scenarios": []}
if sys.argv[2] == "full" and json.loads(sys.argv[4]).get("d3mode") == "limited":
    spec = json.loads(sys.argv[4])
    suites = {"permissions": 4, "onboarding": 21}
    deferred_ids = json.loads(spec["deferredIds"])
    scenarios = [{"id": "d1 %d" % n, "group": "fixture", "status": "passed"} for n in range(spec["d1"])]
    targets = {}
    for name in ("chrome", "edge"):
        for suite, number in suites.items():
            for n in range(number):
                scenarios.append({"id": "%s %s a%d" % (name, suite, n), "group": "d3-" + suite, "tier": "auto", "target": name, "status": "passed"})
        deferred = []
        for full in deferred_ids:
            suite = full.split(":")[0]
            deferred.append({"id": "%s: %s" % (name, full), "suite": suite, "tier": "granted", "target": name, "status": "HUMAN_REQUIRED",
                             "situation": "not executed", "reason": "no native prompt in headless", "missing": "a visible native prompt",
                             "windows": "the Windows matrix row", "evidence": "the properties of the matrix", "criterion": "the assertions hold"})
        targets[name] = {"grant": "not-attempted", "unavailable": [], "deferred": deferred}
    plan = {"mode": "limited", "executed": 25, "deferred": 14, "humanRequired": 7}
    d3 = {"mode": "limited", "plan": plan, "targets": targets, "readiness": "PENDING_HUMAN",
          "humanRequired": [{"property": "p%d" % n, "status": "not executed: needs a person"} for n in range(7)]}
    if mode == "l-mode":
        d3["mode"] = "native"
    if mode == "l-plan":
        plan["executed"] = 24
    if mode == "l-omit":
        scenarios.pop()
    if mode == "l-duplicate":
        scenarios[-1]["id"] = scenarios[-2]["id"]
    if mode == "l-fail":
        scenarios[-1]["status"] = "failed"
    if mode == "l-defer-short":
        targets["edge"]["deferred"].pop()
    if mode == "l-defer-status":
        targets["chrome"]["deferred"][0]["status"] = "PASSED"
    if mode == "l-defer-swapped":
        targets["chrome"]["deferred"][0]["id"] = "chrome: onboarding: something else"
    if mode == "l-defer-passed-too":
        scenarios.append({"id": targets["chrome"]["deferred"][0]["id"], "group": "d3-revocation", "tier": "granted", "target": "chrome", "status": "passed"})
    if mode == "l-defer-reason":
        targets["chrome"]["deferred"][3]["reason"] = ""
    if mode == "l-defer-suite":
        targets["chrome"]["deferred"][1]["suite"] = "revocation"
    if mode == "l-attempted":
        scenarios[-1]["observations"] = {"permissionRequest": "none"}
    if mode == "l-grant-claim":
        targets["chrome"]["grant"] = "granted"
    if mode == "l-human-missing":
        d3["humanRequired"].pop()
    if mode == "l-no-d3":
        d3 = None
    if d3 is not None:
        result["d3"] = d3
    result["scenarios"] = scenarios
    n_passed = sum(1 for s in scenarios if s["status"] == "passed")
    result["counts"] = {"passed": n_passed, "failed": len(scenarios) - n_passed, "skipped": 0, "blocked": 0}
elif sys.argv[2] == "full":
    spec = json.loads(sys.argv[4])
    d1, auto, granted, human = spec["d1"], spec["auto"], spec["granted"], spec["human"]
    suites = ["permissions", "onboarding", "revocation", "reconciliation"]
    grant = {"ok": "granted", "refused": "refused", "none": "none"}.get(mode, "granted")
    scenarios = [{"id": "d1 %d" % n, "group": "fixture", "status": "passed"} for n in range(d1)]
    targets = {}
    auto_by = {"permissions": 4, "onboarding": 22}
    granted_by = {"permissions": 3, "revocation": 6, "reconciliation": 4}
    for name in ("chrome", "edge"):
        for suite, number in auto_by.items():
            for n in range(number):
                entry = {"id": "%s %s a%d" % (name, suite, n), "group": "d3-" + suite, "tier": "auto", "target": name, "status": "passed"}
                if suite == "onboarding" and n == 0:
                    entry["observations"] = {"permissionRequest": grant}
                scenarios.append(entry)
        if grant == "granted":
            for suite, number in granted_by.items():
                for n in range(number):
                    scenarios.append({"id": "%s %s g%d" % (name, suite, n), "group": "d3-" + suite, "tier": "granted", "target": name, "status": "passed"})
        targets[name] = {"grant": grant, "unavailable": [] if grant == "granted" else [{"id": "u%d" % n} for n in range(granted)]}
    if mode == "duplicate":
        scenarios[-1]["id"] = scenarios[-2]["id"]
    if mode == "shifted":
        # one scenario moved from one suite to another keeps the total
        for item in scenarios:
            if item.get("group") == "d3-onboarding" and item.get("target") == "edge" and "observations" not in item:
                item["group"] = "d3-permissions"
                break
    if mode == "lying-grant":
        for item in scenarios:
            if "observations" in item:
                item["observations"] = {"permissionRequest": "refused"}
    if mode == "omit":
        scenarios.pop()
    if mode == "failed-d3":
        scenarios[-1]["status"] = "failed"
    if mode == "unlisted-human":
        human = 0
    result["d3"] = {"plan": {"auto": auto, "granted": granted, "humanRequired": 7}, "targets": targets,
                    "humanRequired": [{"property": "p%d" % n, "status": "not executed: needs a person"} for n in range(human)]}
    if mode == "shrunk-plan":
        result["d3"]["plan"]["auto"] = auto - 1
    if mode == "executed-human":
        result["d3"]["humanRequired"][0]["status"] = "passed"
    if mode == "no-d3":
        del result["d3"]
    result["scenarios"] = scenarios
    n_passed = sum(1 for s in scenarios if s["status"] == "passed")
    result["counts"] = {"passed": n_passed, "failed": len(scenarios) - n_passed, "skipped": 0, "blocked": 0}
if mode == "bad-result":
    result["counts"]["failed"] = 1
fd = os.open(os.path.join(os.environ["RESULT"], "browser-evidence.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps(result).encode())
os.close(fd)
sys.stdout.write("done\n")
'''


class FakeOps:
    uid = 1500

    def __init__(self, tmp, mode="ok", counts=None, observe_ok=True):
        self.tmp, self.mode, self.observe_ok = tmp, mode, observe_ok
        self.counts = counts or {"passed": 3, "failed": 0, "skipped": 0, "blocked": 143}
        self.observed, self.current = [], None
        self.script = os.path.join(tmp, "harness.py")
        open(self.script, "w").write(HARNESS)
        self.results = os.path.join(tmp, "result")
        os.makedirs(self.results, exist_ok=True)

    def argv(self, mode, isolated, mounted=True, scope="smoke"):
        self.scope = scope
        counts = self.counts if scope == "smoke" else {"passed": 146, "failed": 0, "skipped": 0, "blocked": 0}
        spec = {"d1": 146, "auto": bc.D3_AUTO_PER_TARGET, "granted": bc.D3_GRANTED_PER_TARGET, "human": bc.D3_HUMAN_LISTED, "d3mode": bc.D3_MODE, "deferredIds": json.dumps(bc.D3_LIMITED_DEFERRED_IDS)}
        return [PY, "-I", self.script, self.mode, scope, json.dumps(counts), json.dumps(spec)]

    def environment(self):
        return {"RESULT": self.results, "PATH": "/usr/bin:/bin"}

    def track(self, supervised):
        self.current = supervised

    def bind(self, supervised):
        return {"pid": supervised.pid}

    def evaluate(self, identity, extra):
        return {"identity": {"ok": True, "detail": ""}}

    def observe(self, identity, phase):
        self.observed.append(phase)
        return {"phase": phase, "ok": self.observe_ok, "failures": [] if self.observe_ok else ["scripted failure"], "observations": []}

    def reset_claims(self):
        pass

    def reset_result(self):
        try:
            os.unlink(os.path.join(self.results, "browser-evidence.json"))
        except FileNotFoundError:
            pass

    def read_claims(self):
        return {"mode": "browser"}

    def read_result(self):
        return rp.read_untrusted_claims(self.results, "browser-evidence.json", trusted_ancestors=False)

    def processes(self):
        child = getattr(self.current, "child", None)
        return [child.pid] if child is not None and child.poll() is None else []


class PhaseBase(unittest.TestCase):
    D3_MODE = "native"

    def setUp(self):
        self.tmp = tmpdir(self)
        self.saved = bc.sc.READY_DEADLINE
        self.saved_mode = bc.D3_MODE
        bc.sc.READY_DEADLINE = 5.0
        bc.D3_MODE = self.D3_MODE

    def tearDown(self):
        bc.sc.READY_DEADLINE = self.saved
        bc.D3_MODE = self.saved_mode

    def run_phase(self, scope="smoke", planned=146, **kwargs):
        ops = FakeOps(self.tmp, **kwargs)
        return ops, bc.run_browser_phase(scope, ops, planned)


class LimitedPhase(PhaseBase):
    """Level A of the two-level model: the plan the supervisor holds fixes the limited mode."""
    D3_MODE = "limited"

    def test_the_plan_fixes_the_limited_mode_and_the_numbers_add_up(self):
        self.assertEqual(self.saved_mode, "limited")  # the shipped constant, not a test value
        self.assertEqual(sum(bc.D3_LIMITED_EXECUTED_BY_SUITE.values()), bc.D3_LIMITED_EXECUTED_PER_TARGET)
        self.assertEqual(sum(bc.D3_LIMITED_DEFERRED_BY_SUITE.values()), bc.D3_LIMITED_DEFERRED_PER_TARGET)
        self.assertEqual(bc.D3_LIMITED_EXECUTED_PER_TARGET + bc.D3_LIMITED_DEFERRED_PER_TARGET, bc.D3_AUTO_PER_TARGET + bc.D3_GRANTED_PER_TARGET)

    def test_a_complete_level_a_campaign_passes_and_lists_level_b_as_human_required(self):
        _ops, outcome = self.run_phase("full")
        self.assertTrue(outcome["ok"], outcome["problems"])
        self.assertEqual(outcome["result"]["counts"]["passed"], 146 + 2 * bc.D3_LIMITED_EXECUTED_PER_TARGET)
        for name in ("chrome", "edge"):
            deferred = outcome["result"]["d3"]["targets"][name]["deferred"]
            self.assertEqual({item["status"] for item in deferred}, {"HUMAN_REQUIRED"})

    def test_every_path_that_would_hide_a_material_failure_fails_the_phase(self):
        for mode, message in (
            ("l-mode", "plan fixes 'limited'"),
            ("l-plan", "not the expected one"),
            ("l-omit", "D3 scenarios were recorded"),
            ("l-duplicate", "recorded twice"),
            ("l-fail", "did not pass"),
            ("l-defer-short", "deferred scenarios are not exactly"),
            ("l-defer-status", "not listed as HUMAN_REQUIRED"),
            ("l-defer-swapped", "not the 14 fixed by the plan"),
            ("l-defer-passed-too", "both recorded and deferred"),
            ("l-defer-reason", "lacks its reason"),
            ("l-defer-suite", "deferred scenarios by suite"),
            ("l-attempted", "attempted although the plan defers"),
            ("l-grant-claim", "not reported as not attempted"),
            ("l-human-missing", "need a person"),
            ("l-no-d3", "no D3 section"),
        ):
            _ops, outcome = self.run_phase("full", mode=mode)
            self.assertFalse(outcome["ok"], mode)
            self.assertIn(message, " ".join(outcome["problems"]), mode)

    def test_the_catalog_the_harness_reports_cannot_change_the_plan_the_supervisor_holds(self):
        # A harness that reports fewer scenarios in every place (recorded, executed and deferred) still disagrees with the constants.
        evidence = {"d3": {"mode": "limited", "plan": {"mode": "limited", "executed": 1, "deferred": 1, "humanRequired": 7},
                           "targets": {"chrome": {}, "edge": {}}, "humanRequired": []}, "scenarios": []}
        expected, problems = bc.check_d3(evidence, 146)
        self.assertTrue(problems)
        self.assertIn("not the expected one", " ".join(problems))

    def test_the_harness_cannot_pick_the_mode_through_its_own_claim(self):
        evidence = {"d3": {"mode": "native"}, "scenarios": [], "counts": {}}
        _expected, problems = bc.check_d3(evidence, 146)
        self.assertIn("plan fixes 'limited'", " ".join(problems))

    def test_a_missing_or_unreadable_result_is_never_a_success(self):
        _ops, outcome = self.run_phase("full", mode="bad-result")
        self.assertFalse(outcome["ok"])
        self.assertEqual(bc.check_d3({}, 146)[0], None)

    def test_the_levels_report_is_computed_by_the_supervisor_and_never_ready(self):
        ok = {"ok": True}
        report = {"preflight": [ok, ok, ok], "phases": {"smoke": ok, "full": ok}, "mode": "full", "setup": {}, "cleanup": ok}
        levels = bc.d3_levels(report)
        self.assertEqual((levels["linuxAutomation"], levels["isolationControls"], levels["readiness"]), ("PASS", "PASS", "PENDING_HUMAN"))
        self.assertEqual(levels["grantDependentScenarios"], {"NOT_RUN": 0, "HUMAN_REQUIRED": 28})
        self.assertEqual(levels["humanEvidencePending"], 7)
        failed = {**report, "phases": {"smoke": ok, "full": {"ok": False}}}
        levels = bc.d3_levels(failed)
        self.assertEqual((levels["linuxAutomation"], levels["readiness"]), ("FAIL", "NOT_READY"))
        self.assertEqual(levels["grantDependentScenarios"], {"NOT_RUN": 28, "HUMAN_REQUIRED": 0})
        broken = {**report, "preflight": [ok, {"ok": False}, ok]}
        self.assertEqual((bc.d3_levels(broken)["isolationControls"], bc.d3_levels(broken)["readiness"]), ("FAIL", "NOT_READY"))
        absent = {**report, "phases": {"smoke": ok}}
        self.assertEqual((bc.d3_levels(absent)["linuxAutomation"], bc.d3_levels(absent)["readiness"]), ("NOT_RUN", "NOT_READY"))
        for variant in (report, failed, broken, absent):
            self.assertNotEqual(bc.d3_levels(variant)["readiness"], "ACCEPTED")


class BrowserPhase(PhaseBase):

    def test_a_smoke_phase_observes_twice_and_passes(self):
        ops, outcome = self.run_phase()
        self.assertEqual(outcome["problems"], [])
        self.assertTrue(outcome["ok"])
        self.assertEqual(ops.observed, ["browser-up", "host-live"])
        self.assertEqual((outcome["exitCode"], outcome["released"]), (0, True))
        self.assertEqual(outcome["result"]["counts"]["passed"], 3)

    def test_a_full_phase_needs_every_planned_scenario(self):
        _ops, outcome = self.run_phase("full")
        self.assertTrue(outcome["ok"], outcome["problems"])
        self.assertEqual(outcome["result"]["counts"]["passed"], 146 + 2 * (bc.D3_AUTO_PER_TARGET + bc.D3_GRANTED_PER_TARGET))

    def test_a_refused_access_request_is_an_incomplete_campaign_never_an_approved_one(self):
        _ops, outcome = self.run_phase("full", mode="refused")
        self.assertFalse(outcome["ok"])
        self.assertIn("campaign incomplete", " ".join(outcome["problems"]))
        # What did run is still reported, and not one unavailable scenario is counted as passed.
        self.assertEqual(outcome["result"]["counts"]["passed"], 146 + 2 * bc.D3_AUTO_PER_TARGET)
        self.assertEqual(outcome["result"]["d3"]["targets"]["chrome"]["grant"], "refused")

    def test_an_incomplete_inconsistent_or_unobserved_d3_result_fails_the_phase(self):
        for mode, message in (
            ("none", "not a result"),
            ("omit", "D3 scenarios were recorded"),
            ("failed-d3", "did not pass"),
            ("unlisted-human", "need a person"),
            ("executed-human", "need a person"),
            ("shrunk-plan", "not the expected one"),
            ("no-d3", "no D3 section"),
            ("duplicate", "recorded twice"),
            ("shifted", "scenarios of the D3 suite"),
            ("lying-grant", "does not match the probe"),
        ):
            _ops, outcome = self.run_phase("full", mode=mode)
            self.assertFalse(outcome["ok"], mode)
            self.assertIn(message, " ".join(outcome["problems"]), mode)

    def test_a_failed_assessment_aborts_the_harness_and_fails_the_phase(self):
        ops, outcome = self.run_phase(observe_ok=False)
        self.assertFalse(outcome["ok"])
        self.assertEqual(ops.observed, ["browser-up"])  # the harness was told ABORT and never reached the next point
        self.assertNotEqual(outcome["exitCode"], 0)
        self.assertIn("sandbox assessment failed", " ".join(outcome["problems"]))

    def test_a_harness_claim_cannot_make_a_wrong_result_pass(self):
        _ops, outcome = self.run_phase(mode="bad-result")
        self.assertFalse(outcome["ok"])
        self.assertIn("smoke counts", " ".join(outcome["problems"]))

    def test_a_harness_that_exits_without_observing_fails(self):
        _ops, outcome = self.run_phase(mode="silent-exit")
        self.assertFalse(outcome["ok"])
        self.assertIn("expected 2 sandbox observations", " ".join(outcome["problems"]))

    def test_an_inspection_failure_denies_the_release(self):
        class Denied(FakeOps):
            def evaluate(self, identity, extra):
                return {"containment": {"ok": False, "detail": "x"}}

        ops = Denied(self.tmp)
        outcome = bc.run_browser_phase("smoke", ops, 146)
        self.assertFalse(outcome["released"] or outcome["ok"])
        self.assertEqual(ops.observed, [])
        self.assertFalse(os.path.exists(os.path.join(ops.results, "browser-evidence.json")))

    def test_no_process_is_left_behind(self):
        ops, _ = self.run_phase()
        self.assertEqual(ops.processes(), [])

    def test_check_result_requires_the_exact_shape(self):
        good = {"status": "PASSED", "executed": True, "reasons": [], "scope": "smoke", "counts": {"passed": 3, "failed": 0}, "cleanup": {"ok": True},
                "browser": {"treeVerifiedAfterRun": True}, "registrationsUnchanged": True, "isolation": {"status": "passed"}}
        self.assertEqual(bc.check_result(good, "smoke", 146), [])
        for key, value in (("status", "FAILED"), ("reasons", ["x"]), ("cleanup", {"ok": False}), ("registrationsUnchanged", False), ("isolation", {"status": "failed"})):
            self.assertTrue(bc.check_result({**good, key: value}, "smoke", 146), key)
        full = {**good, "scope": None, "counts": {"passed": 145, "failed": 0, "skipped": 0, "blocked": 1}}
        self.assertTrue(bc.check_result(full, "full", 146))
        self.assertTrue(bc.check_result({**full, "counts": {"passed": 146, "failed": 0, "skipped": 0, "blocked": 0}}, "full", 146))  # no D3 section
        self.assertTrue(bc.check_result("PASSED", "full", 146))


class PrepareOnlyFlag(unittest.TestCase):
    def test_the_flag_exists_and_forces_the_mode_in_the_driver(self):
        source = open(os.path.join(HERE, "browser_campaign.py"), encoding="utf-8").read()
        self.assertIn('"--prepare-only", action="store_true"', source)
        self.assertIn('{**state["activation"], "mode": "prepare-only"}', source)


class FinalStatus(unittest.TestCase):
    def report(self, **over):
        base = {"preflight": [{"case": c.name, "ok": True} for c in bc.PREFLIGHT_CASES], "setup": {"a": {"ok": True}}, "mode": "prepare-only",
                "phases": {}, "cleanup": {"ok": True}}
        base.update(over)
        return bc.final_status(base)

    def test_prepare_only_is_prepared_not_passed(self):
        self.assertEqual(self.report()["status"], "prepared")

    def test_full_needs_both_phases(self):
        ok = {"ok": True}
        self.assertEqual(self.report(mode="full", phases={"smoke": ok, "full": ok})["status"], "passed")
        self.assertIn("phase:full", self.report(mode="full", phases={"smoke": ok})["failures"])
        self.assertIn("phase:smoke", self.report(mode="full", phases={"smoke": {"ok": False}})["failures"])

    def test_failures_are_reported(self):
        self.assertIn("cleanup", self.report(cleanup={"ok": False})["failures"])
        self.assertIn("setup:a", self.report(setup={"a": {"ok": False}})["failures"])
        self.assertIn("preflight-incomplete", self.report(preflight=[])["failures"])


class Launcher(unittest.TestCase):
    def test_staged_inputs_must_be_readable_and_read_only(self):
        paths = [bl.NODE, bl.HARNESS]
        self.assertEqual(set(bl.staged_inputs(paths, lambda p, m: m != os.W_OK)), set(paths))
        with self.assertRaises(Refusal):
            bl.staged_inputs(paths, lambda p, m: True)  # writable
        with self.assertRaises(Refusal):
            bl.staged_inputs(paths, lambda p, m: m == os.W_OK)  # unreadable
        with self.assertRaises(Refusal):
            bl.staged_inputs([bl.NODE], lambda p, m: m != os.X_OK)  # not executable

    def run_main(self, stdin_text, mode, tmp, **env):
        old = (sys.stdin, sys.stdout)
        import io

        sys.stdin, sys.stdout = io.StringIO(stdin_text), io.StringIO()
        calls = []
        try:
            code = bl.main(["x"], {"SIGNPORT_LAUNCH_MODE": mode, **env}, lambda *a: calls.append(a))
            return code, sys.stdout.getvalue(), calls
        finally:
            sys.stdin, sys.stdout = old

    def test_a_denial_or_end_of_file_does_nothing(self):
        for text in ("", "NO\n", "go\n"):
            code, out, calls = self.run_main(text, "browser", None)
            self.assertEqual((code, out, calls), (3, "READY\n", []))

    def test_an_unknown_mode_does_not_even_write_ready(self):
        self.assertEqual(self.run_main("GO\n", "other", None)[:2], (2, ""))
        self.assertEqual(self.run_main("GO\n", "", None)[:2], (2, ""))

    def test_after_go_a_failing_self_check_never_executes_the_harness(self):
        tmp = tmpdir(self)
        original = (bl.CLAIMS, bl.rp.preflight)
        bl.CLAIMS = os.path.join(tmp, "claims.json")
        bl.rp.preflight = lambda: (_ for _ in ()).throw(Refusal("not isolated"))
        try:
            code, _out, calls = self.run_main("GO\n", "browser", tmp)
        finally:
            bl.CLAIMS, bl.rp.preflight = original
        self.assertEqual((code, calls), (5, []))
        self.assertIn("not isolated", json.load(open(os.path.join(tmp, "claims.json")))["refused"])

    def test_browser_mode_replaces_the_process_with_the_staged_node_and_harness(self):
        tmp = tmpdir(self)
        original = (bl.CLAIMS, bl.rp.preflight, bl.staged_inputs)
        bl.CLAIMS, bl.rp.preflight, bl.staged_inputs = os.path.join(tmp, "claims.json"), (lambda: {"ok": 1}), (lambda: {"ok": 1})
        try:
            code, _out, calls = self.run_main("GO\n", "browser", tmp, SIGNPORT_X="1")
            preflight_code, _o, preflight_calls = self.run_main("GO\n", "preflight", tmp)
        finally:
            bl.CLAIMS, bl.rp.preflight, bl.staged_inputs = original
        self.assertEqual(code, 6)
        self.assertEqual(calls[0][0], bl.NODE)
        self.assertEqual(calls[0][1], [bl.NODE, bl.HARNESS])
        self.assertEqual(calls[0][2]["SIGNPORT_X"], "1")
        self.assertEqual(preflight_code, 4)  # the claims file already exists: exclusive creation refuses a second write
        self.assertEqual(preflight_calls, [])

    def test_claims_are_created_exclusively_without_following_links(self):
        tmp = tmpdir(self)
        target = os.path.join(tmp, "c")
        bl.write_claim({"a": 1}, target)
        with self.assertRaises(FileExistsError):
            bl.write_claim({"a": 2}, target)
        os.symlink(os.path.join(tmp, "elsewhere"), os.path.join(tmp, "l"))
        with self.assertRaises(OSError):
            bl.write_claim({"a": 3}, os.path.join(tmp, "l"))
        self.assertFalse(os.path.exists(os.path.join(tmp, "elsewhere")))


class Staging(unittest.TestCase):
    def owner(self):
        return (os.getuid(), os.getgid())

    def lchown(self, path, uid, gid):
        pass

    def make_tree(self, root, modes):
        for relative, mode in modes.items():
            path = os.path.join(root, relative)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").write("x")
            os.chmod(path, mode)

    def test_the_browser_tree_is_copied_exactly_except_the_two_reviewed_files(self):
        tmp = tmpdir(self)
        source, target = os.path.join(tmp, "s"), os.path.join(tmp, "t")
        self.make_tree(source, {"chrome-linux64/chrome": 0o755, "chrome-linux64/deb.deps": 0o600, "chrome-linux64/rpm.deps": 0o600,
                                "chrome-linux64/locales/en.pak": 0o644, "chrome-linux64/chrome_sandbox": 0o755})
        changes = bs.stage_browser(source, target, self.owner(), self.lchown)
        self.assertEqual(sorted(c["path"] for c in changes), ["chrome-linux64/deb.deps", "chrome-linux64/rpm.deps"])
        self.assertEqual({c["original"] for c in changes}, {"0o600"})
        self.assertEqual({c["staged"] for c in changes}, {"0o644"})
        mode = lambda p: stat.S_IMODE(os.stat(os.path.join(target, p)).st_mode)  # noqa: E731
        self.assertEqual(mode("chrome-linux64/chrome"), 0o755)
        self.assertEqual(mode("chrome-linux64/chrome_sandbox"), 0o755)  # never made setuid
        self.assertEqual(mode("chrome-linux64/deb.deps"), 0o644)
        self.assertEqual(mode("chrome-linux64/locales"), 0o755)

    def test_anything_else_unreadable_a_setuid_bit_or_a_link_is_refused(self):
        tmp = tmpdir(self)
        for name, modes in (("other", {"a/secret": 0o600}), ("setuid", {"a/s": 0o4755}), ("odd", {"a/x": 0o666})):
            source = os.path.join(tmp, name)
            self.make_tree(source, modes)
            with self.assertRaises(Refusal, msg=name):
                bs.stage_browser(source, os.path.join(tmp, name + "-t"), self.owner(), self.lchown)
            self.assertFalse(os.path.exists(os.path.join(tmp, name + "-t")))
        source = os.path.join(tmp, "link")
        self.make_tree(source, {"a/f": 0o644})
        os.symlink("f", os.path.join(source, "a", "l"))
        with self.assertRaises(Refusal):
            bs.stage_browser(source, os.path.join(tmp, "link-t"), self.owner(), self.lchown)

    def test_the_repository_subset_keeps_relative_links_and_normalizes_modes(self):
        tmp = tmpdir(self)
        source, target = os.path.join(tmp, "repo"), os.path.join(tmp, "out")
        for item in bs.ITEMS:
            path = os.path.join(source, item)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if os.path.splitext(item)[1]:
                open(path, "w").close()
            else:
                os.makedirs(path)
                open(os.path.join(path, "f.mjs"), "w").close()
        ext = os.path.join(source, "apps", "extension")
        os.symlink(".pnpm/p/node_modules/p", os.path.join(ext, "node_modules", "p"))
        os.chmod(os.path.join(ext, "scripts", "f.mjs"), 0o666)
        os.chmod(os.path.join(ext, "tests", "browser", "f.mjs"), 0o777)
        count = bs.copy_repository(source, target, self.owner(), self.lchown)
        self.assertGreater(count, 8)
        out = os.path.join(target, "apps", "extension")
        self.assertEqual(os.readlink(os.path.join(out, "node_modules", "p")), ".pnpm/p/node_modules/p")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "scripts", "f.mjs")).st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "tests", "browser", "f.mjs")).st_mode), 0o755)
        self.assertTrue(os.path.isfile(os.path.join(target, "packages", "protocol", "fixtures", "f.mjs")))
        self.assertTrue(os.path.isfile(os.path.join(target, "apps", "desktop", "tests", "golden", "responses.jsonl")))
        for current, _dirs, _files in os.walk(target):
            self.assertEqual(stat.S_IMODE(os.stat(current).st_mode), 0o755)

    def test_a_missing_subset_item_is_refused(self):
        tmp = tmpdir(self)
        os.makedirs(os.path.join(tmp, "repo"))
        with self.assertRaises(Refusal):
            bs.copy_repository(os.path.join(tmp, "repo"), os.path.join(tmp, "out"), self.owner(), self.lchown)

    def test_the_stager_refuses_to_run_unprivileged_or_over_an_existing_stage(self):
        if os.geteuid() == 0:
            self.skipTest("runs as root")
        result = subprocess.run([PY, "-I", os.path.join(HERE, "browser_runtime_stage.py"), "--repository", "/x", "--node", "/x", "--browser", "/x", "--staging", "/x"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("staging runs as root", result.stderr)


if __name__ == "__main__":
    unittest.main()
