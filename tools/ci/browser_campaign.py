# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Driver of the Chromium runtime campaign (plan P3, D1) on a disposable GitHub-hosted ubuntu-24.04 runner, as root, for the
synthetic development campaign only. It reuses the isolation of the stand-in campaign (dedicated account, network, PID and
mount namespaces, zero capabilities, NoNewPrivs, strict socket policy, descriptor-based claim reading) and adds what a
browser needs and a stand-in did not:

* browser filesystem containment: besides the private /run, the home-like directories (/home, /root, /mnt, /media, /srv, /opt,
  /snap) are covered by read-only empty tmpfs mounts and /tmp by a fresh one, so the runner home, the workspace and the runner
  services are not reachable by ANY path of the browser's own view. Everything else (/usr, /etc, /var, /sys, /proc, /dev) is
  governed by the file permissions for the dedicated user, and that residual exposure is reported, not hidden;
* the exact browser identity: the staged tree digest is recomputed by the supervisor before the first launch and after the last;
* an AppArmor user-namespace exception named for ONE executable path (a flags=(unconfined) profile: the kernel keeps a task in it across execs, so the native host and helpers started by the browser inherit it as well; loaded only when the kernel restricts unprivileged user namespaces,
  removed and verified removed in the cleanup). Its attachment path names one executable; helpers the browser starts inherit it, and it confines nothing;
* an external observation of the live Chromium process tree (B-14) at two points of the harness, which the supervisor can
  refuse before any scenario runs;
* the harness result as an untrusted claim, read after every process is gone.

Without an approved browser identity (tests/browser/approved-browser.json empty) the campaign runs in PREPARE-ONLY mode: it stages,
verifies and runs the launcher preflight and the negative controls, and launches no browser, loads no AppArmor profile.
The verdict is always the supervisor's; nothing the runtime writes can change it.
"""
import argparse
import json
import os
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import browser_acquire as ba  # noqa: E402
import browser_runtime_prep as rp  # noqa: E402
import browser_standin_campaign as sc  # noqa: E402
import browser_standin_supervisor as sv  # noqa: E402

Refusal = rp.Refusal
STAGING = rp.STAGING_ROOT
EXT = f"{STAGING}/repo/apps/extension"
NODE = f"{STAGING}/node/bin/node"
BROWSER_DIR = f"{STAGING}/browser"
BROWSER_EXECUTABLE = "chrome-linux64/chrome"
BROWSER_PATH = f"{BROWSER_DIR}/{BROWSER_EXECUTABLE}"
LAUNCH = f"{STAGING}/tools/ci/browser_launch.py"
TEMPLATE = f"{EXT}/tests/browser/linux/signport-cft.apparmor.in"
PROFILE_FILE = f"{STAGING}/apparmor/signport-cft.profile"
PROFILE_LINE = "signport-cft (unconfined)"
PROFILES_LIST = "/sys/kernel/security/apparmor/profiles"
APPROVED = f"{EXT}/tests/browser/approved-browser.json"
IDENTITY = f"{EXT}/tests/browser/acquisition-identity.json"
RUNTIME_DIR = sc.RUNTIME_DIR
RESULT_DIR = "/var/lib/sp-run-result"
RESULT_FILE = "browser-evidence.json"
RESULT_LIMIT = 4 << 20
ACCOUNT = sc.ACCOUNT

# Directories whose host content must not exist in the browser's view: read-only empty tmpfs mounts. /tmp is a fresh writable one.
MASK_DIRS = ("/home", "/root", "/mnt", "/media", "/srv", "/opt", "/snap")
TMP_DIR = "/tmp"
MOUNT_OPTIONS = "ro,nosuid,nodev,noexec,mode=0755,size=64k"
CONTAIN_SCRIPT = (
    "set -e; "
    f"/usr/bin/mount -t tmpfs -o {MOUNT_OPTIONS} tmpfs /run; "
    f'for d in {" ".join(MASK_DIRS)}; do if [ -d "$d" ]; then /usr/bin/mount -t tmpfs -o {MOUNT_OPTIONS} tmpfs "$d"; fi; done; '
    f"/usr/bin/mount -t tmpfs -o rw,nosuid,nodev,noexec,mode=1777,size=64m tmpfs {TMP_DIR}; "
    'exec "$@"'
)
CONTAIN_SHELL = ("/bin/sh", "-c", CONTAIN_SCRIPT, "sh")
NATIVE_HOST_ROOTS = ("/etc/opt/chrome/native-messaging-hosts", "/etc/opt/chrome_for_testing/native-messaging-hosts",
                     "/etc/chromium/native-messaging-hosts", "/etc/opt/edge/native-messaging-hosts")
NATIVE_HOST_USER = ("google-chrome", "google-chrome-for-testing", "chromium", "microsoft-edge")
FORBIDDEN_HOSTS = ("org.signport.nativehost",)
DEADLINES = {"smoke": 240.0, "full": 1500.0}
OBSERVE_DEADLINE = 120.0
OBSERVATION_ORDER = ("browser-up", "host-live")

# ---- the approved identity -----------------------------------------------------------------------------------------


def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def expected_entry(identity, revision):
    """The approved entry the acquisition identity corresponds to; nothing else may be activated."""
    browser, archive, tree = identity["browser"], identity["archive"], identity["tree"]
    return {"platform": browser["platform"], "version": browser["version"], "revision": revision,
            "archiveSha256": archive["sha256"], "archiveBytes": archive["bytes"], "treeDigest": tree["digest"],
            "executable": tree["executable"]}


def activation(approved, identity, revision):
    """`prepare-only` for an empty list; `full` only for exactly the one entry the acquisition identity corresponds to."""
    listed = approved.get("approved")
    if not isinstance(listed, list):
        raise Refusal("approved-browser.json has no approved list")
    expected = expected_entry(identity, revision)
    if not listed:
        return {"mode": "prepare-only", "expected": expected}
    if len(listed) != 1 or listed[0] != expected:
        raise Refusal("the approved list is not exactly the one accepted browser identity")
    return {"mode": "full", "expected": expected}


def check_browser_tree(directory, expected, digest=ba.tree_digest):
    """The staged browser tree is exactly the accepted one: digest, file count and the executable's identity."""
    if expected["executable"] != BROWSER_EXECUTABLE:
        raise Refusal("the accepted executable is not the path the launch and the AppArmor profile are bound to")
    computed, files = digest(directory)
    if computed != expected["treeDigest"]:
        raise Refusal("the staged browser tree digest differs from the accepted digest")
    if expected["executable"] not in files:
        raise Refusal("the accepted executable is not in the staged tree")
    if not files[expected["executable"]][2]:
        raise Refusal("the accepted executable has no execute bit")
    return {"digest": computed, "files": len(files)}


# ---- containment (checked from outside, in the process's own view) ------------------------------------------------


def _top_mount(entries, mountpoint):
    at = [e for e in entries if e["mountpoint"] == mountpoint]
    parents = {e["parent"] for e in at}
    tops = [e for e in at if e["id"] not in parents]
    if len(tops) != 1:
        return None
    return tops[0]


def check_containment(mountinfo_text, view, hidden, isdir=os.path.isdir, listdir=os.listdir, lexists=os.path.lexists):
    """For every home-like directory that exists in the view: the top mount is a read-only empty tmpfs (nosuid, nodev, noexec)
    with nothing below it and nothing listed in it; /tmp is a fresh writable tmpfs with the same flags and nothing in it;
    and none of the runner's own trusted paths (`hidden`) exists in the view at all."""
    entries = rp.parse_mountinfo(mountinfo_text)
    problems = []
    for directory in MASK_DIRS:
        if not isdir(f"{view}{directory}"):
            continue
        top = _top_mount(entries, directory)
        if top is None or top["fstype"] != "tmpfs" or any(o not in top["options"] for o in ("ro", "nosuid", "nodev", "noexec")):
            problems.append(f"{directory} is not a read-only private tmpfs")
        elif [e for e in entries if e["parent"] == top["id"]]:
            problems.append(f"{directory} has mounts below the private tmpfs")
        elif listdir(f"{view}{directory}"):
            problems.append(f"{directory} is not empty in the view")
    top = _top_mount(entries, TMP_DIR)
    if top is None or top["fstype"] != "tmpfs" or "rw" not in top["options"] or any(o not in top["options"] for o in ("nosuid", "nodev", "noexec")):
        problems.append(f"{TMP_DIR} is not a fresh private tmpfs (rw, nosuid, nodev, noexec)")
    elif listdir(f"{view}{TMP_DIR}"):
        problems.append(f"{TMP_DIR} is not empty in the view")
    present = [path for path in hidden if lexists(f"{view}{path}")]
    if present:
        problems.append(f"runner paths exist in the browser's view: {present[:4]}")
    if problems:
        raise Refusal("; ".join(problems)[:600])
    return {"masked": [d for d in MASK_DIRS if isdir(f"{view}{d}")], "tmp": "fresh tmpfs"}


# ---- the sandbox assessment (B-14) ----------------------------------------------------------------------------------


def split_cmdline(raw):
    """Chromium rewrites its process title, so /proc/<pid>/cmdline can be ONE space-joined string instead of NUL-separated
    arguments. A single element with spaces is split on whitespace; separate elements are kept as they are."""
    args = [a for a in raw.split("\0") if a]
    if len(args) == 1 and " " in args[0]:
        args = args[0].split()
    return args


def switch_name(argument):
    """`--no-sandbox=1`, `-no-sandbox` and `--no-sandbox` are the same switch for a POSIX base::CommandLine; exact names only."""
    return argument.lstrip("-").split("=", 1)[0] if argument.startswith("-") else None


def forbidden_switch(argument):
    name = switch_name(argument)
    return name is not None and f"--{name}" in rp.FORBIDDEN_ARGUMENTS


def process_facts(pid, proc_root="/proc", read=sv.read_text):
    """What the supervisor reads from /proc/<pid> of one live process; nothing the process says about itself."""
    base = f"{proc_root}/{pid}"
    status = rp.parse_status(read(f"{base}/status"))
    _state, ppid, _start = sv.parse_stat(read(f"{base}/stat"))
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = None
    try:
        apparmor = read(f"{base}/attr/current").split("\0")[0].strip() or None
    except Refusal:
        apparmor = None
    namespaces = {}
    for kind in ("user", "pid", "net", "mnt"):
        try:
            namespaces[kind] = rp.read_namespace(pid, kind, proc_root)
        except Refusal:
            namespaces[kind] = None
    return {"pid": pid, "ppid": ppid, "state": _state, "exe": exe, "cmdline": split_cmdline(read(f"{base}/cmdline")),
            "uid": [int(x) for x in status["Uid"].split()], "noNewPrivs": int(status.get("NoNewPrivs", "-1")),
            "seccomp": int(status.get("Seccomp", "-1")), "capEff": status.get("CapEff"), "capBnd": status.get("CapBnd"),
            "apparmor": apparmor, "namespaces": namespaces}


def _kind(fact, browser_path, node_path, harness_pid):
    name = os.path.basename(fact["exe"] or "")
    if fact["exe"] == browser_path:
        types = [a.split("=", 1)[1] for a in fact["cmdline"] if a.startswith("--type=")]
        return types[0] if types else "browser"
    if fact["exe"] == f"{os.path.dirname(browser_path)}/chrome_crashpad_handler":
        return "crashpad"
    if fact["exe"] == node_path:
        if any(a.endswith("host.mjs") for a in fact["cmdline"]):
            return "native-host"
        return "harness" if fact["pid"] == harness_pid else "node"
    return "other"


def assess_browser_tree(facts, uid, harness_pid, phase, expected_profile, browser_path=BROWSER_PATH, node_path=NODE):
    """Definite properties only, each justified by how Chromium's Linux sandbox is documented to work (layer 1: new user, PID and
    network namespaces for the zygote's children, no capabilities; layer 2: a seccomp-bpf filter in every renderer). Nothing is
    demanded of a process role that is not documented to have it. The other fields are reported as observations."""
    failures, observations = [], []
    roles = {}
    zombies = [f["pid"] for f in facts if f.get("state") in ("Z", "X")]
    facts = [f for f in facts if f.get("state") not in ("Z", "X")]  # reaped by nobody: the harness is the PID namespace init
    for fact in facts:
        kind = _kind(fact, browser_path, node_path, harness_pid)
        roles.setdefault(kind, []).append(fact)
        observations.append({"pid": fact["pid"], "ppid": fact["ppid"], "role": kind, "seccomp": fact["seccomp"], "capEff": fact["capEff"],
                             "capBnd": fact["capBnd"], "noNewPrivs": fact["noNewPrivs"], "apparmor": fact["apparmor"],
                             "namespaces": fact["namespaces"], "argv": [a[:120] for a in fact["cmdline"][:30]]})
        if set(fact["uid"]) != {uid}:
            failures.append(f"{fact['pid']} ({kind}): not running as the dedicated user")
        if fact["noNewPrivs"] != 1:
            failures.append(f"{fact['pid']} ({kind}): NoNewPrivs is not set")
        for argument in fact["cmdline"]:
            if forbidden_switch(argument):
                failures.append(f"{fact['pid']} ({kind}): forbidden argument --{switch_name(argument)}")
        if kind == "other":
            failures.append(f"{fact['pid']}: an unexpected executable {fact['exe']}")
    harness = roles.get("harness", [])
    browser = roles.get("browser", [])
    if len(harness) != 1:
        failures.append("the harness process is not exactly one")
    if phase == "browser-up":
        if len(browser) != 1:
            failures.append(f"expected exactly one main browser process, found {len(browser)}")
        if not roles.get("renderer"):
            failures.append("no renderer process was observed")
        if not roles.get("zygote"):
            failures.append("no zygote process was observed")
    for main in browser:
        if main["ppid"] != harness_pid:
            failures.append(f"{main['pid']}: the main browser is not a child of the harness")
        if set(main["uid"]) != {uid} or main["capEff"] != "0000000000000000" or main["capBnd"] != "0000000000000000":
            failures.append(f"{main['pid']}: the main browser has capabilities")
        if expected_profile is not None and main["apparmor"] != expected_profile:
            failures.append(f"{main['pid']}: AppArmor attachment is {main['apparmor']!r}, expected {expected_profile!r}")
    main_ns = browser[0]["namespaces"] if len(browser) == 1 else {}
    for renderer in roles.get("renderer", []):
        if renderer["seccomp"] != 2:
            failures.append(f"{renderer['pid']}: a renderer without a seccomp filter (Seccomp={renderer['seccomp']})")
        if renderer["capEff"] != "0000000000000000":
            failures.append(f"{renderer['pid']}: a renderer with effective capabilities")
        for kind in ("user", "pid"):
            if main_ns and renderer["namespaces"].get(kind) in (None, main_ns.get(kind)):
                failures.append(f"{renderer['pid']}: a renderer shares the browser's {kind} namespace")
    if phase == "host-live":
        hosts = roles.get("native-host", [])
        if not hosts:
            failures.append("no native host process was observed")
        launcher_ns = harness[0]["namespaces"] if len(harness) == 1 else {}
        for host in hosts:
            if host["capEff"] != "0000000000000000" or host["capBnd"] != "0000000000000000":
                failures.append(f"{host['pid']}: the host has capabilities")
            for kind in ("user", "pid", "net", "mnt"):
                if launcher_ns.get(kind) is None or host["namespaces"].get(kind) != launcher_ns.get(kind):
                    failures.append(f"{host['pid']}: the host does not inherit the {kind} namespace of the harness")
    return {"phase": phase, "ok": not failures, "failures": failures[:12], "observations": observations, "zombies": zombies}


# ---- native host registrations and AppArmor ------------------------------------------------------------------------------


def registration_snapshot(roots, listdir=os.listdir):
    """Entry names of the registration locations, so a before/after comparison shows nothing was registered."""
    state = {}
    for root in roots:
        try:
            state[root] = sorted(listdir(root))
        except OSError:
            state[root] = None
    return state


def registration_roots(runner_home, runtime_home):
    user = [os.path.join(home, ".config", name, "NativeMessagingHosts") for home in (runner_home, runtime_home) for name in NATIVE_HOST_USER]
    return [*NATIVE_HOST_ROOTS, *user]


def check_no_forbidden_hosts(snapshot):
    found = [(root, name) for root, names in snapshot.items() for name in names or [] if any(name.startswith(f) for f in FORBIDDEN_HOSTS)]
    if found:
        raise Refusal(f"a forbidden native host registration exists: {found[:3]}")
    return "none"


def profile_loaded(read=lambda: open(PROFILES_LIST, encoding="utf-8").read()):
    try:
        return PROFILE_LINE in read().splitlines()
    except OSError:
        return False


def render_profile_file(template_path=TEMPLATE, target=PROFILE_FILE, staging_root=STAGING, resolve=True):
    with open(template_path, encoding="utf-8") as handle:
        text = rp.render_profile(handle.read(), BROWSER_DIR, staging_root, resolve)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    return target


def parse_profile(target=PROFILE_FILE, run=rp.run_command):
    """Syntax check without touching the kernel."""
    rc, out = run(["/usr/sbin/apparmor_parser", "--skip-kernel-load", "--skip-cache", target], 30)
    if rc != 0:
        raise Refusal(f"the profile does not parse: {out[:200]}")
    return "parsed, not loaded"


def load_profile(target=PROFILE_FILE, run=rp.run_command, loaded=profile_loaded):
    if loaded():
        raise Refusal("the campaign profile is already loaded")
    rc, out = run(["/usr/sbin/apparmor_parser", "--skip-cache", "-r", target], 30)
    if rc != 0:
        raise Refusal(f"the profile could not be loaded: {out[:200]}")
    if not loaded():
        raise Refusal("the profile is not listed after loading")
    return PROFILE_LINE


def unload_profile(target=PROFILE_FILE, run=rp.run_command, loaded=profile_loaded):
    if not loaded():
        return "not loaded"
    rc, out = run(["/usr/sbin/apparmor_parser", "-R", target], 30)
    if rc != 0:
        raise Refusal(f"the profile could not be removed: {out[:200]}")
    if loaded():
        raise Refusal("the profile is still listed after removal")
    return "removed"


# ---- the supervisor's operations -----------------------------------------------------------------------------------------


class BrowserOps(sc.RealOps):
    """The stand-in's privileged operations with the browser launch line. Needs root, namespaces and /proc of a Linux host."""

    def __init__(self, *args, hidden=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.hidden = list(hidden)
        self.expected_profile = None
        self.supervised = None
        self.harness_pid = None

    def track(self, supervised):
        self.supervised = supervised

    def argv(self, mode, isolated, mounted=True, scope="smoke"):
        """`mounted`: True is the full containment; "masks-off" keeps only the private /run (the containment negative control);
        False is the host mount namespace (the mount negative control)."""
        head = [*sc.UNSHARE_PID, *(["--net"] if isolated else []), *(sc.UNSHARE_MOUNT if mounted else ())]
        shell = CONTAIN_SHELL if mounted is True else (sc.PRIVATE_RUN_SHELL if mounted else ())
        home = f"{RUNTIME_DIR}/home"
        env = [f"HOME={home}", f"TMPDIR={RUNTIME_DIR}/tmp", "PATH=/usr/bin:/bin", f"SIGNPORT_HOST_NETNS={self.host_ns['net']}",
               f"SIGNPORT_LAUNCH_MODE={mode}"]
        if mode == "browser":
            env += [f"SIGNPORT_BROWSER_DIR={BROWSER_DIR}", f"SIGNPORT_BROWSER_PATH={BROWSER_PATH}", f"SIGNPORT_BROWSER_RESULT_DIR={RESULT_DIR}",
                    f"SIGNPORT_BROWSER_SCOPE={scope}", "SIGNPORT_OBSERVATION_POINT=1"]
        command = ["setpriv", f"--reuid={self.uid}", f"--regid={self.gid}", *sc.DROP, "--", "env", "-i", *env,
                   "/usr/bin/python3", "-B", "-I", LAUNCH]
        return head + ["--", *shell, *command]

    def evaluate(self, identity, extra):
        pid = identity["pid"]
        self.harness_pid = pid
        helpers = {"containment": lambda: check_containment(sv.read_text(f"{self.proc_root}/{pid}/mountinfo"), f"{self.proc_root}/{pid}/root", self.hidden)}
        helpers.update(extra)
        return super().evaluate(identity, helpers)

    def observe(self, identity, phase):
        """One external observation of the live process tree below the harness. Never uses anything the browser reports."""
        pid = identity["pid"]
        # The process was bound while it ran the launcher; after the exec its executable is the staged Node.js and nothing else.
        now = sv.snapshot(pid, self.proc_root)
        if now["exe"] != NODE or any(now[k] != identity[k] for k in ("starttime", "ppid", "uid")):
            raise Refusal("the harness process is not the bound process running the staged Node.js")
        # Chromium starts and ends short-lived helpers all the time. The process list of the dedicated uid is read BEFORE the tree, and a
        # process that is outside the tree is accepted only if it is really gone on a re-read: a live stray still fails.
        for attempt in range(6):
            listed = set(sv.processes_of_uid(self.uid, self.proc_root))
            tree = [pid, *sv.descendants(pid, self.proc_root)]
            outside = sorted(listed - set(tree))
            if not outside:
                break
            time.sleep(0.2)
        facts = []
        for member in tree:
            try:
                facts.append(process_facts(member, self.proc_root))
            except Refusal:
                continue  # exited while being read
        assessment = assess_browser_tree(facts, self.uid, pid, phase, self.expected_profile)
        if outside:
            assessment["ok"] = False
            assessment["failures"].append(f"processes of the dedicated user outside the harness tree: {outside[:5]}")
        return assessment

    def reset_result(self):
        fd = os.open(RESULT_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            try:
                os.unlink(RESULT_FILE, dir_fd=fd)
            except FileNotFoundError:
                pass
        finally:
            os.close(fd)

    def read_result(self):
        return rp.read_untrusted_claims(RESULT_DIR, RESULT_FILE, expected_uid=self.uid, max_bytes=RESULT_LIMIT)


# ---- one browser phase ---------------------------------------------------------------------------------------------------


def _read_line(supervised, end, now):
    """One complete stdout line of the released process, or None at end of output. A missed deadline is a refusal."""
    while True:
        index = supervised.buffer.find(b"\n")
        if index >= 0:
            line, supervised.buffer = supervised.buffer[:index], supervised.buffer[index + 1:]
            return line.decode("utf-8", "replace")
        if len(supervised.buffer) > 8192:
            raise Refusal("an output line of the harness is too long")
        remaining = end - now()
        if remaining <= 0:
            raise Refusal("the harness did not reach its next point in time")
        data = supervised._read_available(min(remaining, 0.2))
        if data is None:
            if supervised.child.poll() is not None:
                return None
            continue
        if data == b"":
            return None
        supervised.buffer += data


D3_TARGETS = ("chrome", "edge")
D3_AUTO_PER_TARGET = 26
D3_GRANTED_PER_TARGET = 13
D3_HUMAN_LISTED = 7
D3_SUITES = ("permissions", "onboarding", "revocation", "reconciliation")
# Scenarios per target, by suite and tier: tied to the catalog by a test of the extension (d3-run.test.mjs).
D3_AUTO_BY_SUITE = {"permissions": 4, "onboarding": 22, "revocation": 0, "reconciliation": 0}
D3_GRANTED_BY_SUITE = {"permissions": 3, "onboarding": 0, "revocation": 6, "reconciliation": 4}


# The validation level of this campaign is part of the plan the SUPERVISOR holds, fixed before the campaign: the harness must report
# the mode it ran in and a different one fails the phase. "limited" is level A of the two-level model (decision of the maintainer,
# Prompt 38.4): the automated Linux campaign runs every D3 scenario that needs no browser grant; the probe and the granted tier
# (14 per target) need the native prompt and are LISTED here as HUMAN_REQUIRED, never executed and never counted as passed. They
# are covered by the assisted Windows 11 campaign (docs/plans/P3-D3-windows-procedure.md).
D3_MODE = "limited"
D3_LIMITED_EXECUTED_PER_TARGET = 25
D3_LIMITED_EXECUTED_BY_SUITE = {"permissions": 4, "onboarding": 21, "revocation": 0, "reconciliation": 0}
D3_LIMITED_DEFERRED_PER_TARGET = 14
D3_LIMITED_DEFERRED_BY_SUITE = {"permissions": 3, "onboarding": 1, "revocation": 6, "reconciliation": 4}
# The 14 scenarios of level B, by id: the supervisor holds the identities, not only the counts (tied to the catalog by a test).
D3_LIMITED_DEFERRED_IDS = ["onboarding: the permission request in this browser is observed, never assumed", "permissions: a grant for the default port reaches that origin only", "permissions: a grant for another port reaches that port only", "permissions: subframes and navigation follow the granted origin", "revocation: cancelling the removal changes nothing", "revocation: confirmed removal", "revocation: removal declined in the Desktop still revokes locally", "revocation: registry changed during the removal", "revocation: host disconnects during the removal", "revocation: a double click removes once", "reconciliation: the connection survives a browser restart", "reconciliation: the connection survives a service worker restart", "reconciliation: a permission removed outside the extension deletes the approval", "reconciliation: a new grant does not revive the earlier approval"]
D3_DEFERRED_FIELDS = ("reason", "missing", "windows", "evidence", "criterion")
STATUS_HUMAN = "HUMAN_REQUIRED"


def check_d3_limited(evidence, d1_planned):
    """The D3 part of the full result in the limited mode: level A scenarios all passed, level B scenarios all listed.
    A claim of the harness: complete and consistent, never proved. Returns the number of scenarios that must have passed, or
    None when the claim is too broken to say, and the problems. A scenario that was attempted is a recorded scenario and must pass;
    nothing becomes HUMAN_REQUIRED by an outcome, only by this fixed plan."""
    problems = []
    d3 = evidence.get("d3")
    if d3.get("mode") != "limited":
        problems.append(f"the harness ran the D3 scenarios in the mode {d3.get('mode')!r}, the plan fixes 'limited'")
    plan = {"mode": "limited", "executed": D3_LIMITED_EXECUTED_PER_TARGET, "deferred": D3_LIMITED_DEFERRED_PER_TARGET, "humanRequired": D3_HUMAN_LISTED}
    if d3.get("plan") != plan:
        problems.append(f"the D3 plan is {d3.get('plan')!r}, not the expected one")
    targets = d3.get("targets")
    if not isinstance(targets, dict) or sorted(targets) != sorted(D3_TARGETS):
        return None, problems + ["the D3 result does not cover exactly the two targets"]
    scenarios = evidence.get("scenarios")
    if not isinstance(scenarios, list) or not all(isinstance(item, dict) for item in scenarios):
        return None, problems + ["the harness result has no scenario list"]
    ids = [item.get("id") for item in scenarios]
    if len(set(ids)) != len(ids):
        problems.append("a scenario id was recorded twice")
    if any(item.get("status") != "passed" for item in scenarios):
        problems.append("a recorded scenario did not pass")
    d3_scenarios = [item for item in scenarios if str(item.get("group", "")).startswith("d3-")]
    expected_d3 = len(D3_TARGETS) * D3_LIMITED_EXECUTED_PER_TARGET
    if len(d3_scenarios) != expected_d3:
        problems.append(f"{len(d3_scenarios)} D3 scenarios were recorded, expected {expected_d3}")
    if len(scenarios) - len(d3_scenarios) != d1_planned:
        problems.append(f"{len(scenarios) - len(d3_scenarios)} D1 scenarios were recorded, expected {d1_planned}")
    for name in D3_TARGETS:
        entry = targets[name]
        if not isinstance(entry, dict):
            return None, problems + [f"the D3 result of {name} is not an object"]
        mine = [item for item in d3_scenarios if item.get("target") == name]
        for suite in D3_SUITES:
            seen = sum(1 for item in mine if item.get("group") == f"d3-{suite}" and item.get("tier") == "auto")
            if seen != D3_LIMITED_EXECUTED_BY_SUITE[suite]:
                problems.append(f"{name}: {seen} scenarios of the D3 suite {suite} were recorded, expected {D3_LIMITED_EXECUTED_BY_SUITE[suite]}")
        if any(item.get("tier") != "auto" for item in mine):
            problems.append(f"{name}: a scenario of level B was recorded as executed in the limited mode")
        if any(isinstance(item.get("observations"), dict) and "permissionRequest" in item["observations"] for item in mine):
            problems.append(f"{name}: the access request was attempted although the plan defers it")
        if entry.get("grant") != "not-attempted" or entry.get("unavailable") not in (None, []):
            problems.append(f"{name}: the access request is not reported as not attempted")
        deferred = entry.get("deferred")
        if not isinstance(deferred, list) or len(deferred) != D3_LIMITED_DEFERRED_PER_TARGET:
            problems.append(f"{name}: the deferred scenarios are not exactly {D3_LIMITED_DEFERRED_PER_TARGET}")
            continue
        listed = [item.get("id") for item in deferred if isinstance(item, dict)]
        if len(listed) != len(deferred) or len(set(listed)) != len(listed):
            problems.append(f"{name}: the deferred scenarios are not unique objects")
        if sorted(str(item).removeprefix(f"{name}: ") for item in listed) != sorted(D3_LIMITED_DEFERRED_IDS):
            problems.append(f"{name}: the deferred scenarios are not the 14 fixed by the plan")
        if set(listed) & set(ids):
            problems.append(f"{name}: a scenario is both recorded and deferred")
        for item in deferred:
            if not isinstance(item, dict) or item.get("status") != STATUS_HUMAN or item.get("situation") != "not executed" or item.get("target") != name:
                problems.append(f"{name}: a deferred scenario is not listed as {STATUS_HUMAN} and not executed")
                break
            if not all(isinstance(item.get(key), str) and len(item[key]) > 10 for key in D3_DEFERRED_FIELDS):
                problems.append(f"{name}: a deferred scenario lacks its reason, precondition, procedure, evidence or criterion")
                break
        by_suite = {suite: sum(1 for item in deferred if isinstance(item, dict) and item.get("suite") == suite) for suite in D3_SUITES}
        if by_suite != D3_LIMITED_DEFERRED_BY_SUITE:
            problems.append(f"{name}: the deferred scenarios by suite are {by_suite}, expected {D3_LIMITED_DEFERRED_BY_SUITE}")
    human = d3.get("humanRequired")
    if not isinstance(human, list) or len(human) != D3_HUMAN_LISTED or not all(isinstance(item, dict) and str(item.get("status", "")).startswith("not executed") for item in human):
        problems.append("the properties that need a person are not all listed as not executed")
    return d1_planned + expected_d3, problems


def check_d3(evidence, d1_planned, mode=None):
    """Dispatches on the mode the SUPERVISOR holds (D3_MODE unless a test says otherwise), never on the harness's claim."""
    mode = D3_MODE if mode is None else mode
    d3 = evidence.get("d3")
    if not isinstance(d3, dict):
        return None, ["the harness result has no D3 section"]
    if mode == "limited":
        return check_d3_limited(evidence, d1_planned)
    return check_d3_native(evidence, d1_planned)


def check_d3_native(evidence, d1_planned):
    """The P3-D3 part of the full result. The evidence is a claim of the harness: this only decides whether the claim is
    COMPLETE and CONSISTENT, never that it is true. Returns the number of scenarios that must have passed, or None when the
    claim is too broken to say, and the problems.

    - the plan must be the one this supervisor expects (a harness that shrinks its own catalog cannot shrink the count);
    - each target must report what its browser did with the automated access request: granted (then every granted-tier
      scenario ran and passed) or refused (then every one is listed as unavailable and none is counted as passed); any other
      answer (no answer, inconsistent) is not a result;
    - the scenario list the harness REPORTED is re-counted here per target, suite and tier against fixed numbers, apart from the
      harness's own counters (this is a consistency check of a claim, not an independent observation of the browser);
    - the properties only a person can establish are listed and none of them is marked as executed."""
    problems = []
    d3 = evidence.get("d3")
    if not isinstance(d3, dict):
        return None, ["the harness result has no D3 section"]
    if d3.get("plan") != {"auto": D3_AUTO_PER_TARGET, "granted": D3_GRANTED_PER_TARGET, "humanRequired": D3_HUMAN_LISTED}:
        problems.append(f"the D3 plan is {d3.get('plan')!r}, not the expected one")
    targets = d3.get("targets")
    granted = 0
    if not isinstance(targets, dict) or sorted(targets) != sorted(D3_TARGETS):
        return None, problems + ["the D3 result does not cover exactly the two targets"]
    for name in D3_TARGETS:
        entry = targets[name]
        if not isinstance(entry, dict):
            return None, problems + [f"the D3 result of {name} is not an object"]
        unavailable = entry.get("unavailable")
        if entry.get("grant") == "granted":
            granted += 1
            if unavailable != []:
                problems.append(f"{name}: the access was granted but scenarios are listed unavailable")
        elif entry.get("grant") == "refused":
            if not isinstance(unavailable, list) or len(unavailable) != D3_GRANTED_PER_TARGET:
                problems.append(f"{name}: the access was refused but the granted scenarios are not all listed as unavailable")
            # Not a failure of the product, but the campaign did not produce the evidence: it cannot be approved as complete.
            problems.append(f"campaign incomplete: {name}-targeted artifact in Chrome for Testing: the browser did not grant the automated access request, so {D3_GRANTED_PER_TARGET} D3 scenarios (grant granularity, revocation, reconciliation) did not run; they need the branded-browser procedure")
        else:
            problems.append(f"{name}: the browser's answer to the access request is {entry.get('grant')!r}, which is not a result")
    expected_d3 = len(D3_TARGETS) * D3_AUTO_PER_TARGET + granted * D3_GRANTED_PER_TARGET
    scenarios = evidence.get("scenarios")
    if not isinstance(scenarios, list) or not all(isinstance(item, dict) for item in scenarios):
        return None, problems + ["the harness result has no scenario list"]
    d3_scenarios = [item for item in scenarios if str(item.get("group", "")).startswith("d3-")]
    if len(d3_scenarios) != expected_d3:
        problems.append(f"{len(d3_scenarios)} D3 scenarios were recorded, expected {expected_d3}")
    if len(scenarios) - len(d3_scenarios) != d1_planned:
        problems.append(f"{len(scenarios) - len(d3_scenarios)} D1 scenarios were recorded, expected {d1_planned}")
    ids = [item.get("id") for item in scenarios]
    if len(set(ids)) != len(ids):
        problems.append("a scenario id was recorded twice")
    if any(item.get("status") != "passed" for item in scenarios):
        problems.append("a recorded scenario did not pass")
    # Per target, suite and tier, against the fixed plan: a surplus in one place cannot make up for a gap in another.
    for name in D3_TARGETS:
        mine = [item for item in d3_scenarios if item.get("target") == name]
        for suite in D3_SUITES:
            for tier, table, enabled in (("auto", D3_AUTO_BY_SUITE, True), ("granted", D3_GRANTED_BY_SUITE, targets[name].get("grant") == "granted")):
                seen = sum(1 for item in mine if item.get("group") == f"d3-{suite}" and item.get("tier") == tier)
                want = table[suite] if enabled else 0
                if seen != want:
                    problems.append(f"{name}: {seen} {tier} scenarios of the D3 suite {suite} were recorded, expected {want}")
        # The probe's own observation must be what the target declares: the declared grant is not taken on its own word.
        probes = [item for item in mine if isinstance(item.get("observations"), dict) and "permissionRequest" in item["observations"]]
        if len(probes) != 1 or probes[0]["observations"]["permissionRequest"] != targets[name].get("grant"):
            problems.append(f"{name}: the declared access outcome does not match the probe scenario's observation")
    human = d3.get("humanRequired")
    if not isinstance(human, list) or len(human) != D3_HUMAN_LISTED or not all(isinstance(item, dict) and str(item.get("status", "")).startswith("not executed") for item in human):
        problems.append("the properties that need a person are not all listed as not executed")
    return d1_planned + expected_d3, problems


def check_result(evidence, scope, planned):
    """The harness evidence is an untrusted claim: it can only FAIL the phase, and a pass needs the exact expected shape."""
    problems = []
    if not isinstance(evidence, dict):
        return ["the harness result is not an object"]
    for key in ("counts", "cleanup", "browser", "isolation"):
        if not isinstance(evidence.get(key), dict):
            return [f"the harness result has no object {key}"]
    counts = evidence["counts"]
    if evidence.get("status") != "PASSED" or evidence.get("executed") is not True:
        problems.append(f"the harness reports {evidence.get('status')!r}")
    if evidence.get("reasons"):
        problems.append(f"the harness reports reasons: {str(evidence.get('reasons'))[:200]}")
    if scope == "smoke":
        if evidence.get("scope") != "smoke" or counts.get("passed") != 3 or counts.get("failed") != 0:
            problems.append(f"smoke counts are {counts}")
    elif scope == "full":
        expected, d3_problems = check_d3(evidence, planned)
        problems += d3_problems
        if expected is not None and (counts.get("passed") != expected or any(counts.get(k) for k in ("failed", "skipped", "blocked"))):
            problems.append(f"full counts are {counts}, expected {expected} passed")
    if evidence["cleanup"].get("ok") is not True:
        problems.append("the harness cleanup is not ok")
    browser = evidence["browser"]
    if browser.get("treeVerifiedAfterRun") is not True or evidence.get("registrationsUnchanged") is not True:
        problems.append("the harness did not confirm the tree and the registrations after the run")
    if evidence["isolation"].get("status") != "passed":
        problems.append("the discovery-isolation experiment did not pass")
    return problems


def run_browser_phase(scope, ops, planned, now=time.monotonic, sleep=time.sleep):
    outcome = {"phase": scope, "ok": False, "released": False, "exitCode": None, "observations": [], "problems": [], "claim": None, "result": None}
    problems = outcome["problems"]
    ops.reset_claims()
    ops.reset_result()
    supervised = sv.Supervised(ops.argv("browser", True, True, scope), ops.environment())
    ops.track(supervised)
    inactive = True
    try:
        supervised.start()
        supervised.wait_ready(sc.READY_DEADLINE)
        identity = ops.bind(supervised)
        results = ops.evaluate(identity, {})
        outcome["checks"] = {k: {"ok": v["ok"], "detail": sc._bounded(v["detail"])} for k, v in results.items()}
        trusted = sv.verdict(results, "pass")
        outcome["trusted"] = trusted
        if not trusted["ok"]:
            problems.append(f"the pre-launch inspection failed: {trusted['failed']}")
            supervised.deny()
        else:
            supervised.release(keep_stdin=True)
            supervised.buffer = b""
            outcome["released"] = True
            end = now() + DEADLINES[scope]
            while True:
                # The short deadline applies only while an observation is still due; afterwards the harness runs silently to its end.
                pending = len(outcome["observations"]) < len(OBSERVATION_ORDER)
                line = _read_line(supervised, min(end, now() + OBSERVE_DEADLINE) if pending else end, now)
                if line is None:
                    break
                if line.startswith("OBSERVE "):
                    # The harness is not trusted to choose which checks run: only the fixed ordered sequence is accepted.
                    label = line[8:].strip()
                    due = OBSERVATION_ORDER[len(outcome["observations"])] if pending else None
                    if label != due:
                        assessment = {"phase": label[:40], "ok": False, "failures": [f"unexpected observation point {label[:40]!r}, expected {due!r}"], "observations": []}
                    else:
                        assessment = ops.observe(identity, label)
                    outcome["observations"].append(assessment)
                    supervised.child.stdin.write(b"CONTINUE\n" if assessment["ok"] else b"ABORT\n")
                    supervised.child.stdin.flush()
                    if not assessment["ok"]:
                        problems.append(f"the sandbox assessment failed at {assessment['phase']}: {assessment['failures'][:3]}")
                elif len(outcome.setdefault("output", [])) < 20:
                    outcome["output"].append(line[:300])
            try:
                supervised.child.stdin.close()
            except OSError:
                pass
            outcome["exitCode"] = supervised.wait_exit(max(end - now(), 5.0))
    except Refusal as error:
        problems.append(f"lifecycle refused: {error}")
    except Exception as error:  # any unexpected failure is a failed phase, and the trusted cleanup still runs
        problems.append(f"lifecycle error: {type(error).__name__}")
    finally:
        if supervised.child is not None:
            supervised.kill_group()
            inactive = sc._confirm_inactive(supervised, ops, sleep, now)
            supervised.close()
    if not inactive:
        problems.append("processes of the campaign identity remain: the results were not collected")
    elif outcome["released"]:
        try:
            outcome["claim"] = ops.read_claims()
        except (Refusal, OSError) as error:
            problems.append(f"the launcher claim could not be read: {str(error)[:120]}")
        try:
            evidence = ops.read_result()
            outcome["result"] = {k: evidence.get(k) for k in ("status", "executed", "scope", "counts", "reasons", "isolation", "browser", "launch", "cleanup", "registrationsUnchanged", "artifacts", "suites", "d3")}
            outcome["resultScenarios"] = [{"id": s.get("id"), "status": s.get("status"), "failures": (s.get("failures") or [])[:3]} for s in evidence.get("scenarios", []) if s.get("status") != "passed"][:30]
            problems += check_result(evidence, scope, planned)
        except (Refusal, OSError, TypeError, AttributeError) as error:
            problems.append(f"the harness result could not be read: {str(error)[:120]}")
        if outcome["exitCode"] != 0:
            problems.append(f"the harness exit status is {outcome['exitCode']}")
        if len(outcome["observations"]) != 2:
            problems.append(f"expected 2 sandbox observations, got {len(outcome['observations'])}")
    outcome["ok"] = not problems and outcome["released"]
    return outcome


# ---- the campaign ------------------------------------------------------------------------------------------------------------

PREFLIGHT_CASES = (
    sc.Case("preflight-positive", "preflight", True, "pass", (), False, 0, (), False),
    # Private mount namespace and private /run, but NOT the home-like masks: must be rejected for the containment, never released.
    sc.Case("negative-not-contained", "preflight", True, "reject", ("containment",), False, 3, (), True, ("sockets-view",),
            (("containment", "is not a read-only private tmpfs"),), False, "masks-off"),
    sc.Case("negative-not-mount-isolated", "preflight", True, "reject", ("namespace-mnt",), False, 3, (), True,
            (*sc.MOUNT_NEGATIVE_TOLERATED, "containment"), (("namespace-mnt", "in the host mount namespace"),), False, False),
)


def d3_levels(report):
    """What the report says about D3, computed by the supervisor from its own verdicts and fixed plan, never from a harness claim.
    LINUX_AUTOMATION is PASS only when the full phase passed; the isolation controls are the preflight cases and the smoke phase;
    the grant-dependent scenarios are HUMAN_REQUIRED by the plan (or NOT_RUN when the Linux level did not complete);
    READINESS is never accepted here: while any level B evidence is missing it is PENDING_HUMAN, and NOT_READY when level A failed."""
    phases = report.get("phases", {})
    isolation_ok = bool(report.get("preflight")) and all(o["ok"] for o in report["preflight"]) and bool(phases.get("smoke", {}).get("ok"))
    full = phases.get("full")
    linux = "NOT_RUN" if full is None else ("PASS" if full["ok"] else "FAIL")
    deferred = len(D3_TARGETS) * D3_LIMITED_DEFERRED_PER_TARGET
    if D3_MODE != "limited" or linux != "PASS":
        grant = {"NOT_RUN": 0, STATUS_HUMAN: 0}
        grant["NOT_RUN"] = deferred
    else:
        grant = {"NOT_RUN": 0, STATUS_HUMAN: deferred}
    ready = "PENDING_HUMAN" if (linux == "PASS" and isolation_ok) else "NOT_READY"
    return {
        "mode": D3_MODE,
        "linuxAutomation": linux,
        "isolationControls": "PASS" if isolation_ok else ("NOT_RUN" if not phases.get("smoke") else "FAIL"),
        "grantDependentScenarios": grant,
        "humanEvidencePending": D3_HUMAN_LISTED,
        "readiness": ready,
        "note": "level A (automated Linux) only; level B (Windows 11, Google Chrome and Microsoft Edge) is pending and is required for the D3 acceptance",
    }


def final_status(report):
    failures = [o["case"] for o in report["preflight"] if not o["ok"]]
    failures += [f"setup:{n}" for n, r in report["setup"].items() if not r["ok"]]
    if len(report["preflight"]) != len(PREFLIGHT_CASES):
        failures.append("preflight-incomplete")
    if report["mode"] == "full":
        for phase in ("smoke", "full"):
            outcome = report["phases"].get(phase)
            if outcome is None or not outcome["ok"]:
                failures.append(f"phase:{phase}")
    if not report["cleanup"]["ok"]:
        failures.append("cleanup")
    out = {"status": "failed" if failures else ("passed" if report["mode"] == "full" else "prepared"), "failures": sorted(set(failures))}
    if report["mode"] == "full":
        out["d3"] = d3_levels(report)
    return out


PLANNED_SCENARIOS = 146
RESIDUAL_EXPOSURE = (
    "outside the masked directories the browser's view still contains /usr, /etc, /var, /sys, /proc (its own PID namespace), /dev and "
    "the root-owned staging tree; access there is decided by file permissions for the dedicated uid, which the setup attempts "
    "and the socket scan of the process's own view check, not by the mount namespace"
)


SHARED_WRITABLE = ("/var/tmp", "/var/crash", "/dev/shm", "/dev/mqueue")


def sweep_uid_files(uid, roots=SHARED_WRITABLE, lstat=os.lstat, walk=os.walk, remove=os.unlink):
    """World-writable host locations stay shared in the browser's view. Anything the dedicated uid left there is removed
    before its account goes (a file of a uid with no account is residue); only entries owned by that uid are touched."""
    removed = []
    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        for current, dirs, files in walk(root, followlinks=False):
            for name in [*files, *dirs]:
                path = os.path.join(current, name)
                try:
                    st = lstat(path)
                except OSError:
                    continue
                if st.st_uid == uid and not stat.S_ISDIR(st.st_mode):
                    remove(path)
                    removed.append(path)
        for current, dirs, _files in walk(root, topdown=False, followlinks=False):
            for name in dirs:
                path = os.path.join(current, name)
                try:
                    if lstat(path).st_uid == uid:
                        os.rmdir(path)
                        removed.append(path)
                except OSError:
                    continue
    return {"removed": len(removed), "examples": removed[:5]}


def _remove_result_dir(uid):
    st = os.lstat(RESULT_DIR)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
        raise Refusal("the result directory is not owned by the campaign account; not removing it")
    import shutil

    shutil.rmtree(RESULT_DIR)
    return "removed"


def fallback():
    """Only for a campaign that died before its own cleanup: remove the AppArmor profile it loaded (while the staged profile file
    still exists), then the stand-in campaign's fallback (processes, account, runtime data, staging), then the result directory."""
    import pwd

    if os.geteuid() != 0:
        print("refused: the fallback cleanup must run as root", file=sys.stderr)
        return 1
    try:
        uid = pwd.getpwnam(ACCOUNT).pw_uid
    except KeyError:
        uid = None
    steps = []
    if profile_loaded():
        steps.append(("unload-apparmor", lambda: unload_profile(), ()))
    result = sv.run_cleanup(steps) if steps else {"ok": True, "steps": []}
    print(json.dumps(result, default=str))
    status = 0 if result["ok"] else 1
    if not result["ok"]:
        # The staged profile file is the only handle to remove the loaded profile: keep the staging tree for manual attention.
        print("the profile could not be removed: the staging tree is kept", file=sys.stderr)
        return 1
    status |= sc.fallback_cleanup()
    if os.path.lexists(RESULT_DIR):
        if uid is None:
            print("the result directory exists but its owner account is gone: manual attention needed", file=sys.stderr)
            return 1
        try:
            _remove_result_dir(uid)
        except (Refusal, OSError) as error:
            print(f"result directory: {error}", file=sys.stderr)
            status = 1
    return status


def _main(argv):
    import pwd
    import shutil
    import subprocess

    if argv == ["--fallback-cleanup"]:
        return fallback()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--prepare-only", action="store_true", help="never enter the browser phases, whatever approved-browser.json holds")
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
    state = {}

    def check(name, fn):
        try:
            setup[name] = {"ok": True, "detail": fn()}
        except Exception as error:  # any failure is a recorded setup failure: fail closed, keep the evidence
            setup[name] = {"ok": False, "detail": f"{type(error).__name__}: {str(error)[:2500]}"}

    sv.account_precheck(ACCOUNT, pwd.getpwnam, sv.processes_of_uid)
    if not os.path.isfile(os.path.join(STAGING, sc.MARKER_FILE)):
        print("refused: the staging tree does not carry the campaign marker", file=sys.stderr)
        return 1
    for path in (RUNTIME_DIR, RESULT_DIR):
        if os.path.lexists(path):
            print(f"refused: {path} already exists", file=sys.stderr)
            return 1
    try:
        rp.ancestors_trusted(RUNTIME_DIR)
        rp.ancestors_trusted(RESULT_DIR)
    except (Refusal, OSError) as error:
        print(f"refused: a runtime directory parent is not trusted: {error}", file=sys.stderr)
        return 1
    subprocess.run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--user-group", ACCOUNT], check=True)
    entry = pwd.getpwnam(ACCOUNT)
    uid, gid = entry.pw_uid, entry.pw_gid
    host_ns = {}
    hidden = [os.path.realpath(p) for p in (args.runner_home, args.workspace, args.runner_temp, os.path.dirname(args.marker))]
    ops = BrowserOps(uid, gid, args.runner_uid, host_ns, hidden=hidden)
    start_inventory = ""

    def prepare():
        for path in (RUNTIME_DIR, f"{RUNTIME_DIR}/home", f"{RUNTIME_DIR}/tmp", RESULT_DIR):
            os.makedirs(path, mode=0o700)
            os.chown(path, uid, gid)
        host_ns.update({kind: rp.read_namespace(1, kind) for kind in ("net", "pid", "user", "mnt")})
        with open("/proc/self/mountinfo", encoding="utf-8") as handle:
            ops.host_mounts_before = rp.normalize_mounts(handle.read())
        return "runtime and result directories, host namespaces and host mount table recorded"

    check("prepare", prepare)
    check("exclusive-uid", lambda: sv.check_exclusive_uid(uid, args.runner_uid, os.geteuid(), sv.processes_of_uid))
    check("staging", lambda: rp.check_staging(STAGING, 0, uid, gid, allow_internal_links=True, minimum_entries=2000))
    check("no-bytecode", lambda: sc._no_bytecode(STAGING))

    def decide():
        playwright = load_json(f"{EXT}/node_modules/playwright-core/browsers.json")
        revision = next(b["revision"] for b in playwright["browsers"] if b["name"] == "chromium")
        state["activation"] = activation(load_json(APPROVED), load_json(IDENTITY), revision)
        if args.prepare_only:
            state["activation"] = {**state["activation"], "mode": "prepare-only"}
        return {"mode": state["activation"]["mode"], "expected": state["activation"]["expected"]}

    check("approved-identity", decide)
    check("browser-tree", lambda: check_browser_tree(BROWSER_DIR, state["activation"]["expected"]))
    check("apparmor-profile", lambda: (render_profile_file(), parse_profile())[1])

    def inventory():
        nonlocal start_inventory
        start_inventory = rp.staging_inventory(STAGING)[0]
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
        python, module = "/usr/bin/python3", f"{STAGING}/tools/ci/browser_runtime_prep.py"
        report = {}
        for path, kind, _required in specs:
            action = {"no-traverse": "traverse", "no-read": "read", "no-write": "write"}[kind]
            rc, out = rp.run_command(["setpriv", f"--reuid={uid}", f"--regid={gid}", *sc.DROP, python, "-B", "-I", module, "access", "--path", path, "--kind", action])
            if rc != 0:
                raise Refusal(f"the access attempt on {path} failed to run")
            if json.loads(out).get("allowed") is not False:
                raise Refusal(f"the dedicated user could {action} {path}")
            report[path] = "denied"
        return report

    check("access-attempts", attempts)
    check("socket-policy-control", lambda: sc._socket_policy_control(uid, gid))
    check("host-socket-inventory", lambda: sc._host_socket_inventory(uid, gid))
    check("mount-control-host", ops.host_mount_control)
    check("host-positive-control", lambda: rp.check_positive_control(rp.probe_all()))
    check("userns-policy", rp.read_userns_policy)
    roots = registration_roots(args.runner_home, f"{RUNTIME_DIR}/home")
    before = {}

    def registrations():
        before.update(registration_snapshot(roots))
        return {"roots": len(before), "forbidden": check_no_forbidden_hosts(before)}

    check("native-host-registrations-before", registrations)

    def apparmor():
        if state["activation"]["mode"] != "full":
            return "prepare-only: nothing is loaded"
        policy = setup["userns-policy"]["detail"]
        if not policy.get("profileRequired"):
            return f"not required: apparmor_restrict_unprivileged_userns={policy.get('apparmor_restrict_unprivileged_userns')}"
        detail = load_profile()
        ops.expected_profile = PROFILE_LINE
        return detail

    if all(r["ok"] for r in setup.values()):
        check("apparmor-load", apparmor)
    full = state.get("activation", {}).get("mode") == "full"
    allow = all(r["ok"] for r in setup.values())

    def remove_runtime():
        shutil.rmtree(RUNTIME_DIR)
        return "removed"

    def remove_account():
        subprocess.run(["userdel", ACCOUNT], check=True)
        return "removed"

    def remove_staging():
        if not os.path.isfile(os.path.join(STAGING, sc.MARKER_FILE)):
            raise Refusal("the staging tree lost its campaign marker; not removing it")
        shutil.rmtree(STAGING)
        return "removed"

    def account_gone():
        try:
            pwd.getpwnam(ACCOUNT)
            return False
        except KeyError:
            return True

    def hosts_unchanged():
        after = registration_snapshot(roots)
        if after != before:
            raise Refusal("a native host registration location changed")
        return check_no_forbidden_hosts(after)

    steps = sc.cleanup_steps(ops, start_inventory, remove_runtime, remove_account, remove_staging, account_gone)
    extra = [("unload-apparmor", unload_profile, ("no-residual-processes",)),
             ("browser-tree-unchanged", lambda: check_browser_tree(BROWSER_DIR, state["activation"]["expected"]), ("no-residual-processes",)),
             ("native-hosts-unchanged", hosts_unchanged, ("no-residual-processes",)),
             ("remove-result-dir", lambda: _remove_result_dir(uid), ("no-residual-processes",))]
    sweep_at = next(i for i, step in enumerate(steps) if step[0] == "remove-account")
    steps.insert(sweep_at, ("sweep-shared-writable", lambda: sweep_uid_files(uid), ("no-residual-processes",)))
    steps = [(n, f, (*d, "sweep-shared-writable") if n == "remove-account" else d) for n, f, d in steps]
    index = next(i for i, step in enumerate(steps) if step[0] == "remove-staging")
    steps[index] = ("remove-staging", steps[index][1], (*steps[index][2], "unload-apparmor", "browser-tree-unchanged"))
    steps[index:index] = extra

    report = {"schema": 2, "candidate": args.candidate, "mode": state.get("activation", {}).get("mode", "unknown"), "setup": setup,
              "preflight": [], "phases": {}, "residualExposure": RESIDUAL_EXPOSURE, "released": allow}
    for case in PREFLIGHT_CASES:
        try:
            report["preflight"].append(sc.run_case(case, ops, allow))
        except Exception as error:
            report["preflight"].append({"case": case.name, "ok": False, "problems": [f"unexpected {type(error).__name__}"]})
    if full and allow and all(o["ok"] for o in report["preflight"]):
        for phase in ("smoke", "full"):
            try:
                report["phases"][phase] = run_browser_phase(phase, ops, PLANNED_SCENARIOS)
            except Exception as error:
                report["phases"][phase] = {"phase": phase, "ok": False, "problems": [f"unexpected {type(error).__name__}"]}
            if not report["phases"][phase]["ok"]:
                break
    report["cleanup"] = sv.run_cleanup(steps)
    report.update(final_status(report))
    sc.write_evidence(args.evidence, report)
    print(json.dumps({"status": report["status"], "failures": report["failures"], **({"d3": report["d3"]} if "d3" in report else {})}))
    return 0 if report["status"] in ("passed", "prepared") else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as error:
        record = {"schema": 2, "status": "failed", "failures": ["driver-exception"], "driverException": f"{type(error).__name__}: {str(error)[:300]}"}
        try:
            sc.write_evidence(argv[argv.index("--evidence") + 1], record)
        except (ValueError, IndexError, OSError):
            pass
        print(json.dumps({"status": "failed", "failures": ["driver-exception"]}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
