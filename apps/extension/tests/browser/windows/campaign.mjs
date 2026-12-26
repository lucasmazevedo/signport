#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// The assisted Windows 11 campaign (level B of P3-D3): real Google Chrome and Microsoft Edge, disposable profiles, the synthetic
// host only. One tool, subcommands: preflight, prepare, start, run, answer, report, status, stop, cleanup.
//
// Test only. UNVERIFIED on Windows until the first run of the procedure (docs/plans/P3-D3-windows-procedure.md): every Windows
// specific assumption (registry paths, App Paths, the debugging port of the branded browsers) is isolated in this file.
// It never touches the real Desktop host registration, certificates, tokens, PINs or OperationalSigning, and no browser flag
// that weakens a protection is used: the page origins are answered inside the browser by request interception (d3-driver.mjs),
// so no hosts-file entry, no certificate and no local web server are needed.
import { fork, spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import net from "node:net";
import { homedir, version as osVersion, tmpdir, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import {
  createBudget,
  createOps,
  createProgress,
  createScope,
  InfrastructureFailure,
  LIMITS,
  monotonicMs,
  withTimeout,
  wrapKit,
} from "../bounded.mjs";
import { ABRUPT_SCENARIOS } from "../d3-abrupt.mjs";
import { createKit } from "../d3-driver.mjs";
import { runD3 } from "../d3-run.mjs";
import { D3_AUTO, D3_GRANTED } from "../d3-scenarios.mjs";
import { createSystem } from "../system.mjs";
import {
  closeGracefully,
  grantedHostsFrom,
  listProcesses,
  matchProfileProcesses,
  profileLabel,
  profileLocked,
} from "./browser-control.mjs";
import { artifactMatchesPrepared, EXTENSION_ID, expectedArtifact, installExtension } from "./discovery.mjs";
import { officialRunDecision, refusalPrecondition, resumePlan, selectCatalog } from "./groups.mjs";
import { createWriter, journalFile, observationTarget, readJournal, reduceFile, reduceJournal } from "./journal.mjs";
import {
  acceptEvidence,
  BROWSERS,
  buildReport,
  cleanSlate,
  mayAnswer,
  nativeManifest,
  ownsProcess,
  PRESETS,
  REAL_REGISTRY,
  REGISTRY,
  registrationPlan,
  removalPlan,
  sanitize,
  stopsCampaign,
  waitGone,
  wrapperText,
} from "./lib.mjs";
import { ID, OBSERVE, STEP } from "./matrix.mjs";
import { campaignKitExtras, fileGate, rowsOf } from "./operator.mjs";
import { STEP_SCENARIOS, say, WAIT_MS } from "./steps.mjs";
import { createWatchdog, superviseChild } from "./supervisor.mjs";

// The assisted campaign runs the catalog in the native mode (a person answers the prompt), whatever the automated plan fixes.
const HERE = dirname(fileURLToPath(import.meta.url));
const EXTENSION = resolve(HERE, "../../..");
const REPO = resolve(EXTENSION, "../..");
const HOST_SCRIPT = join(EXTENSION, "tests/host/host.mjs");
const PORTS = { chrome: 9333, edge: 9334 };
const APP_PATHS = {
  chrome: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe",
  edge: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe",
};
const WORK_PREFIX = "signport-d3-";

// ---- Windows access (everything that needs the machine) -----------------------------------------------------------------

const run = (command, args, options = {}) =>
  spawnSync(command, args, { encoding: "utf8", windowsHide: true, ...options });
/** The (Default) value of a registry key, or null when the key does not exist. */
export function regDefault(key) {
  const out = run("reg", ["query", key, "/ve"]);
  if (out.status !== 0) return null;
  const match = /REG_SZ\s+(.*)$/m.exec(out.stdout);
  return match ? match[1].trim() : "";
}
// Only the test host's own keys can be written or removed: the real Desktop host (org.signport.nativehost) can never reach reg.
const ownKey = (key) => {
  if (!Object.values(REGISTRY).includes(key) || Object.values(REAL_REGISTRY).includes(key))
    throw new Error("refusing to touch a registry key that is not the campaign's test host key");
  return key;
};
const regAdd = (key, value) => run("reg", ["add", ownKey(key), "/ve", "/t", "REG_SZ", "/d", value]).status === 0; // no /f: a key created since the check fails here instead of being overwritten
const regDelete = (key) => run("reg", ["delete", ownKey(key), "/f"]).status === 0;
const alive = (pid) => run("tasklist", ["/FI", `PID eq ${pid}`, "/NH"]).stdout.includes(String(pid));
/** Image path and start time of a process, or null: a pid alone can be reused by another process after ours ended. */
function identityOf(pid) {
  const query = `$p = Get-Process -Id ${Number(pid)} -ErrorAction SilentlyContinue; if ($p) { $p.Path; $p.StartTime.ToFileTimeUtc() }`;
  const [path, started] = run("powershell", ["-NoProfile", "-Command", query]).stdout.trim().split(/\r?\n/);
  return path && started ? { path, started } : null;
}
/** Kills a process this campaign started, and only it: an identity that no longer matches the recorded one is left alone. */
function killOwned(record) {
  if (!record || !alive(record.pid)) return true;
  if (!ownsProcess(record.identity, identityOf(record.pid))) return false;
  run("taskkill", ["/PID", String(record.pid), "/T", "/F"]);
  const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  return waitGone(() => alive(record.pid), { sleep, now: monotonicMs });
}
const portFree = (port) =>
  new Promise((done) => {
    const server = net.createServer();
    server.once("error", () => done(false));
    server.listen(port, "127.0.0.1", () => server.close(() => done(true)));
  });

function browserInfo(name) {
  const exe = regDefault(APP_PATHS[name]);
  if (!exe || !existsSync(exe)) return { name, found: false };
  const version = run("powershell", [
    "-NoProfile",
    "-Command",
    `(Get-Item -LiteralPath '${exe.replaceAll("'", "''")}').VersionInfo.ProductVersion`,
  ]);
  return { name, found: true, exe, version: version.stdout.trim() };
}

// ---- state --------------------------------------------------------------------------------------------------------------

const arg = (name, fallback) => {
  const at = process.argv.indexOf(`--${name}`);
  return at > 0 ? process.argv[at + 1] : fallback;
};
const statePath = (work) => join(work, "state.json");
const loadState = (work) => JSON.parse(readFileSync(statePath(work), "utf8"));
/** Written beside and renamed over: an interruption leaves the previous complete state, never half of one. */
const writeAtomic = (file, text) => {
  writeFileSync(`${file}.tmp`, text);
  renameSync(`${file}.tmp`, file);
};
const saveState = (work, state) => writeAtomic(statePath(work), JSON.stringify(state, null, 2));
const out = (value) => process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
const ownedWork = (work) => dirname(resolve(work)) === resolve(tmpdir()) && basename(work).startsWith(WORK_PREFIX);
const clean = (work, state) => ({ home: homedir(), user: userInfo().username, work: state?.work ?? work });

// ---- preflight (read only) ----------------------------------------------------------------------------------------------

async function preflight() {
  const problems = [];
  const info = { platform: process.platform, os: osVersion(), node: process.version };
  if (process.platform !== "win32") problems.push("this campaign runs on Windows 11 only");
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major < 22 || (major === 22 && minor < 19)) problems.push("Node.js 22.19 or newer is required");
  const tool = (name, args) => {
    const result = run(name, args, { shell: process.platform === "win32" });
    return result.status === 0 ? result.stdout.trim().split("\n")[0] : null;
  };
  info.git = tool("git", ["--version"]);
  info.pnpm = tool("pnpm", ["--version"]);
  if (!info.git) problems.push("git is not available");
  if (!info.pnpm) problems.push("pnpm is not available");
  const head = run("git", ["-C", REPO, "rev-parse", "HEAD"]).stdout.trim();
  const dirty = run("git", ["-C", REPO, "status", "--porcelain"]).stdout.trim();
  info.head = head;
  info.workingTreeClean = dirty === "";
  if (dirty !== "")
    problems.push("the working tree is not clean: use a separate checkout or worktree of the candidate");
  const wanted = arg("candidate");
  if (wanted && wanted !== head) problems.push(`HEAD is ${head}, the candidate is ${wanted}`);
  info.browsers = {};
  for (const name of BROWSERS) {
    info.browsers[name] = browserInfo(name);
    if (!info.browsers[name].found) problems.push(`${name} was not found through its App Paths registration`);
    const existing = regDefault(REGISTRY[name]);
    const plan = registrationPlan(name, existing);
    info.browsers[name].testHostRegistration = existing === null ? "absent" : "PRESENT";
    if (!plan.ok) problems.push(`${name}: ${plan.reason}`);
    // Read for the record only: the real Desktop host is never written or removed by this campaign.
    info.browsers[name].realHostRegistration =
      regDefault(REAL_REGISTRY[name]) === null ? "absent" : "present (not touched)";
    if (!(await portFree(PORTS[name]))) problems.push(`the debugging port ${PORTS[name]} of ${name} is in use`);
  }
  const leftovers = readdirSync(tmpdir()).filter((entry) => entry.startsWith(WORK_PREFIX));
  info.leftoverWorkDirectories = leftovers;
  if (leftovers.length > 0) problems.push("a work directory of an earlier campaign exists: run cleanup for it first");
  out({ ok: problems.length === 0, problems, info });
  return problems.length === 0 ? 0 : 1;
}

// ---- prepare ------------------------------------------------------------------------------------------------------------

function prepare() {
  const candidate = arg("candidate");
  if (!candidate) throw new Error("--candidate <sha> is required");
  const head = run("git", ["-C", REPO, "rev-parse", "HEAD"]).stdout.trim();
  if (head !== candidate) throw new Error(`HEAD is ${head}, not the candidate`);
  const work = join(tmpdir(), `${WORK_PREFIX}${randomBytes(4).toString("hex")}`);
  if (work.includes("%")) throw new Error("a % in the temporary path would be expanded by the host wrapper");
  for (const sub of ["state", "manifests", "presets", "profiles"]) mkdirSync(join(work, sub), { recursive: true });
  const nonce = randomBytes(8).toString("hex");
  const evidence = resolve(
    arg("evidence", join(homedir(), "signport-d3-evidence", `${candidate.slice(0, 8)}-${nonce.slice(0, 6)}`)),
  );
  if (existsSync(evidence) && readdirSync(evidence).length > 0)
    throw new Error("the evidence directory is not empty: the evidence of another campaign is never reused");
  mkdirSync(join(evidence, "shots"), { recursive: true });
  writeFileSync(join(evidence, "campaign.json"), JSON.stringify({ candidate, nonce }));
  if (!existsSync(join(EXTENSION, "node_modules"))) {
    const installed = run("pnpm", ["install", "--frozen-lockfile"], { cwd: EXTENSION, shell: true });
    if (installed.status !== 0) throw new Error("pnpm install --frozen-lockfile failed");
  }
  // Build the synthetic artifacts. The package script uses a POSIX environment assignment, so the variable is set here.
  const env = { ...process.env, SIGNPORT_ARTIFACT: "synthetic" };
  const steps = [
    ["run", "gen"],
    ["exec", "wxt", "build", "-b", "chrome", "--mv3"],
    ["exec", "wxt", "build", "-b", "edge", "--mv3"],
  ];
  for (const step of steps) {
    const built = run("pnpm", step, { cwd: EXTENSION, env, shell: true });
    if (built.status !== 0) throw new Error(`pnpm ${step.join(" ")} failed: ${sanitize(built.stderr, { work })}`);
  }
  const artifacts = {};
  for (const name of BROWSERS) {
    const dir = join(EXTENSION, ".output/synthetic", `${name}-mv3`);
    const built = expectedArtifact({ dir, readFile: (path) => readFileSync(path) });
    artifacts[name] = { dir, manifestSha256: built.manifestSha256, workerSha256: built.workerSha256 };
  }
  writeFileSync(
    join(work, "host.cmd"),
    wrapperText({
      node: process.execPath,
      hostScript: HOST_SCRIPT,
      scenario: join(work, "scenario"),
      trace: join(work, "state", "trace"),
    }),
  );
  for (const [name, preset] of Object.entries(PRESETS))
    writeFileSync(join(work, "presets", `${name}.json`), JSON.stringify(preset, null, 2));
  writeFileSync(join(work, "scenario"), JSON.stringify(PRESETS["default-only"]));
  saveState(work, {
    candidate,
    nonce,
    work,
    evidence,
    artifacts,
    installs: {},
    registrations: {},
    processes: {},
    ids: {},
    createdAt: new Date().toISOString(),
  });
  out({ ok: true, work, evidence, artifacts });
}

// ---- start / stop -------------------------------------------------------------------------------------------------------

async function waitFor(check, timeoutMs, step = 500) {
  for (let waited = 0; waited < timeoutMs; waited += step) {
    const value = await check();
    if (value) return value;
    await new Promise((resolveWait) => setTimeout(resolveWait, step));
  }
  return null;
}
const targets = async (port) => {
  try {
    return await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  } catch {
    return null;
  }
};

function launch(state, name) {
  const info = browserInfo(name);
  if (!info.found) throw new Error(`${name} not found`);
  const profile = join(state.work, "profiles", name);
  mkdirSync(profile, { recursive: true });
  const child = spawn(
    info.exe,
    [
      `--user-data-dir=${profile}`,
      `--remote-debugging-port=${PORTS[name]}`,
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    {
      detached: true,
      stdio: "ignore",
      windowsHide: false,
    },
  );
  child.unref();
  state.processes[name] = { pid: child.pid, exe: info.exe, version: info.version, identity: null };
  return child.pid;
}

/**
 * The evidence of a browser is a journal (journal.mjs): every writer appends a line, nobody rewrites the file, and the state is
 * reconstructed from the lines. `mode` "diagnostic" writes a separate journal that the report never counts as a result.
 */
function writerFor(state, name, { mode = "official", runId = "command", onBroken } = {}) {
  return createWriter({
    file: journalFile(state.evidence, name, mode),
    nonce: state.nonce,
    candidate: state.candidate,
    browser: name,
    runId,
    mode,
    onError: (error) =>
      process.stderr.write(`the evidence journal could not be written: ${sanitize(error?.message ?? error)}\n`),
    onBroken,
  });
}
const reducedOf = (state, name, mode = "official") =>
  reduceFile(journalFile(state.evidence, name, mode), { nonce: state.nonce, candidate: state.candidate, mode });

/** The browser's own record of what it loaded: both preference files of the disposable profile, settings merged. */
function readPreferences(state, name) {
  const settings = {};
  for (const file of ["Preferences", "Secure Preferences"]) {
    try {
      const parsed = JSON.parse(readFileSync(join(state.work, "profiles", name, "Default", file), "utf8"));
      Object.assign(settings, parsed?.extensions?.settings ?? {});
    } catch {
      /* written lazily by the browser: absent or half written is "not yet", never an error */
    }
  }
  return { extensions: { settings } };
}

/**
 * What the browser serves for a file of an extension, read without running anything of that extension: a page opened on the
 * file's URL. Null when the browser does not serve it (not installed, not readable).
 */
function fileReader(name) {
  let connection = null;
  const bounded = (operation, ms, fn) => withTimeout(operation, ms, fn);
  const read = async (id, relative) => {
    if (!EXTENSION_ID.test(id) || relative.includes("..")) return null;
    connection ??= await bounded("reader.connect", LIMITS.navigation, () =>
      chromium.connectOverCDP(`http://127.0.0.1:${PORTS[name]}`, { timeout: 25_000 }),
    );
    const context = connection.contexts()[0];
    if (!context) return null;
    let page = null;
    try {
      page = await bounded("reader.newPage", LIMITS.navigation, () => context.newPage());
      const response = await bounded("reader.goto", LIMITS.navigation, () =>
        page.goto(`chrome-extension://${id}/${relative}`, { timeout: 10_000 }),
      );
      return response?.ok() ? await bounded("reader.body", LIMITS.operation, () => response.body()) : null;
    } catch {
      return null;
    } finally {
      if (page) await bounded("reader.close", LIMITS.operation, () => page.close()).catch(() => {});
    }
  };
  return { read, close: () => bounded("reader.disconnect", 10_000, () => connection?.close()).catch(() => {}) };
}

async function start() {
  const work = arg("work");
  const name = arg("browser");
  if (!BROWSERS.includes(name)) throw new Error("--browser chrome|edge");
  const confirmId = arg("confirm-extension-id");
  if (confirmId !== undefined && !EXTENSION_ID.test(confirmId))
    throw new Error("--confirm-extension-id must be the 32-letter id shown on the extensions page");
  const state = loadState(work);
  state.installs ??= {};
  if (state.installs[name]?.verified) {
    // An interruption after the state was saved and before the evidence was: record what the state already proves.
    if (!reducedOf(state, name).install?.verified)
      writerFor(state, name, { runId: "start" }).emit("install-verified", {
        extensionId: state.ids[name],
        version: state.processes[name]?.version,
        install: { recovered: true },
      });
    out({ ok: true, browser: name, extensionId: state.ids[name], note: "already installed and verified" });
    return 0;
  }
  if (state.registrations[name])
    throw new Error("an earlier start left a registration that is not verified: run cleanup, then prepare again");
  const plan = registrationPlan(name, regDefault(REGISTRY[name]));
  if (!plan.ok) throw new Error(plan.reason);
  // The artifact verified is the one prepare built: a folder rebuilt or edited since is refused before anything starts.
  const expected = expectedArtifact({ dir: state.artifacts[name].dir, readFile: (path) => readFileSync(path) });
  if (!artifactMatchesPrepared(expected, state.artifacts[name]))
    throw new Error("the artifact folder is not the one prepare built (hash differs): run prepare again");
  const earlier = state.processes[name];
  if (earlier && alive(earlier.pid)) {
    // A rerun (for example with --confirm-extension-id) reuses the browser this campaign started; it never starts a second one
    // on the same profile, which would lose the record of the first.
    if (!ownsProcess(earlier.identity, identityOf(earlier.pid)))
      throw new Error("a process recorded for this browser is alive but is not the one this campaign started");
  } else {
    launch(state, name);
    saveState(work, state);
    if (!(await waitFor(() => targets(PORTS[name]), 30_000)))
      throw new Error("the browser did not open its debugging port");
    state.processes[name].identity = identityOf(state.processes[name].pid);
    saveState(work, state);
  }
  say(
    `in the ${name} window that opened (a disposable profile): open the extensions page, turn on Developer mode, click "Load unpacked" and choose ${state.artifacts[name].dir}`,
  );
  const reader = fileReader(name);
  const manifestPath = join(state.work, "manifests", `${name}.json`);
  const ports = {
    listTargets: () => targets(PORTS[name]),
    readPreferences: () => readPreferences(state, name),
    readExtensionFile: reader.read,
    registryDefault: (key) => regDefault(key),
    registryAdd: (key, value) => regAdd(key, value),
    registryDelete: (key) => regDelete(key),
    writeNativeManifest: (id) => {
      writeFileSync(
        manifestPath,
        JSON.stringify(nativeManifest({ extensionId: id, wrapper: join(state.work, "host.cmd") }), null, 2),
      );
      return manifestPath;
    },
    saveState: (latest) => saveState(work, latest),
    recordAttempt: (attempt) =>
      writerFor(state, name, { runId: "start" }).emit("install-attempt", {
        info: {
          ...attempt,
          diagnostics: (attempt.diagnostics ?? []).map((line) => sanitize(line, clean(work, state))),
        },
      }),
    recordInstall: (install) =>
      writerFor(state, name, { runId: "start" }).emit("install-verified", {
        extensionId: install.extensionId,
        version: state.processes[name].version,
        install,
      }),
  };
  let result;
  try {
    result = await installExtension({
      ports,
      state,
      name,
      expected,
      confirmId,
      timeoutMs: WAIT_MS,
      keys: { test: REGISTRY[name] },
    });
  } finally {
    await reader.close();
  }
  if (!result.ok) {
    out({
      ok: false,
      browser: name,
      stage: result.stage,
      diagnostics: result.diagnostics.map((line) => sanitize(line, clean(work, state))),
    });
    return 1;
  }
  out({
    ok: true,
    browser: name,
    extensionId: result.extensionId,
    evidence: result.signals,
    registration: REGISTRY[name],
  });
  return 0;
}

function stopBrowser(state, name) {
  const record = state.processes[name];
  return !record || !alive(record.pid) || killOwned(record);
}

// ---- run ----------------------------------------------------------------------------------------------------------------
//
// `run` is a SUPERVISOR: it starts the real campaign (`run-worker`) as a child process and watches its heartbeat (supervisor.mjs).
// A Promise.race inside the campaign cannot interrupt a blocked event loop or an operation that never settles; a second process
// can. When the child is ended (or ends by itself without finishing), the supervisor records the interruption in the journal,
// stops the browser this campaign started, and exits with an infrastructure failure. Completed evidence is never touched.

const flag = (name) => process.argv.includes(`--${name}`);

/** What the operator reads while the campaign works: [pattern, phase, step text]. The patterns see operation and detail. */
const PROGRESS_LABELS = [
  [/the stop of the candidate/, "Reiniciando service worker", "aguardando a parada do worker"],
  [/the restart of the candidate/, "Reiniciando service worker", "aguardando novo contexto"],
  [/the browser's report of the candidate/, "Reiniciando service worker", "aguardando o relatório do navegador"],
  [/restartWorker|lifecycle|worker\.marker|worker\.after-restart/, "Reiniciando service worker", null],
  [/restartBrowser|browser\.restart/, "Reiniciando o navegador", null],
  [/connection\.recover|cdp\./, "Recuperando a conexão", null],
  [/wake\./, "Acordando o worker do candidato", null],
  [/candidate\.identity|worker\.identity/, "Verificando a identidade do candidato", null],
];

/**
 * An official run starts a campaign; a second one on the same evidence must say so (--resume), and none may follow a stop
 * condition: "stop everything, do not mitigate" is not undone by running again.
 */
const storageMarker = (state) => join(state.evidence, "storage-failure.json");
/** The marker of a failed evidence storage, from the evidence directory or from the work directory (either may be the one that was written). */
function storageFailureOf(state, work) {
  for (const file of [storageMarker(state), work ? join(work, "storage-failure.json") : null]) {
    if (!file || !existsSync(file)) continue;
    try {
      return JSON.parse(readFileSync(file, "utf8"));
    } catch {
      return { reason: "unreadable marker" }; // present but unreadable is still a failure
    }
  }
  return null;
}
function officialRunAllowed(state, name) {
  const decision = officialRunDecision(reducedOf(state, name), {
    resume: flag("resume"),
    diagnostic: reducedOf(state, name, "diagnostic"),
    storageFailed: storageFailureOf(state, arg("work")) !== null,
  });
  if (!decision.ok) throw new Error(decision.reason);
}

/** One run per browser at a time: two runs would reset and close each other's browser. Taken with an exclusive create. */
function takeRunLock(work, name, runId) {
  const file = join(work, `run-${name}.lock`);
  const mine = JSON.stringify({ runId, pid: process.pid });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      writeFileSync(file, mine, { flag: "wx" });
      return () => {
        // Only the lock this run took: a lock that someone else broke and took again is theirs.
        try {
          if (JSON.parse(readFileSync(file, "utf8")).runId === runId) rmSync(file, { force: true });
        } catch {
          /* already gone */
        }
      };
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
      let holder = null;
      try {
        holder = JSON.parse(readFileSync(file, "utf8"));
      } catch {
        /* unreadable: stale only if no process answers below */
      }
      if (holder?.pid && alive(holder.pid))
        throw new Error(
          `another run of this browser is in progress (run ${holder.runId}): wait for it or stop it first`,
        );
      // Break a stale lock by moving it away (atomic: of two runs that found it stale, only one succeeds), then take it again.
      try {
        renameSync(file, `${file}.${runId}.stale`);
        rmSync(`${file}.${runId}.stale`, { force: true });
      } catch {
        /* the other run broke it first */
      }
    }
  }
  throw new Error("the run lock could not be taken");
}

async function runCampaign() {
  const work = arg("work");
  const name = arg("browser");
  const state = loadState(work);
  const diagnostic = flag("diagnostic");
  const groups = arg("group", "").split(",").filter(Boolean);
  if (groups.length > 0 && !diagnostic)
    throw new Error("--group runs part of the matrix: it needs --diagnostic, and a diagnostic run is never acceptance");
  if (groups.includes("abrupt") !== flag("abrupt-diagnostic"))
    throw new Error(
      "the abrupt-end diagnostic needs both --group abrupt and --abrupt-diagnostic (a forced end of the browser, on purpose)",
    );
  if (groups.includes("abrupt") && groups.length > 1)
    throw new Error("the abrupt-end diagnostic runs alone: it is not combined with another group");
  if (flag("resume") && diagnostic)
    throw new Error("--resume continues an official run; a diagnostic run starts afresh");
  const runId = randomBytes(4).toString("hex");
  const releaseLock = takeRunLock(work, name, runId);
  try {
    if (!diagnostic) officialRunAllowed(state, name);
    else if (storageFailureOf(state, work))
      throw new Error(
        "the evidence storage failed in an earlier run of this campaign: no further run on this evidence",
      );
    return await superviseRun({ work, name, state, diagnostic, runId });
  } finally {
    releaseLock();
  }
}

async function superviseRun({ work, name, state, diagnostic, runId }) {
  const writer = writerFor(state, name, { mode: diagnostic ? "diagnostic" : "official", runId });
  const watchdog = createWatchdog({ totalBudgetMs: Number(arg("budget-minutes", diagnostic ? 60 : 420)) * 60_000 });
  const child = fork(fileURLToPath(import.meta.url), ["run-worker", "--run-id", runId, ...process.argv.slice(3)], {
    stdio: ["inherit", "inherit", "inherit", "ipc"],
  });
  child.on("error", (error) =>
    process.stderr.write(`the campaign process could not be started: ${sanitize(error.message)}\n`),
  );
  // The supervisor's own check that the evidence can be written: a file of its own, written, made durable and removed.
  const probeFile = join(state.evidence, `.probe-${runId}`);
  const probe = () => {
    const fd = openSync(probeFile, "w");
    try {
      writeSync(fd, "probe");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    rmSync(probeFile, { force: true });
    return true;
  };
  const { code, finished, verdict } = await superviseChild(child, watchdog, {
    onLine: (line) => process.stdout.write(`${line}\n`),
    probe,
  });
  if (finished && !verdict) return code ?? 1;
  const last = watchdog.last()?.snapshot ?? {};
  const reason = verdict?.reason ?? `the campaign process ended without finishing (exit ${code})`;
  writer.emit("interrupted", {
    reason,
    operation: verdict?.operation ?? last.operation ?? null,
    scenario: verdict?.scenario ?? last.scenario ?? null,
    elapsedMs: verdict?.elapsedMs ?? last.elapsedMs ?? null,
  });
  // Stops only the browser this campaign started (process identity checked); the evidence already written stays as written.
  const stopped = stopBrowser(loadState(work), name);
  writer.emit("browser-terminated", { by: "watchdog", mechanism: "forced", ok: stopped });
  // The child leaves with code 3 only when its journal broke: its message may arrive after its exit.
  if (verdict?.storage || writer.health() || (code === 3 && !verdict)) {
    // The journal may be the thing that failed: say so where it can still be said, and keep a note beside the state.
    const note = JSON.stringify({
      browser: name,
      runId,
      mode: diagnostic ? "diagnostic" : "official",
      reason,
      at: new Date().toISOString(),
    });
    // Beside the evidence (kept by cleanup, read by run, resume and report) and beside the state; either may be the one that works.
    for (const file of [storageMarker(state), join(work, "storage-failure.json")]) {
      try {
        writeAtomic(file, note);
      } catch {
        /* the console below is then the only record */
      }
    }
    process.stdout.write(
      `INFRASTRUCTURE FAILURE [${name}]: EVIDENCE STORAGE FAILED (${reason}). Nothing after the last durable line counts; no scenario of this run may be reported as passed. The browser ${stopped ? "was stopped" : "was NOT stopped (run stop, then cleanup)"}. Free the disk or fix the folder, then run report and cleanup; do not trust a result that is not in the journal.\n`,
    );
    return 3;
  }
  process.stdout.write(
    `INFRASTRUCTURE FAILURE [${name}]: ${reason}. Operation: ${verdict?.operation ?? last.operation ?? "unknown"}; scenario: ${verdict?.scenario ?? last.scenario ?? "unknown"}; browser ${stopped ? "stopped" : "NOT stopped (run stop, then cleanup)"}. The evidence written so far is preserved and the interrupted scenario counts as failed. Next: report, then cleanup.\n`,
  );
  return 3;
}

async function runWorker() {
  if (!process.send) throw new Error("run-worker is started by `run`, which supervises it: use `run`");
  const work = arg("work");
  const name = arg("browser");
  const runId = arg("run-id", "direct");
  const state = loadState(work);
  if (!state.installs?.[name]?.verified || state.installs[name].extensionId !== state.ids[name])
    throw new Error("the extension of this browser was not verified by start: run start first");
  const diagnostic = flag("diagnostic");
  const groups = arg("group", "").split(",").filter(Boolean);
  const writer = writerFor(state, name, {
    mode: diagnostic ? "diagnostic" : "official",
    runId,
    // No new action once an event could not be made durable: the supervisor is told by a channel that does not depend on the
    // journal, and this process ends. Nothing that happens after this point can count as evidence.
    onBroken: (broken) => {
      process.exitCode = 3;
      process.send?.({ type: "storage-failure", code: broken.code, kind: broken.kind }, () => process.exit(3));
      setTimeout(() => process.exit(3), 5_000);
    },
  });
  const send = (message) => process.send?.(message);
  const relay = (line) => (process.send ? send({ type: "progress", line }) : process.stdout.write(`${line}\n`));
  const progress = createProgress({
    browser: name,
    emit: relay,
    beat: (snapshot) => send({ type: "heartbeat", snapshot }),
    labels: PROGRESS_LABELS,
  });
  const stopProgress = progress.start();
  // Only what explains a hang or a delay is written: an operation that failed, timed out or took 2 s or more.
  const scrub = (value) => {
    if (typeof value === "string") return sanitize(value, clean(work, state));
    if (Array.isArray(value)) return value.map(scrub);
    if (value && typeof value === "object")
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrub(v)]));
    return value;
  };
  const settledOp = (info) => {
    if (info.outcome === "ok" && info.durationMs < 2_000) return;
    writer.emit("operation", scrub({ ...info, scenario: progress.snapshot().scenario ?? null }));
  };
  const prep = createOps({ progress, onSettled: settledOp }); // connection, recovery, reset: bounded, with no scenario budget
  const active = { ops: null, event: null };
  const bound = (operation, ms, fn, options) => (active.ops ?? prep).run(operation, ms, fn, options);
  const attempts = {};
  process.env.SIGNPORT_D3_EVIDENCE = join(state.evidence, "shots");
  // The folder the browser serves must still be the one prepare built: measured now, recorded as measured.
  const measured = expectedArtifact({ dir: state.artifacts[name].dir, readFile: (path) => readFileSync(path) });
  if (!artifactMatchesPrepared(measured, state.artifacts[name]))
    throw new Error("the artifact folder is not the one prepare built (hash differs): run prepare again");
  const artifactHashes = { manifestSha256: measured.manifestSha256, workerSha256: measured.workerSha256 };
  const built = JSON.parse(readFileSync(join(state.artifacts[name].dir, "manifest.json"), "utf8"));
  const current = { browser: null, context: null, kit: null };
  // Only the newest attach may install a connection: an orphaned one that finishes late is closed and ignored.
  let generation = 0;
  const attach = async () => {
    generation += 1;
    const mine = generation;
    const browser = await prep.run("cdp.connect", LIMITS.navigation, () =>
      chromium.connectOverCDP(`http://127.0.0.1:${PORTS[name]}`, { timeout: 25_000 }),
    );
    if (mine !== generation) {
      await browser.close().catch(() => {});
      throw new Error("a newer connection superseded this one");
    }
    current.browser = browser;
    current.context = current.browser.contexts()[0];
    if (!current.context) throw new Error("the browser exposes no browser context");
    current.kit = await createKit({
      context: current.context,
      extensionId: state.ids[name],
      scriptPath: built.background?.service_worker,
      expect: { name: built.name, version: built.version },
      run: bound,
      onStep: (text) => progress.detail(text),
    });
    // After a connection and after a restart, before anything continues: the worker answers as the verified candidate.
    await prep.run("candidate.identity", LIMITS.workerRecovery, () => current.kit.verifyIdentity());
  };
  const disconnect = () => prep.run("cdp.disconnect", 10_000, () => current.browser?.close()).catch(() => {}); // for a CDP connection: detaches
  const closeExtraPages = async () => {
    for (const page of current.context?.pages().slice(1) ?? [])
      await prep.run("page.close", LIMITS.operation, () => page.close()).catch(() => {});
  };
  /**
   * A new process for the browser, on the SAME profile. A scenario's restart is a normal close (Browser.close) and a proof that
   * every process of the profile ended and the profile was released; only a recovery may force the end of a process, and only of
   * one whose identity is the one recorded when this campaign launched it.
   */
  let restarting = Promise.resolve();
  let restartGeneration = 0; // a restart that outlived its bound must not act after a newer one began
  let relaunch = false; // a close that failed ended the browser: the next scenario starts on a new one
  const restart = async ({ recovery = false, abrupt = false } = {}) => {
    // One browser control at a time: a restart that outlived its bound is waited for, never raced.
    await restarting.catch(() => {});
    if (abrupt && !(flag("abrupt-diagnostic") && diagnostic))
      throw new Error("an abrupt end of the browser is only for the abrupt-end diagnostic");
    const own = restartBody(recovery, abrupt);
    restarting = own;
    await own;
  };
  const profileDir = join(state.work, "profiles", name); // the folder launch() uses
  const profileId = profileLabel(name, profileDir, (text) => createHash("sha256").update(text).digest("hex"));
  const event = (kind, data) => (active.event ? active.event(kind, data) : writer.emit(kind, { detail: scrub(data) }));
  /** What the browser itself recorded for the extension in the profile's files (only meaningful while the browser is not writing). */
  const profileView = (phase) =>
    event("profile-observed", {
      phase,
      profile: profileId,
      ...grantedHostsFrom(readPreferences(state, name), state.ids[name]),
    });
  const sleepAsync = (ms) => new Promise((done) => setTimeout(done, ms));
  const restartBody = async (recovery, abrupt) => {
    progress.phase("Fechando o navegador");
    const mine = ++restartGeneration;
    const superseded = () => {
      if (mine !== restartGeneration) throw new Error("a newer restart superseded this one");
    };
    await prep.run("browser.restart", LIMITS.browserRestart, async () => {
      const latest = loadState(work);
      const record = latest.processes[name];
      const versionBefore = record?.version;
      const owns = () => Boolean(record) && alive(record.pid) && ownsProcess(record.identity, identityOf(record.pid));
      const ports = {
        owns,
        mainGone: () => !owns(),
        endpointIsOwn: async () => {
          const session = await current.browser.newBrowserCDPSession();
          // The browser process that answers on the port: its id is the pid this campaign recorded.
          const info = await session.send("SystemInfo.getProcessInfo").catch(() => null);
          const browserProcess = info?.processInfo?.find((entry) => entry.type === "browser");
          return Boolean(browserProcess) && browserProcess.id === record.pid;
        },
        now: monotonicMs,
        sleep: sleepAsync,
        emit: event,
        requestClose: async () => {
          const session = await current.browser.newBrowserCDPSession();
          // The browser answers after it began to close, or the connection ends first: both are a close that is under way.
          await session.send("Browser.close").catch((error) => {
            if (!/closed|disconnected|detached/i.test(String(error?.message ?? error))) throw error;
          });
        },
        processes: () => {
          const all = listProcesses((command, args) => run(command, args));
          return all === null ? null : matchProfileProcesses(all, profileDir).length;
        },
        locked: () => profileLocked(profileDir),
      };
      profileView(abrupt ? "before-abrupt-end" : "before-close");
      if (abrupt) {
        // On purpose, and only for the diagnostic of an abrupt end, and only a process whose identity is the recorded one.
        const forced = owns() && killOwned(record);
        event("browser-terminated", { by: "campaign", mechanism: "forced", purpose: "abrupt-diagnostic", ok: forced });
        if (!forced)
          throw new InfrastructureFailure("the browser could not be ended (not provably this campaign's)", {
            reason: "abrupt end",
          });
      } else if (record && alive(record.pid)) {
        try {
          await closeGracefully(ports, { exitMs: 30_000 });
        } catch (error) {
          // The failure to close is recorded first; only then is a browser that is provably ours ended, so the next scenario can
          // run. The scenario that asked for a normal close does not continue as if it had happened.
          const forced = owns() && killOwned(record);
          event("browser-terminated", { by: "recovery", mechanism: "forced", ok: forced, after: "close-failed" });
          if (!recovery || !forced) {
            relaunch = forced; // the next scenario starts on a new browser; this one failed and stays failed
            throw error;
          }
        }
      } else if (!recovery) {
        throw new InfrastructureFailure("the browser was not running when a normal close was requested", {
          reason: "not running",
        });
      }
      await disconnect();
      superseded();
      profileView(abrupt ? "after-abrupt-end" : "after-close");
      // Before anything is launched: a browser that updated while it was closed is not started at all.
      if (versionBefore && browserInfo(name).version !== versionBefore)
        throw new InfrastructureFailure("the browser is not the version the run began with (it updated while closed)", {
          reason: "version",
        });
      launch(latest, name);
      // Its identity is recorded at once, before anything that can fail, so that it can always be recognised and ended; and onto
      // the state as it is now, for this browser's record only.
      latest.processes[name].identity = identityOf(latest.processes[name].pid);
      const written = loadState(work);
      written.processes[name] = latest.processes[name];
      saveState(work, written);
      if (!latest.processes[name].identity)
        throw new InfrastructureFailure("the browser that was started cannot be identified", { reason: "identity" });
      if (!(await waitFor(() => targets(PORTS[name]), 30_000)))
        throw new Error("the browser did not reopen its debugging port");
      // A launch that handed itself over to a running instance of the same profile ends at once: then it is not ours.
      if (!alive(latest.processes[name].pid))
        throw new InfrastructureFailure(
          "the browser that was started ended at once (another instance holds the profile)",
          {
            reason: "handover",
          },
        );
      superseded();
      // Written onto the state as it is NOW, for this browser's record only, and only while this restart is the current one.
      const fresh = loadState(work);
      if (fresh.processes[name]?.pid === latest.processes[name].pid) {
        fresh.processes[name].identity = identityOf(latest.processes[name].pid);
        saveState(work, fresh);
      }
      superseded();
      await attach();
      superseded();
      event("browser-started", { by: "campaign", profile: profileId, version: latest.processes[name].version });
    });
  };
  /** Reconnects to the browser this campaign started; when that is not possible, restarts it (see ctx.reopen). */
  const reconnect = async () => {
    await restarting.catch(() => {});
    progress.phase("Recuperando a conexão");
    try {
      await prep.run("connection.recover", LIMITS.workerRecovery, async () => {
        await disconnect();
        const record = loadState(work).processes[name];
        if (!record || !alive(record.pid) || !ownsProcess(record.identity, identityOf(record.pid)))
          throw new Error("the browser is gone or is not the process this campaign started");
        await attach();
      });
    } catch {
      await restart({ recovery: true });
    }
  };
  let stopCondition = null;
  let tainted = false; // an operation of an earlier scenario never answered: its connection is not reused
  const results = {};
  try {
    await attach();
    writer.emit("artifact-verified", { name: built.name, version: built.version, extensionId: state.ids[name] });
    const space = { dir: work, state: join(work, "state"), registrations: join(work, "manifests") };
    const deps = { clock: { setTimeout, clearTimeout }, fs: createSystem({ hostScript: HOST_SCRIPT }) };
    const readyFile = join(work, "ready");
    const operatorPorts = {
      say,
      sleep: (ms) => new Promise((done) => setTimeout(done, ms)),
      gate: flag("no-ready-gate")
        ? null
        : fileGate({
            file: readyFile,
            exists: existsSync,
            read: (path) => readFileSync(path, "utf8"),
            remove: (path) => rmSync(path, { force: true }),
          }),
    };
    const full = {
      auto: [...STEP_SCENARIOS.filter((s) => s.preGrant), ...SMOKE_AND_PROBE()],
      granted: [
        ...D3_GRANTED,
        ...STEP_SCENARIOS.filter((s) => !s.preGrant),
        ...(flag("abrupt-diagnostic") ? ABRUPT_SCENARIOS : []),
      ],
    };
    let catalog = full;
    let initialGrant;
    if (groups.length > 0) catalog = selectCatalog(groups, full);
    if (flag("resume")) {
      const earlier = reducedOf(state, name);
      const plan = resumePlan({
        data: earlier,
        ids: [...full.auto, ...full.granted].map((scenario) => scenario.id),
        identity: {
          version: state.processes[name]?.version,
          extensionId: state.ids[name],
          artifacts: artifactHashes,
        },
      });
      if (!plan.ok) throw new Error(`resume refused: ${plan.reason}`);
      const todo = new Set(plan.todo);
      catalog = { auto: full.auto.filter((s) => todo.has(s.id)), granted: full.granted.filter((s) => todo.has(s.id)) };
      initialGrant = earlier.grant;
    }
    // Also on a resume: a refusal still to be done is never asked of a profile with an earlier or uncertain history.
    if (catalog.auto.some((scenario) => scenario.preGrant)) {
      const profile = refusalPrecondition(
        readJournal(journalFile(state.evidence, name)),
        readJournal(journalFile(state.evidence, name, "diagnostic")),
      );
      if (!profile.ok) throw new Error(profile.reason);
    }
    writer.emit("run-started", {
      groups: groups.length > 0 ? groups : "all",
      resumed: flag("resume"),
      version: state.processes[name]?.version ?? null,
      extensionId: state.ids[name],
      artifacts: artifactHashes,
      scenarios: [...catalog.auto, ...catalog.granted].map((scenario) => scenario.id),
    });
    const session = {};
    const ctx = {
      target: name,
      label: `${name} (branded, Windows 11)`,
      mode: "native",
      diagnostic,
      initialGrant,
      // Backstop only: the real bounds are the operations and the automated budget (bounded.mjs); a person's waits are
      // bounded where they are made. Nothing here is a sleep.
      deadlineMs: 45 * 60_000,
      budgetMs: 6 * 3_600_000,
      kitExtras: campaignKitExtras({ browser: name, promptWaitMs: WAIT_MS, ports: operatorPorts, session }),
      deps,
      catalog,
      evidence: {},
      beginScenario: (scenario) => {
        const id = scenario.id;
        const attempt = (attempts[id] ?? 0) + 1;
        attempts[id] = attempt;
        const budget = createBudget({ automatedMs: LIMITS.scenarioAutomated });
        const ops = createOps({ budget, progress, onSettled: settledOp });
        const scope = createScope();
        active.ops = ops;
        progress.scenario(id, rowsOf(id));
        progress.phase("Executando");
        writer.emit("scenario-started", { scenario: id, attempt, rows: rowsOf(id) });
        const emit = scope.guard((kind, data) => writer.emit(kind, { scenario: id, attempt, detail: scrub(data) }));
        active.event = emit;
        return {
          ops,
          budget,
          scope,
          wrap: (kit) => wrapKit(kit, ops),
          human: (label, ms, fn, action) => ops.run(label, ms, fn, { human: true, action }),
          event: (kind, data) => emit(kind, data),
          say: scope.guard(say),
          // A close that hangs must not hold the campaign, and its failure is not a result.
          closeQuietly: (fn) => withTimeout("scenario.close", LIMITS.operation, fn).catch(() => {}),
          end: () => {
            scope.close();
            ops.close();
            // An orphan may still be in flight on this connection: the next scenario reconnects first.
            if (ops.orphans.length > 0) tainted = true;
            active.ops = null;
            active.event = null;
            progress.scenario(null, "");
          },
        };
      },
      open: async (label) => {
        if (relaunch) {
          relaunch = false;
          await restart({ recovery: true });
          tainted = false;
        } else if (tainted) {
          await reconnect();
          tainted = false;
        }
        progress.phase("Preparando o perfil");
        await closeExtraPages();
        const dirty = cleanSlate(
          await prep.run("extension.reset", LIMITS.navigation, () => current.kit.resetExtension()),
        );
        if (dirty.length > 0) throw new Error(`the extension was not reset between scenarios: ${dirty.join(", ")}`);
        return {
          space,
          name: label,
          session: { kit: async () => current.kit, close: closeExtraPages },
        };
      },
      reopen: async (opened, options) => {
        await restart({ abrupt: options?.abrupt === true });
        opened.session = { kit: async () => current.kit, close: closeExtraPages };
      },
      /** After an operation that never answered: drop the connection (and the orphan with it), reconnect, check the identity. */
      recover: async (opened) => {
        await reconnect();
        tainted = false;
        opened.session = { kit: async () => current.kit, close: closeExtraPages };
      },
      registerHost: async () => {},
      clearHost: async () => {
        throw new Error("a scenario that unregisters the host is not part of the assisted campaign");
      },
      record: (entry, failures, extra = {}) => {
        const id = entry.id.replace(/^[a-z]+: /, "");
        const text = failures.map((failure) => sanitize(failure, clean(work, state)));
        results[id] = {
          status: failures.length === 0 ? "passed" : "failed",
          failures: text,
          ...(extra.classification ? { classification: extra.classification } : {}),
          ...(extra.subchecks ? { subchecks: extra.subchecks } : {}),
        };
        // A stop condition is made durable BEFORE the completion line: if the storage fails between the two, the condition is
        // the line that exists, and nothing can be resumed past it.
        if (failures.length > 0 && stopsCampaign(id, extra.classification, STEP.refusal) && !stopCondition) {
          stopCondition = { scenario: id, classification: extra.classification, detail: text[0] };
          writer.emit("stop-condition", stopCondition);
        }
        writer.emit("scenario-completed", {
          scenario: id,
          attempt: attempts[id] ?? 1,
          failures: text,
          classification: extra.classification,
          subchecks: extra.subchecks,
          observations: extra.observations,
        });
        // The probe's answer is durable at once, so a run that is interrupted later can still be resumed with it.
        if (id === ID.probe && extra.observations?.permissionRequest)
          writer.emit("grant", { grant: extra.observations.permissionRequest });
      },
      stopped: () => stopCondition !== null,
    };
    const before = ctx.evidence;
    await runD3(ctx);
    for (const item of before.unavailable ?? []) {
      const id = item.id.replace(/^[a-z]+: /, "");
      results[id] = { status: "unavailable", failures: [] };
      writer.emit("step-result", { id, status: "unavailable", failures: [] });
    }
    if (catalog.auto.some((scenario) => scenario.id === ID.probe)) {
      const granted = before.grant === "granted";
      const step = {
        id: STEP.probeGranted,
        status: granted ? "passed" : "failed",
        failures: granted ? [] : [`the browser's answer to the request was ${before.grant}`],
        ...(granted ? {} : { classification: results[ID.probe]?.classification ?? "product-assertion" }),
      };
      results[STEP.probeGranted] = step;
      writer.emit("step-result", step);
      writer.emit("grant", { grant: before.grant });
    }
    writer.emit("run-finished", { stopCondition, diagnostic });
    if (stopCondition)
      say(
        `STOP CONDITION [${stopCondition.classification}]: ${stopCondition.scenario}: ${stopCondition.detail}. Do not mitigate; report this to the maintainer.`,
      );
    out({
      browser: name,
      mode: diagnostic ? "diagnostic (not acceptance)" : "official",
      grant: before.grant,
      results: Object.fromEntries(Object.entries(results).map(([id, value]) => [id, value.status])),
      stopCondition,
    });
    await disconnect();
    stopProgress();
    const failed = Object.values(results).some((value) => value.status === "failed");
    await new Promise((done) => (process.send ? process.send({ type: "finished" }, done) : done()));
    return stopCondition || (diagnostic && failed) ? 1 : 0;
  } catch (error) {
    // A failure of the campaign itself: recorded before anything else, then reported to the supervisor as an ended run.
    writer.emit("interrupted", {
      reason: sanitize(String(error?.message ?? error), clean(work, state)),
      operation: error?.operation ?? progress.snapshot().operation,
      scenario: progress.snapshot().scenario,
      elapsedMs: error?.elapsedMs ?? null,
      diagnostics: scrub(error?.diagnostics),
    });
    stopProgress();
    await new Promise((done) => (process.send ? process.send({ type: "finished" }, done) : done()));
    throw error;
  }
}

/** The three onboarding scenarios the matrix repeats in the branded browser, plus the probe. */
function SMOKE_AND_PROBE() {
  const wanted = new Set([ID.available, ID.unknown, ID.recognised, ID.probe]);
  return D3_AUTO.filter((scenario) => wanted.has(scenario.id));
}

// ---- answers, report, status --------------------------------------------------------------------------------------------

function answer() {
  const name = arg("browser");
  if (!BROWSERS.includes(name)) throw new Error("--browser chrome|edge");
  const id = Object.values(OBSERVE).find((value) => value.includes(arg("id", "")) && arg("id", "") !== "");
  if (!id) throw new Error(`--id must match one of: ${Object.values(OBSERVE).join(" | ")}`);
  const verdict = arg("status", "").toUpperCase();
  if (!["PASS", "FAIL"].includes(verdict)) throw new Error("--status pass|fail");
  const work = arg("work");
  if (!work || !existsSync(statePath(work))) return supplement(name, id, verdict);
  const state = loadState(work);
  const note = sanitize(arg("note", ""), clean(work, state));
  // One appended line: it can neither overwrite nor be overwritten by what `run` is writing at the same moment.
  if (!mayAnswer(reducedOf(state, name).answers?.[id], verdict))
    throw new Error("an earlier FAIL of this question is kept: not replaced");
  const writer = writerFor(state, name, { runId: "answer" });
  writer.emit("answer", { id, status: verdict, note });
  if (writer.health()) {
    out({ recorded: false, reason: "the evidence journal could not be written: the answer is NOT recorded" });
    process.exitCode = 1;
    return;
  }
  out({ recorded: id, status: verdict });
}

/** What a person saw of one native prompt, bound to the instruction (run, attempt, step) of this browser's journal. */
function observe() {
  const name = arg("browser");
  if (!BROWSERS.includes(name)) throw new Error("--browser chrome|edge");
  const work = arg("work");
  if (!work || !existsSync(statePath(work)))
    throw new Error("--work must be this campaign's work directory: an observation is recorded before the cleanup");
  const state = loadState(work);
  const given = { prompt: arg("prompt", ""), action: arg("action", "") };
  const target = observationTarget(readJournal(journalFile(state.evidence, name)).events, {
    nonce: state.nonce,
    candidate: state.candidate,
    step: arg("step", ""),
    runId: arg("run", ""),
    ...given,
  });
  if (!target.ok) throw new Error(target.reason);
  const writer = writerFor(state, name, { runId: "observe" });
  writer.emit("human-observation", { scenario: target.scenario, of: target.of, step: target.step, ...given });
  if (writer.health()) {
    out({ recorded: false, reason: "the evidence journal could not be written: the observation is NOT recorded" });
    process.exitCode = 1;
    return;
  }
  out({ recorded: target.scenario, step: target.step, ...given });
}

/** After the cleanup: a note of the operator, kept apart with its provenance. It never changes a row of the report. */
function supplement(name, id, verdict) {
  const state = campaignOf();
  // The nonce ties the note to one campaign: a historical evidence directory is never written by mistake.
  if (arg("nonce") !== state.nonce)
    throw new Error("--nonce must be the nonce of that evidence directory's campaign.json");
  const file = join(state.evidence, "supplemental.json");
  const notes = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : [];
  notes.push({
    at: new Date().toISOString(),
    nonce: state.nonce,
    browser: name,
    id,
    status: verdict,
    note: sanitize(arg("note", ""), clean(arg("work", ""), state)),
    provenance: "operator note recorded after the cleanup: not browser evidence",
  });
  writeAtomic(file, JSON.stringify(notes, null, 2));
  out({ recorded: id, status: verdict, as: "supplemental note: it does not change the report's rows" });
}

/** The person says they are watching: it lets the next announced action be triggered. Never evidence of anything. */
function ready() {
  const work = arg("work");
  if (!ownedWork(work) || !existsSync(statePath(work)))
    throw new Error("--work must be this campaign's work directory");
  const step = arg("step", "");
  if (!/^[0-9]+$/.test(step)) throw new Error("--step <the number printed in the instruction>");
  writeFileSync(join(work, "ready"), step);
  out({ ready: true, step: Number(step) });
}

/** The campaign's identity: from the work directory while it exists, from the evidence directory after the cleanup removed it. */
function campaignOf() {
  const work = arg("work");
  if (work && existsSync(statePath(work))) return loadState(work);
  const evidence = resolve(arg("evidence", ""));
  return { ...JSON.parse(readFileSync(join(evidence, "campaign.json"), "utf8")), evidence };
}

function report() {
  const state = campaignOf();
  const browsers = {};
  const journals = {};
  for (const name of BROWSERS) {
    const journal = journalFile(state.evidence, name);
    const legacy = join(state.evidence, `results-${name}.json`);
    if (existsSync(journal)) {
      const { events, rejected } = readJournal(journal);
      const data = reduceJournal(events, { nonce: state.nonce, candidate: state.candidate });
      if (events.length === 0) continue; // nothing of this campaign: the browser is NOT_RUN
      browsers[name] = data;
      const diagnostic = readJournal(journalFile(state.evidence, name, "diagnostic")).events;
      journals[name] = {
        lines: events.length,
        rejectedLines: rejected,
        foreignLines: data.foreign,
        interrupted: data.interrupted,
        history: data.history,
        operations: data.operations,
        runs: data.runs.map((run) => ({ runId: run.runId, groups: run.groups })),
        diagnosticRuns: diagnostic.filter((event) => event.kind === "run-started").length,
      };
    } else if (existsSync(legacy)) {
      // Evidence of a campaign recorded before the journal existed (a historical directory): read, never rewritten.
      browsers[name] = acceptEvidence(JSON.parse(readFileSync(legacy, "utf8")), state.nonce);
      if (browsers[name] === null) {
        delete browsers[name]; // the file of another campaign is not evidence: that browser is NOT_RUN
        continue;
      }
    } else continue;
    const cleanupFile = join(state.evidence, "cleanup.json");
    const cleaned = existsSync(cleanupFile) ? JSON.parse(readFileSync(cleanupFile, "utf8")) : null;
    if (cleaned?.nonce === state.nonce && cleaned.verified === true)
      browsers[name].results["step: cleanup verified"] = { status: "passed", failures: [] };
  }
  const result = buildReport({ candidate: state.candidate, browsers });
  const failedStorage = storageFailureOf(state, arg("work"));
  if (failedStorage) {
    // Results may be missing from the journal: a campaign whose official storage failed is never reported as passed. A failure
    // of a diagnostic run is shown but does not change the verdict (it blocks a further official run, conservatively).
    result.storageFailure = failedStorage;
    if (result.overall === "PASS" && failedStorage.mode !== "diagnostic") result.overall = "FAIL";
  }
  for (const [name, info] of Object.entries(journals)) result.browsers[name].journal = info;
  // A diagnostic run is shown apart and never changes a row or the overall verdict.
  const diagnostics = {};
  for (const name of BROWSERS) {
    const { events } = readJournal(journalFile(state.evidence, name, "diagnostic"));
    if (events.length === 0) continue;
    const data = reduceJournal(events, { nonce: state.nonce, candidate: state.candidate, mode: "diagnostic" });
    diagnostics[name] = {
      results: Object.fromEntries(Object.entries(data.results).map(([id, value]) => [id, value.status])),
      failures: Object.fromEntries(
        Object.entries(data.results)
          .filter(([, value]) => value.status === "failed")
          .map(([id, value]) => [id, { classification: value.classification ?? null, failures: value.failures }]),
      ),
      interrupted: data.interrupted,
      operations: data.operations, // the operations that failed, timed out or were slow, with durations
      trail: data.trail, // browser close/exit, profile files, and each persistence reading, in order
    };
  }
  if (Object.keys(diagnostics).length > 0)
    result.diagnostic = { note: "diagnostic runs are not acceptance: no row above depends on them", ...diagnostics };
  const notesFile = join(state.evidence, "supplemental.json");
  if (existsSync(notesFile))
    result.supplemental = JSON.parse(readFileSync(notesFile, "utf8")).filter((item) => item.nonce === state.nonce);
  writeAtomic(join(state.evidence, "report.json"), JSON.stringify(result, null, 2));
  out({
    overall: result.overall,
    stopCondition: result.stopCondition,
    rows: Object.fromEntries(
      BROWSERS.map((name) => [name, result.browsers[name].rows.map((row) => `${row.row} ${row.status}`)]),
    ),
    interrupted: Object.fromEntries(Object.entries(journals).map(([name, info]) => [name, info.interrupted.length])),
    diagnostic: result.diagnostic ? Object.keys(diagnostics) : [],
    file: join(state.evidence, "report.json"),
  });
  return result.overall === "PASS" ? 0 : 1;
}

function status() {
  const work = arg("work");
  const found = work
    ? [work]
    : readdirSync(tmpdir())
        .filter((entry) => entry.startsWith(WORK_PREFIX))
        .map((entry) => join(tmpdir(), entry));
  out(
    found.map((dir) => {
      const state = existsSync(statePath(dir)) ? loadState(dir) : null;
      return {
        work: dir,
        candidate: state?.candidate ?? null,
        extensionIds: state?.ids ?? {},
        registrations: Object.fromEntries(
          BROWSERS.map((name) => [name, regDefault(REGISTRY[name]) === null ? "absent" : "PRESENT"]),
        ),
        processes: Object.fromEntries(
          Object.entries(state?.processes ?? {}).map(([name, record]) => [
            name,
            alive(record.pid) ? "running" : "stopped",
          ]),
        ),
      };
    }),
  );
}

// ---- cleanup ------------------------------------------------------------------------------------------------------------

function cleanup() {
  const work = arg("work");
  if (!ownedWork(work)) throw new Error("refusing to clean a directory this campaign does not own");
  const state = existsSync(statePath(work)) ? loadState(work) : { registrations: {}, processes: {}, evidence: null };
  state.registrations ??= {};
  const steps = [];
  for (const name of BROWSERS) {
    steps.push({ step: `stop ${name}`, ok: stopBrowser(state, name) });
    const recorded = state.registrations[name];
    const plan = removalPlan(recorded, regDefault(REGISTRY[name]));
    steps.push({
      step: `registration ${name}`,
      action: plan.reason,
      ok: plan.remove ? regDelete(REGISTRY[name]) : true,
    });
    steps.push({
      step: `registration ${name} gone`,
      ok: !(recorded?.created || recorded?.pending) || regDefault(REGISTRY[name]) === null,
    });
  }
  // The work directory holds the state that proves what this campaign owns: it stays while a registration could not be removed.
  if (steps.every((item) => item.ok)) {
    // Give the browser a moment to release its profile files, then remove the work directory (profiles, manifests, wrapper).
    // The marker of a failed storage is evidence: it is moved beside the evidence before the work directory goes.
    const marker = join(work, "storage-failure.json");
    if (existsSync(marker) && !existsSync(storageMarker(state))) {
      try {
        writeAtomic(storageMarker(state), readFileSync(marker, "utf8"));
      } catch {
        throw new Error(
          "the storage-failure marker could not be kept beside the evidence: the work directory is not removed",
        );
      }
    }
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
    steps.push({ step: "work directory removed", ok: !existsSync(work) });
  } else steps.push({ step: "work directory kept: a registration is still to be removed", ok: false });
  const residue = {
    workDirectories: readdirSync(tmpdir()).filter((entry) => entry.startsWith(WORK_PREFIX)),
    testHostKeys: Object.fromEntries(
      BROWSERS.map((name) => [name, regDefault(REGISTRY[name]) === null ? "absent" : "PRESENT"]),
    ),
    realHostKeys: Object.fromEntries(
      BROWSERS.map((name) => [name, regDefault(REAL_REGISTRY[name]) === null ? "absent" : "present (not touched)"]),
    ),
  };
  const verified =
    steps.every((item) => item.ok) &&
    residue.workDirectories.length === 0 &&
    Object.values(residue.testHostKeys).every((value) => value === "absent");
  if (state.evidence) {
    writeFileSync(
      join(state.evidence, "cleanup.json"),
      JSON.stringify({ nonce: state.nonce, verified, steps, residue }, null, 2),
    );
    for (const name of BROWSERS)
      if (existsSync(journalFile(state.evidence, name)))
        writerFor(state, name, { runId: "cleanup" }).emit("cleanup", { verified });
  }
  out({ verified, steps, residue });
  return verified ? 0 : 1;
}

// ---- entry --------------------------------------------------------------------------------------------------------------

const COMMANDS = {
  preflight,
  prepare,
  start,
  run: runCampaign,
  "run-worker": runWorker,
  answer,
  observe,
  ready,
  report,
  status,
  stop: () => {
    const name = arg("browser");
    if (!BROWSERS.includes(name)) throw new Error("--browser chrome|edge");
    const stopped = stopBrowser(loadState(arg("work")), name);
    out(stopped ? { stopped } : { stopped, reason: "still running, or not the process this campaign started" });
    return stopped ? 0 : 1;
  },
  cleanup,
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = COMMANDS[process.argv[2]];
  if (!command) {
    process.stderr.write(
      `usage: node campaign.mjs <${Object.keys(COMMANDS).join("|")}> [--work dir] [--browser chrome|edge]\n`,
    );
    process.exit(2);
  }
  Promise.resolve(command())
    .then((code) => process.exit(typeof code === "number" ? code : 0))
    .catch((error) => {
      process.stderr.write(`${sanitize(error?.message ?? error)}\n`);
      process.exit(1);
    });
}
