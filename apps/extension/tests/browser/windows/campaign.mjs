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
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { homedir, version as osVersion, tmpdir, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { createKit } from "../d3-driver.mjs";
import { runD3 } from "../d3-run.mjs";
import { D3_AUTO, D3_GRANTED } from "../d3-scenarios.mjs";
import { createSystem } from "../system.mjs";
import { artifactMatchesPrepared, EXTENSION_ID, expectedArtifact, installExtension } from "./discovery.mjs";
import {
  acceptEvidence,
  BROWSERS,
  buildReport,
  cleanSlate,
  mayAnswer,
  mergeRun,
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
import { campaignKitExtras, fileGate } from "./operator.mjs";
import { STEP_SCENARIOS, say, WAIT_MS } from "./steps.mjs";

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
  return waitGone(() => alive(record.pid), { sleep });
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

/** Reads and updates one browser's evidence file: always through the nonce check, written whole and renamed into place. */
function updateEvidence(state, name, change) {
  const file = join(state.evidence, `results-${name}.json`);
  const earlier = existsSync(file) ? acceptEvidence(JSON.parse(readFileSync(file, "utf8")), state.nonce) : null;
  const next = change({ nonce: state.nonce, answers: {}, results: {}, attempts: [], ...earlier });
  writeAtomic(file, JSON.stringify(next, null, 2));
}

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
  const read = async (id, relative) => {
    if (!EXTENSION_ID.test(id) || relative.includes("..")) return null;
    connection ??= await chromium.connectOverCDP(`http://127.0.0.1:${PORTS[name]}`);
    const context = connection.contexts()[0];
    if (!context) return null;
    const page = await context.newPage();
    try {
      const response = await page.goto(`chrome-extension://${id}/${relative}`, { timeout: 10_000 });
      return response?.ok() ? await response.body() : null;
    } catch {
      return null;
    } finally {
      await page.close().catch(() => {});
    }
  };
  return { read, close: () => connection?.close().catch(() => {}) };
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
    updateEvidence(state, name, (data) =>
      data.install?.verified
        ? data
        : {
            ...data,
            extensionId: state.ids[name],
            install: { verified: true, extensionId: state.ids[name], recovered: true },
            results: { ...data.results, [STEP.install]: { status: "passed", failures: [] } },
          },
    );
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
      updateEvidence(state, name, (data) => ({
        ...data,
        attempts: [
          ...data.attempts,
          {
            at: new Date().toISOString(),
            ...attempt,
            diagnostics: (attempt.diagnostics ?? []).map((line) => sanitize(line, clean(work, state))),
          },
        ],
      })),
    recordInstall: (install) =>
      updateEvidence(state, name, (data) => ({
        ...data,
        extensionId: install.extensionId,
        version: state.processes[name].version,
        install: { verified: true, ...install },
        results: { ...data.results, [STEP.install]: { status: "passed", failures: [] } },
      })),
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

async function runCampaign() {
  const work = arg("work");
  const name = arg("browser");
  const state = loadState(work);
  if (!state.installs?.[name]?.verified || state.installs[name].extensionId !== state.ids[name])
    throw new Error("the extension of this browser was not verified by start: run start first");
  const evidenceFile = join(state.evidence, `results-${name}.json`);
  process.env.SIGNPORT_D3_EVIDENCE = join(state.evidence, "shots");
  const current = { browser: null, context: null, kit: null };
  const attach = async () => {
    current.browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORTS[name]}`);
    current.context = current.browser.contexts()[0];
    current.kit = await createKit({ context: current.context, extensionId: state.ids[name] });
  };
  await attach();
  // The extension under test must be the candidate's synthetic artifact, not another folder the person loaded.
  const loaded = await current.kit.worker.manifest();
  const built = JSON.parse(readFileSync(join(state.artifacts[name].dir, "manifest.json"), "utf8"));
  if (loaded.name !== built.name || loaded.version !== built.version)
    throw new Error("the loaded extension is not the candidate's artifact (name or version differs)");
  const space = { dir: work, state: join(work, "state"), registrations: join(work, "manifests") };
  const deps = { clock: { setTimeout, clearTimeout }, fs: createSystem({ hostScript: HOST_SCRIPT }) };
  const results = {};
  let stopCondition = null;
  const readyFile = join(work, "ready");
  const operatorPorts = {
    say,
    sleep: (ms) => new Promise((done) => setTimeout(done, ms)),
    gate: process.argv.includes("--no-ready-gate")
      ? null
      : fileGate({
          file: readyFile,
          exists: existsSync,
          read: (path) => readFileSync(path, "utf8"),
          remove: (path) => rmSync(path, { force: true }),
        }),
  };
  const session = {};
  const ctx = {
    target: name,
    label: `${name} (branded, Windows 11)`,
    mode: "native",
    // Bounded, and wide enough for a scenario with several gestures (each: readiness, then the answer).
    deadlineMs: 45 * 60_000,
    budgetMs: 6 * 3_600_000,
    kitExtras: campaignKitExtras({ browser: name, promptWaitMs: WAIT_MS, ports: operatorPorts, session }),
    deps,
    catalog: { auto: SMOKE_AND_PROBE(), granted: [...D3_GRANTED, ...STEP_SCENARIOS] },
    evidence: {},
    open: async (label) => {
      for (const page of current.context.pages().slice(1)) await page.close().catch(() => {});
      const dirty = cleanSlate(await current.kit.resetExtension());
      if (dirty.length > 0) throw new Error(`the extension was not reset between scenarios: ${dirty.join(", ")}`);
      return { space, name: label, session: { kit: async () => current.kit, close: async () => {} } };
    },
    reopen: async (opened) => {
      const latest = loadState(work);
      if (!killOwned(latest.processes[name]))
        throw new Error("the browser process is not the one this campaign started: not killing it");
      await current.browser.close().catch(() => {});
      launch(latest, name);
      saveState(work, latest);
      await waitFor(() => targets(PORTS[name]), 30_000);
      latest.processes[name].identity = identityOf(latest.processes[name].pid);
      saveState(work, latest);
      await attach();
      opened.session = { kit: async () => current.kit, close: async () => {} };
    },
    registerHost: async () => {},
    clearHost: async () => {
      throw new Error("a scenario that unregisters the host is not part of the assisted campaign");
    },
    record: (entry, failures, extra = {}) => {
      const id = entry.id.replace(/^[a-z]+: /, "");
      results[id] = {
        status: failures.length === 0 ? "passed" : "failed",
        failures: failures.map((text) => sanitize(text, clean(work, state))),
        ...(extra.classification ? { classification: extra.classification } : {}),
        ...(extra.subchecks ? { subchecks: extra.subchecks } : {}),
      };
      // The stop condition: a failed assertion about the reach of a grant, or about access left after a refusal.
      if (failures.length > 0 && stopsCampaign(id, extra.classification, STEP.refusal) && !stopCondition)
        stopCondition = { scenario: id, classification: extra.classification, detail: results[id].failures[0] };
    },
    stopped: () => stopCondition !== null,
  };
  const before = ctx.evidence;
  await runD3(ctx);
  for (const item of before.unavailable ?? [])
    results[item.id.replace(/^[a-z]+: /, "")] = { status: "unavailable", failures: [] };
  results[STEP.probeGranted] = {
    status: before.grant === "granted" ? "passed" : "failed",
    failures: before.grant === "granted" ? [] : [`the browser's answer to the request was ${before.grant}`],
    ...(before.grant === "granted" ? {} : { classification: results[ID.probe]?.classification ?? "product-assertion" }),
  };
  const previous = existsSync(evidenceFile)
    ? acceptEvidence(JSON.parse(readFileSync(evidenceFile, "utf8")), state.nonce)
    : null;
  const data = {
    nonce: state.nonce,
    version: state.processes[name]?.version ?? null,
    extensionId: state.ids[name],
    install: previous?.install,
    attempts: previous?.attempts ?? [],
    grant: before.grant,
    observations: before.observations,
    results,
    answers: previous?.answers ?? {},
    stopCondition,
  };
  writeAtomic(evidenceFile, JSON.stringify(mergeRun(previous, data), null, 2));
  if (stopCondition)
    say(
      `STOP CONDITION [${stopCondition.classification}]: ${stopCondition.scenario}: ${stopCondition.detail}. Do not mitigate; report this to the maintainer.`,
    );
  out({
    browser: name,
    grant: before.grant,
    results: Object.fromEntries(Object.entries(results).map(([id, value]) => [id, value.status])),
    stopCondition,
  });
  await current.browser.close().catch(() => {});
  return stopCondition ? 1 : 0;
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
  updateEvidence(state, name, (data) => {
    if (!mayAnswer(data.answers?.[id], verdict))
      throw new Error("an earlier FAIL of this question is kept: not replaced");
    return { ...data, answers: { ...data.answers, [id]: { status: verdict, note } } };
  });
  out({ recorded: id, status: verdict });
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
  for (const name of BROWSERS) {
    const file = join(state.evidence, `results-${name}.json`);
    if (!existsSync(file)) continue;
    browsers[name] = acceptEvidence(JSON.parse(readFileSync(file, "utf8")), state.nonce);
    if (browsers[name] === null) {
      delete browsers[name]; // the file of another campaign is not evidence: that browser is NOT_RUN
      continue;
    }
    const cleanupFile = join(state.evidence, "cleanup.json");
    const cleaned = existsSync(cleanupFile) ? JSON.parse(readFileSync(cleanupFile, "utf8")) : null;
    if (cleaned?.nonce === state.nonce && cleaned.verified === true)
      browsers[name].results["step: cleanup verified"] = { status: "passed", failures: [] };
  }
  const result = buildReport({ candidate: state.candidate, browsers });
  const notesFile = join(state.evidence, "supplemental.json");
  if (existsSync(notesFile))
    result.supplemental = JSON.parse(readFileSync(notesFile, "utf8")).filter((item) => item.nonce === state.nonce);
  writeFileSync(join(state.evidence, "report.json"), JSON.stringify(result, null, 2));
  out({
    overall: result.overall,
    stopCondition: result.stopCondition,
    rows: Object.fromEntries(
      BROWSERS.map((name) => [name, result.browsers[name].rows.map((row) => `${row.row} ${row.status}`)]),
    ),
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
  if (state.evidence)
    writeFileSync(
      join(state.evidence, "cleanup.json"),
      JSON.stringify({ nonce: state.nonce, verified, steps, residue }, null, 2),
    );
  out({ verified, steps, residue });
  return verified ? 0 : 1;
}

// ---- entry --------------------------------------------------------------------------------------------------------------

const COMMANDS = {
  preflight,
  prepare,
  start,
  run: runCampaign,
  answer,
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
