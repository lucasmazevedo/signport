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
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { homedir, version as osVersion, tmpdir, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { createKit } from "../d3-driver.mjs";
import { runD3 } from "../d3-run.mjs";
import { D3_AUTO, D3_GRANTED } from "../d3-scenarios.mjs";
import { createSystem } from "../system.mjs";
import {
  BROWSERS,
  buildReport,
  nativeManifest,
  PRESETS,
  REAL_REGISTRY,
  REGISTRY,
  registrationPlan,
  removalPlan,
  sanitize,
  wrapperText,
} from "./lib.mjs";
import { ID, OBSERVE } from "./matrix.mjs";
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
const regAdd = (key, value) => run("reg", ["add", key, "/ve", "/t", "REG_SZ", "/d", value, "/f"]).status === 0;
const regDelete = (key) => run("reg", ["delete", key, "/f"]).status === 0;
const alive = (pid) => run("tasklist", ["/FI", `PID eq ${pid}`, "/NH"]).stdout.includes(String(pid));
const kill = (pid) => run("taskkill", ["/PID", String(pid), "/T", "/F"]);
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
    `(Get-Item -LiteralPath '${exe}').VersionInfo.ProductVersion`,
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
const saveState = (work, state) => writeFileSync(statePath(work), JSON.stringify(state, null, 2));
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
  for (const sub of ["state", "manifests", "presets", "profiles"]) mkdirSync(join(work, sub), { recursive: true });
  const evidence = resolve(arg("evidence", join(homedir(), "signport-d3-evidence", candidate.slice(0, 8))));
  mkdirSync(join(evidence, "shots"), { recursive: true });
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
    const manifest = readFileSync(join(dir, "manifest.json"));
    artifacts[name] = { dir, manifestSha256: createHash("sha256").update(manifest).digest("hex") };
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
    work,
    evidence,
    artifacts,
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
  state.processes[name] = { pid: child.pid, exe: info.exe, version: info.version };
  return child.pid;
}

async function start() {
  const work = arg("work");
  const name = arg("browser");
  if (!BROWSERS.includes(name)) throw new Error("--browser chrome|edge");
  const state = loadState(work);
  const plan = registrationPlan(name, regDefault(REGISTRY[name]));
  if (!plan.ok) throw new Error(plan.reason);
  launch(state, name);
  saveState(work, state);
  if (!(await waitFor(() => targets(PORTS[name]), 30_000)))
    throw new Error("the browser did not open its debugging port");
  say(
    `in the ${name} window that opened (a disposable profile): open the extensions page, turn on Developer mode, click "Load unpacked" and choose ${state.artifacts[name].dir}`,
  );
  const found = await waitFor(
    async () => {
      const list = (await targets(PORTS[name])) ?? [];
      return list.find(
        (target) => /^chrome-extension:\/\/[a-p]{32}\//.test(target.url) && target.type === "service_worker",
      );
    },
    WAIT_MS,
    1000,
  );
  if (!found)
    throw new Error("no extension appeared within the wait; load it and run start's check again with: status");
  const id = /^chrome-extension:\/\/([a-p]{32})\//.exec(found.url)[1];
  const wrapper = join(state.work, "host.cmd");
  const manifestPath = join(state.work, "manifests", `${name}.json`);
  writeFileSync(manifestPath, JSON.stringify(nativeManifest({ extensionId: id, wrapper }), null, 2));
  // Checked again right before the write: the plan is not a promise about a registry that may have changed.
  const again = registrationPlan(name, regDefault(REGISTRY[name]));
  if (!again.ok) throw new Error(again.reason);
  if (!regAdd(REGISTRY[name], manifestPath)) throw new Error("the registration could not be written");
  state.registrations[name] = { created: true, key: REGISTRY[name], manifest: manifestPath };
  state.ids[name] = id;
  saveState(work, state);
  out({ ok: true, browser: name, extensionId: id, registration: REGISTRY[name] });
}

function stopBrowser(state, name) {
  const record = state.processes[name];
  if (record && alive(record.pid)) kill(record.pid);
  return !record || !alive(record.pid);
}

// ---- run ----------------------------------------------------------------------------------------------------------------

async function runCampaign() {
  const work = arg("work");
  const name = arg("browser");
  const state = loadState(work);
  const evidenceFile = join(state.evidence, `results-${name}.json`);
  process.env.SIGNPORT_D3_PROMPT_WAIT_MS = String(WAIT_MS);
  process.env.SIGNPORT_D3_EVIDENCE = join(state.evidence, "shots");
  const current = { browser: null, context: null, kit: null };
  const attach = async () => {
    current.browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORTS[name]}`);
    current.context = current.browser.contexts()[0];
    current.kit = await createKit({ context: current.context, extensionId: state.ids[name] });
  };
  await attach();
  const space = { dir: work, state: join(work, "state"), registrations: join(work, "manifests") };
  const deps = { clock: { setTimeout, clearTimeout }, fs: createSystem({ hostScript: HOST_SCRIPT }) };
  const results = {};
  let stopCondition = null;
  const ctx = {
    target: name,
    label: `${name} (branded, Windows 11)`,
    mode: "native",
    deadlineMs: WAIT_MS * 2,
    budgetMs: 3_600_000,
    deps,
    catalog: { auto: SMOKE_AND_PROBE(), granted: [...D3_GRANTED, ...STEP_SCENARIOS] },
    evidence: {},
    open: async (label) => {
      for (const page of current.context.pages().slice(1)) await page.close().catch(() => {});
      await current.kit.resetExtension();
      return { space, name: label, session: { kit: async () => current.kit, close: async () => {} } };
    },
    reopen: async (opened) => {
      const record = loadState(work).processes[name];
      if (record && alive(record.pid)) kill(record.pid);
      await current.browser.close().catch(() => {});
      const latest = loadState(work);
      launch(latest, name);
      saveState(work, latest);
      await waitFor(() => targets(PORTS[name]), 30_000);
      await attach();
      opened.session = { kit: async () => current.kit, close: async () => {} };
    },
    registerHost: async () => {},
    clearHost: async () => {
      throw new Error("a scenario that unregisters the host is not part of the assisted campaign");
    },
    record: (entry, failures) => {
      const id = entry.id.replace(/^[a-z]+: /, "");
      results[id] = {
        status: failures.length === 0 ? "passed" : "failed",
        failures: failures.map((text) => sanitize(text, clean(work, state))),
      };
      if (failures.length > 0 && id.startsWith("permissions:") && !stopCondition)
        stopCondition = { scenario: id, detail: results[id].failures[0] };
    },
    stopped: () => stopCondition !== null,
  };
  const before = ctx.evidence;
  await runD3(ctx);
  for (const item of before.unavailable ?? [])
    results[item.id.replace(/^[a-z]+: /, "")] = { status: "unavailable", failures: [] };
  const previous = existsSync(evidenceFile) ? JSON.parse(readFileSync(evidenceFile, "utf8")) : {};
  const data = {
    version: state.processes[name]?.version ?? null,
    extensionId: state.ids[name],
    grant: before.grant,
    observations: before.observations,
    results,
    answers: previous.answers ?? {},
    stopCondition,
  };
  writeFileSync(evidenceFile, JSON.stringify(data, null, 2));
  if (stopCondition)
    say(
      `STOP CONDITION: ${stopCondition.scenario}: ${stopCondition.detail}. Do not mitigate; report this to the maintainer.`,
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
  const state = loadState(arg("work"));
  const name = arg("browser");
  const id = Object.values(OBSERVE).find((value) => value.includes(arg("id", "")) && arg("id", "") !== "");
  if (!id) throw new Error(`--id must match one of: ${Object.values(OBSERVE).join(" | ")}`);
  const verdict = arg("status", "").toUpperCase();
  if (!["PASS", "FAIL"].includes(verdict)) throw new Error("--status pass|fail");
  const file = join(state.evidence, `results-${name}.json`);
  const data = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : { answers: {}, results: {} };
  data.answers = {
    ...data.answers,
    [id]: { status: verdict, note: sanitize(arg("note", ""), clean(arg("work"), state)) },
  };
  writeFileSync(file, JSON.stringify(data, null, 2));
  out({ recorded: id, status: verdict });
}

function report() {
  const state = loadState(arg("work"));
  const browsers = {};
  for (const name of BROWSERS) {
    const file = join(state.evidence, `results-${name}.json`);
    if (!existsSync(file)) continue;
    browsers[name] = JSON.parse(readFileSync(file, "utf8"));
    const cleanupFile = join(state.evidence, "cleanup.json");
    if (existsSync(cleanupFile) && JSON.parse(readFileSync(cleanupFile, "utf8")).verified === true)
      browsers[name].results["step: cleanup verified"] = { status: "passed", failures: [] };
  }
  const result = buildReport({ candidate: state.candidate, browsers });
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
    steps.push({ step: `registration ${name} gone`, ok: !recorded?.created || regDefault(REGISTRY[name]) === null });
  }
  // Give the browser a moment to release its profile files, then remove the work directory (profiles, manifests, wrapper).
  rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  steps.push({ step: "work directory removed", ok: !existsSync(work) });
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
    writeFileSync(join(state.evidence, "cleanup.json"), JSON.stringify({ verified, steps, residue }, null, 2));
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
  report,
  status,
  stop: () => {
    const work = arg("work");
    const state = loadState(work);
    out({ stopped: stopBrowser(state, arg("browser")) });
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
