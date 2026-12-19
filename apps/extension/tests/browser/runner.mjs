// SPDX-License-Identifier: GPL-3.0-or-later
// Orchestration of a synthetic browser run (plan P3 §7, D1). Everything that touches the world arrives through
// `deps` (browser driver, file system, process signals, hashing), so this control flow is tested without a
// browser. The checks and their order:
//
//   1. no approved identity, no browser path, no verified tree: the run is BLOCKED or NOT RUN and nothing launches;
//   2. the browser tree and executable, and the artifacts, are verified against their approved digests BEFORE the
//      first launch, and the artifacts again AFTER the last one;
//   3. discovery isolation: one profile that registers the synthetic host and a second, independent profile
//      that does not, both with the same test-only host name;
//   4. the basic scenarios and the canonical fixture scenarios in each browser-targeted artifact;
//   5. cleanup, idempotent and bounded, also on SIGINT and SIGTERM.
//
// Only the target BUILD of an artifact is Chrome or Edge here: the browser that runs it is whatever approved
// identity is verified (Chrome for Testing). The labels say so and nothing here is branded Chrome or Edge.
import { isAbsolute, join, relative } from "node:path";

export const STATUS = Object.freeze({ NOT_RUN: "NOT_RUN", BLOCKED: "BLOCKED", PASSED: "PASSED", FAILED: "FAILED" });
export const EXIT = Object.freeze({ PASSED: 0, FAILED: 1, NOT_RUN: 2, BLOCKED: 3, SIGINT: 130, SIGTERM: 143 });
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const LABEL = (target) =>
  `${target[0].toUpperCase()}${target.slice(1)}-targeted synthetic artifact executed in Chrome for Testing`;
export const WORK_PREFIX = "signport-extension-";

/** Runs the disposers once, newest first, each bounded; a failure is reported, never thrown. */
export function createCleanup(timeoutMs, clock = { setTimeout, clearTimeout }) {
  const stack = [];
  let finished = null;
  return {
    add: (label, dispose) => {
      if (finished) {
        // A late registration (a launch that finished after the run was released) is released at once.
        Promise.resolve()
          .then(dispose)
          .catch(() => {});
        return;
      }
      stack.push({ label, dispose });
    },
    run() {
      finished ??= (async () => {
        const results = [];
        for (const { label, dispose } of stack.splice(0).reverse()) {
          let timer;
          try {
            await Promise.race([
              Promise.resolve().then(dispose),
              new Promise((_resolve, reject) => {
                timer = clock.setTimeout(() => reject(new Error("timed out")), timeoutMs);
              }),
            ]);
            results.push({ label, ok: true });
          } catch (error) {
            results.push({ label, ok: false, error: String(error?.message ?? error).slice(0, 120) });
          } finally {
            clock.clearTimeout(timer);
          }
        }
        return results;
      })();
      return finished;
    },
  };
}

/** The trace lines as one list of actions per host process, in start order. */
export function groupTrace(lines) {
  const byProcess = new Map();
  for (const line of lines) {
    if (!byProcess.has(line.process)) byProcess.set(line.process, []);
    byProcess.get(line.process).push(line.action);
  }
  return [...byProcess.keys()].sort((a, b) => a - b).map((key) => byProcess.get(key));
}

/** Request ids must be UUIDs, distinct (no retry) and only the operations of D1. */
export function checkTrace(lines, expected) {
  const failures = [];
  const grouped = groupTrace(lines);
  if (JSON.stringify(grouped) !== JSON.stringify(expected)) {
    failures.push(`requests ${JSON.stringify(grouped)}, expected ${JSON.stringify(expected)}`);
  }
  if (lines.some((line) => line.valid !== true)) failures.push("a request did not pass the request schema");
  const ids = lines.map((line) => line.requestId);
  if (ids.some((id) => typeof id !== "string" || !UUID.test(id))) failures.push("a request id is not a UUID");
  if (new Set(ids).size !== ids.length) failures.push("a request id was reused (retry)");
  if (lines.some((line) => line.action !== "getVersion" && line.action !== "getCapabilities"))
    failures.push("an operation outside D1 was requested");
  return failures;
}

export function checkTexts(texts, patterns) {
  return Object.entries(patterns)
    .filter(([id, pattern]) => !new RegExp(pattern).test(texts[id] ?? ""))
    .map(([id, pattern]) => `#${id} is ${JSON.stringify(texts[id] ?? null)}, expected ${pattern}`);
}

const BASIC = (otherId) => [
  {
    id: "host absent",
    registration: "none",
    processes: [],
    texts: { status: "^Not available$", error: "^HOST_MISSING:", source: "^extension$" },
    trace: [],
  },
  {
    id: "origin refused",
    registration: "wrong",
    processes: [],
    texts: { status: "^Not available$", error: "^ORIGIN_DENIED:", source: "^extension$" },
    trace: [],
  },
  {
    id: "disconnect",
    processes: [[{ exit: true }]],
    texts: { status: "^Not available$", error: "^NATIVE_DISCONNECTED:", source: "^extension$" },
    trace: [["getVersion"]],
  },
  {
    id: "wrong request id",
    processes: [[{ default: true, requestId: otherId }]],
    texts: { error: "^INVALID_MESSAGE:", source: "^extension$" },
    trace: [["getVersion"]],
  },
];

/**
 * The timeout scenario leaves one unresolved native call in the worker (the silent host answers nothing and the
 * browser call settles only when that host ends), and the transport refuses further diagnostics while it is
 * unresolved. It therefore runs LAST, alone, in its own profile, and that profile is closed afterwards; no other
 * scenario can inherit its state, and the transport is not altered to hide it.
 */
const DEDICATED = [
  {
    id: "timeout",
    processes: [[{ silent: true }]],
    texts: { error: "^TIMEOUT:", source: "^extension$" },
    trace: [["getVersion"]],
  },
];

/** Names, hashes of every file of each artifact: what is compared before and after the run. */
async function artifactDigests(deps, targets) {
  const out = {};
  for (const target of targets) {
    const files = await deps.artifacts.read(`synthetic/${target}-mv3`);
    out[`synthetic/${target}-mv3`] = deps.artifacts.digest(deps.artifacts.inventory(files));
  }
  return out;
}

export async function run(deps) {
  const { env, log } = deps;
  const evidence = {
    schema: 1,
    status: STATUS.NOT_RUN,
    executed: false,
    reasons: [],
    browser: {
      platform: deps.platform,
      version: deps.pin.version,
      revision: deps.pin.revision,
      driver: deps.driver.name,
      treeVerifiedAfterRun: null,
    },
    buildMode: "synthetic",
    launch: null,
    artifacts: { expected: {}, before: {}, after: {}, labels: {} },
    fixtures: {
      digests: deps.plan.fixtureDigests,
      scenarios: deps.plan.scenarios.length,
      cases: deps.plan.matrix.length,
    },
    isolation: { status: "not run" },
    scenarios: [],
    counts: { passed: 0, failed: 0, skipped: 0, blocked: 0 },
    cleanup: { results: [], ok: null },
  };
  // P3-D3 (deps.d3): the auto scenarios are always planned; the granted ones only for a target whose browser was OBSERVED
  // to grant the access. A granted scenario that could not run is listed as unavailable, never counted as planned.
  if (deps.d3) {
    evidence.d3 = {
      mode: deps.d3.mode ?? "native",
      plan:
        deps.d3.mode === "limited"
          ? {
              mode: "limited",
              executed: deps.d3.executed,
              deferred: deps.d3.deferred,
              humanRequired: deps.d3.humanRequired.length,
            }
          : { auto: deps.d3.auto, granted: deps.d3.granted, humanRequired: deps.d3.humanRequired.length },
      // What this harness claims about the D3 readiness; the supervisor computes its own and never takes this one.
      readiness: "PENDING_HUMAN",
      targets: {},
      humanRequired: deps.d3.humanRequired,
    };
  }
  const d3Planned = () =>
    deps.d3?.mode === "limited"
      ? deps.targets.length * deps.d3.executed
      : deps.d3
        ? deps.targets.length * deps.d3.auto +
          deps.targets.filter((target) => evidence.d3.targets[target]?.grant === "granted").length * deps.d3.granted
        : 0;
  const planned = () =>
    deps.targets.length * (BASIC("").length + DEDICATED.length + deps.plan.scenarios.length) + d3Planned();
  const finish = (status, exitCode) => {
    evidence.status = status;
    if (deps.d3) evidence.suites = deps.d3.suiteCounts(evidence.scenarios);
    for (const scenario of evidence.scenarios) evidence.counts[scenario.status] += 1;
    // Scenarios that did not run are counted, never dropped: skipped when nothing was executed or the run was
    // interrupted, blocked when a precondition or the isolation experiment stopped it.
    const unrun = planned() - evidence.scenarios.length;
    const kind =
      evidence.status === STATUS.NOT_RUN || evidence.reasons.some((reason) => reason.startsWith("interrupted"))
        ? "skipped"
        : "blocked";
    if (unrun > 0) evidence.counts[kind] += unrun;
    return { exitCode, evidence };
  };
  const stop = (status, reason, exitCode) => {
    evidence.reasons.push(reason);
    log(`browser execution ${status}: ${reason}`);
    return finish(status, exitCode);
  };

  // 1. Nothing is launched without a complete approved identity, a path and a verified tree.
  // NOT RUN only when no browser configuration was supplied at all. A partial one (a path without a tree, a tree
  // without a path, an archive alone) is a requested run that cannot start: BLOCKED, never an intentional skip.
  const supplied = ["SIGNPORT_BROWSER_PATH", "SIGNPORT_BROWSER_DIR", "SIGNPORT_BROWSER_ARCHIVE"].filter(
    (name) => env[name] !== undefined,
  );
  if (supplied.length === 0) {
    return stop(
      STATUS.NOT_RUN,
      "SIGNPORT_BROWSER_PATH and SIGNPORT_BROWSER_DIR are not set (no browser is downloaded here)",
      EXIT.NOT_RUN,
    );
  }
  if (!env.SIGNPORT_BROWSER_PATH || !env.SIGNPORT_BROWSER_DIR) {
    return stop(
      STATUS.BLOCKED,
      `browser execution was requested (${supplied.join(", ")}) but SIGNPORT_BROWSER_PATH and SIGNPORT_BROWSER_DIR are not both set`,
      EXIT.BLOCKED,
    );
  }
  const selected = deps.identity.selectApproved(deps.approvedList, { platform: deps.platform, ...deps.pin });
  if (!selected.entry) return stop(STATUS.BLOCKED, selected.failures.join("; "), EXIT.BLOCKED);
  const entry = selected.entry;
  Object.assign(evidence.browser, {
    archiveSha256: entry.archiveSha256,
    treeDigest: entry.treeDigest,
    executable: entry.executable,
    archiveVerifiedByThisRun: false,
  });
  if (env.SIGNPORT_BROWSER_ARCHIVE) {
    const archive = await deps.identity.verifyArchive(env.SIGNPORT_BROWSER_ARCHIVE, entry);
    evidence.browser.archiveVerifiedByThisRun = archive.failures.length === 0;
    if (archive.failures.length > 0) return stop(STATUS.BLOCKED, archive.failures.join("; "), EXIT.BLOCKED);
  }
  const tree = await deps.identity.verifyTree(env.SIGNPORT_BROWSER_DIR, env.SIGNPORT_BROWSER_PATH, entry);
  if (tree.failures.length > 0) return stop(STATUS.BLOCKED, tree.failures.join("; "), EXIT.BLOCKED);
  evidence.browser.fileCount = tree.fileCount;

  const targets = deps.targets;
  for (const target of targets) {
    evidence.artifacts.labels[target] = LABEL(target);
    evidence.artifacts.expected[`synthetic/${target}-mv3`] =
      deps.artifacts.evidence[`synthetic/${target}-mv3`]?.digest ?? null;
  }
  try {
    evidence.artifacts.before = await artifactDigests(deps, targets);
  } catch (error) {
    return stop(STATUS.BLOCKED, `artifacts cannot be read: ${error.message}`, EXIT.BLOCKED);
  }
  const mismatched = Object.entries(evidence.artifacts.before).filter(
    ([name, digest]) => digest !== evidence.artifacts.expected[name],
  );
  if (mismatched.length > 0) {
    return stop(
      STATUS.BLOCKED,
      `artifact digest differs from the evidence build: ${mismatched.map(([name]) => name)}`,
      EXIT.BLOCKED,
    );
  }

  // 2. From here a browser may be launched, and everything is released in `finally`, on error or on a signal.
  const cleanup = createCleanup(deps.shutdownMs, deps.clock);
  const registrationsBefore = await deps.fs.snapshot();
  for (const [directory, names] of Object.entries(registrationsBefore)) {
    if (names?.some((name) => name.startsWith(`${deps.host}.`))) {
      return stop(
        STATUS.BLOCKED,
        `${directory} already registers ${deps.host}; isolation cannot be established`,
        EXIT.BLOCKED,
      );
    }
  }
  let interrupted = null;
  let wake = () => {};
  const interrupt = new Promise((resolve) => {
    wake = resolve;
  });
  const handlers = ["SIGINT", "SIGTERM"].map((signal) => {
    const handler = () => {
      interrupted ??= signal;
      wake();
    };
    deps.proc.on(signal, handler);
    return [signal, handler];
  });
  evidence.executed = true;
  const record = (scenario, failures, extra = {}) => {
    evidence.scenarios.push({ ...scenario, ...extra, status: failures.length === 0 ? "passed" : "failed", failures });
  };
  const work = async () => {
    const launchOptions = (profile, extension) => ({
      executablePath: env.SIGNPORT_BROWSER_PATH,
      profileDir: profile,
      extensionDir: extension,
      headless: env.SIGNPORT_BROWSER_HEADED !== "1",
      sandbox: true,
      // Nothing of the caller's environment reaches the browser or the host it starts.
      env: (home) => ({ HOME: home, PATH: "/usr/bin:/bin", TMPDIR: home }),
    });
    evidence.launch = {
      sandbox: true,
      headless: env.SIGNPORT_BROWSER_HEADED !== "1",
      ...deps.driver.describeLaunch(),
      note: "As passed to the driver. playwright-core adds --no-sandbox unless chromiumSandbox is true; it is true.",
    };
    const open = async (name, target) => {
      // An interrupted run creates nothing further: no directory, no browser.
      if (interrupted) throw new Error("interrupted before a profile was created");
      const dir = await deps.fs.mkdtemp(WORK_PREFIX);
      cleanup.add(`remove ${name} directory`, () => deps.fs.rmOwned(dir));
      const space = {
        dir,
        profile: join(dir, "profile"),
        state: join(dir, "state"),
        registrations: join(dir, "profile/NativeMessagingHosts"),
      };
      await deps.fs.mkdir(space.registrations);
      await deps.fs.mkdir(space.state);
      await deps.fs.writeHostWrapper(space);
      const launched = await launchIn(name, target, space);
      const opened = { ...launched, space, target, name };
      opened.register = (allowed) => deps.fs.writeRegistration(space, allowed ?? [`${opened.origin}/`]);
      return opened;
    };
    // The launch is owned from the moment it starts: the disposer waits for it, so a browser that finishes starting after
    // an interruption is closed (and the directory is only removed after that, or the failure to close it in time is
    // reported). It is registered after the directory disposer, so it runs before it.
    const launchIn = async (name, target, space) => {
      if (interrupted) throw new Error("interrupted before the browser was started");
      const launching = deps.driver.launch({
        ...launchOptions(space.profile, deps.artifacts.directory(`synthetic/${target}-mv3`)),
        env: { HOME: space.dir, PATH: "/usr/bin:/bin", TMPDIR: space.dir },
      });
      launching.catch(() => {}); // a failed launch is reported by the await below
      cleanup.add(`close ${name}`, async () => {
        const started = await launching.catch(() => null);
        await started?.close();
      });
      const session = await launching;
      const version = await session.version();
      if (version !== deps.pin.version) throw new Error(`browser reports ${version}, expected ${deps.pin.version}`);
      return { session, origin: await session.origin() };
    };
    // The same profile, a new browser process: what "restarting the browser" means for a scenario.
    const reopen = async (opened) => {
      await opened.session.close();
      const again = await launchIn(`${opened.name} (restarted)`, opened.target, opened.space);
      opened.session = again.session;
      opened.origin = again.origin;
      return opened;
    };
    const popup = async (opened, scenario) => {
      await deps.fs.resetState(opened.space, scenario.processes ?? [], scenario.id);
      const { texts, errors } = await opened.session.runPopup({
        timeoutMs: scenario.timeoutMs ?? 25_000,
        scenarioId: scenario.id,
      });
      const lines = await deps.fs.readTrace(opened.space, scenario.id);
      const failures = [...checkTexts(texts, scenario.texts), ...checkTrace(lines, scenario.trace ?? [])];
      // Fields that must stay empty are in `texts` as ^—$, so a leaked value fails the text check above.
      if (errors.length > 0) failures.push(`console errors: ${errors.length}`);
      return { failures, lines };
    };

    // The native host of the registered profile exits when its popup is done, so the host-live observation needs a host that is
    // ALIVE: the silent-host scenario holds one until the extension's own timeout. The request reaching the host (the trace)
    // proves it is running; the external observation happens then, and the scenario result is awaited afterwards.
    const heldPopup = async (opened, scenario) => {
      if (!deps.observe) return popup(opened, scenario);
      const running = popup(opened, scenario);
      running.catch(() => {});
      for (let waited = 0; (await deps.fs.readTrace(opened.space, scenario.id)).length === 0; waited += 100) {
        if (waited >= 20_000) throw new Error("the silent host never received the request, so it cannot be observed");
        await new Promise((resolve) => deps.clock.setTimeout(resolve, 100));
      }
      await deps.observe("host-live");
      return running;
    };

    // 3. Discovery isolation: the same host name, registered in one profile and absent from another that exists at once.
    const first = targets[0];
    const registered = await open("isolation profile A", first);
    // External observation point (browser sandbox evidence, B-14): the supervisor inspects the live process tree from
    // outside and can refuse the run here, before any scenario. Absent unless the harness supplies it.
    await deps.observe?.("browser-up");
    await registered.register();
    const positive = await popup(registered, {
      id: "isolation: registered profile",
      processes: [[{ default: true }], [{ default: true }, { default: true }]],
      texts: { status: "^Connected$", error: "^—$" },
      trace: [["getVersion"], ["getVersion", "getCapabilities"]],
    });
    const unregistered = await open("isolation profile B", first);
    const stateBefore = (await deps.fs.readTrace(registered.space)).length;
    const negative = await popup(unregistered, {
      id: "isolation: unregistered profile",
      texts: { status: "^Not available$", error: "^HOST_MISSING:", source: "^extension$" },
      trace: [],
      processes: [],
    });
    const stateAfter = (await deps.fs.readTrace(registered.space)).length;
    const separate =
      registered.space.profile !== unregistered.space.profile && registered.space.state !== unregistered.space.state;
    evidence.isolation = {
      status:
        positive.failures.length + negative.failures.length === 0 && stateBefore === stateAfter && separate
          ? "passed"
          : "failed",
      property:
        "registration discovery of one temporary profile is not visible to another independent temporary profile with the same host name",
      notClaimed: "this is not an operating-system security boundary; the isolated runner provides that",
      registeredProfile: { failures: positive.failures, launchedProcesses: positive.lines.length },
      unregisteredProfile: { failures: negative.failures, launchedProcesses: 0 },
      registeredTraceUnchangedByOtherProfile: stateBefore === stateAfter,
      separateDirectories: separate,
    };
    if (evidence.isolation.status !== "passed") return;
    if (deps.scope === "smoke") {
      // The smoke scope stops after the discovery-isolation experiment and one held silent host (for the observation). Its launches are recorded as scenarios of their own.
      record(
        { id: "smoke: registered profile", group: "smoke", target: first, label: LABEL(first) },
        positive.failures,
      );
      record(
        { id: "smoke: unregistered profile", group: "smoke", target: first, label: LABEL(first) },
        negative.failures,
      );
      const held = await open(`${first} silent host profile`, first);
      await held.register();
      const heldResult = await heldPopup(held, DEDICATED[0]);
      await held.session.close();
      record(
        { id: "smoke: silent host held for observation", group: "smoke", target: first, label: LABEL(first) },
        heldResult.failures,
      );
      evidence.scope = "smoke";
      return;
    }

    // 4. Per target, in a fresh profile each: the basic scenarios, then every canonical fixture scenario.
    for (const target of targets) {
      const opened = await open(`${target} profile`, target);
      const label = LABEL(target);
      for (const scenario of BASIC(deps.otherId)) {
        if (interrupted) break;
        if (scenario.registration === "none") await deps.fs.clearRegistration(opened.space);
        else if (scenario.registration === "wrong")
          await opened.register(["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);
        else await opened.register();
        const result = await popup(opened, scenario);
        record({ id: `${target}: ${scenario.id}`, group: "basic", target, label }, result.failures);
      }
      await opened.register();
      for (const scenario of deps.plan.scenarios) {
        if (interrupted) break;
        const result = await popup(opened, { ...scenario, processes: scenario.processes });
        record({ id: `${target}: ${scenario.id}`, group: "fixture", target, label }, result.failures);
      }
      await opened.session.close();
      // The scenarios that leave the worker with an unresolved native call run last, each in a profile of its own.
      for (const scenario of DEDICATED) {
        if (interrupted) break;
        const dedicated = await open(`${target} ${scenario.id} profile`, target);
        await dedicated.register();
        const result = target === first ? await heldPopup(dedicated, scenario) : await popup(dedicated, scenario);
        record({ id: `${target}: ${scenario.id}`, group: "basic", target, label }, result.failures);
        await dedicated.session.close();
      }
      // P3-D3: the options page of this artifact, in the browser, against the protocol 2 synthetic host.
      if (deps.d3 && !interrupted) {
        evidence.d3.targets[target] = {};
        await deps.d3.run({
          target,
          label,
          deps,
          open: (name) => open(name, target),
          reopen,
          registerHost: (opened) => opened.register(),
          clearHost: (opened) => deps.fs.clearRegistration(opened.space),
          record,
          stopped: () => Boolean(interrupted),
          evidence: evidence.d3.targets[target],
          mode: deps.d3.mode,
        });
      }
    }
  };

  let code = EXIT.PASSED;
  let running = Promise.resolve();
  try {
    running = work();
    running.catch(() => {}); // after an interruption its failure is the consequence of the cleanup, not news
    await Promise.race([running, interrupt]);
    if (interrupted) {
      evidence.reasons.push(`interrupted by ${interrupted}`);
      code = interrupted === "SIGINT" ? EXIT.SIGINT : EXIT.SIGTERM;
    }
  } catch (error) {
    evidence.reasons.push(`run stopped: ${String(error?.message ?? error).slice(0, 200)}`);
    code = EXIT.FAILED;
  } finally {
    for (const [signal, handler] of handlers) deps.proc.off(signal, handler);
    evidence.cleanup.results = await cleanup.run();
    evidence.cleanup.ok = evidence.cleanup.results.every((result) => result.ok);
    // Let a launch that was still in flight finish into the (already released) cleanup, bounded.
    let timer;
    await Promise.race([
      running.catch(() => {}),
      new Promise((resolve) => {
        timer = deps.clock.setTimeout(resolve, deps.shutdownMs);
      }),
    ]);
    deps.clock.clearTimeout(timer);
  }
  // After the last launch: the artifacts are still the ones that were verified, and no registration moved.
  try {
    evidence.artifacts.after = await artifactDigests(deps, targets);
    for (const [name, digest] of Object.entries(evidence.artifacts.after)) {
      if (digest !== evidence.artifacts.before[name]) {
        evidence.reasons.push(`artifact changed during the run: ${name}`);
        code = code || EXIT.FAILED;
      }
    }
    // The browser tree again: a change during the run invalidates the evidence of the run. This narrows, and does not
    // remove, the time-of-check/time-of-use window; the isolated ephemeral runner is the machine-level boundary.
    const treeAfter = await deps.identity.verifyTree(env.SIGNPORT_BROWSER_DIR, env.SIGNPORT_BROWSER_PATH, entry);
    evidence.browser.treeVerifiedAfterRun = treeAfter.failures.length === 0;
    if (treeAfter.failures.length > 0) {
      evidence.reasons.push(
        `the browser tree changed during the run; the evidence is invalid: ${treeAfter.failures.join("; ")}`,
      );
      evidence.invalidated = true;
      code = code || EXIT.FAILED;
    }
    evidence.registrationsUnchanged = JSON.stringify(await deps.fs.snapshot()) === JSON.stringify(registrationsBefore);
    if (!evidence.registrationsUnchanged) {
      evidence.reasons.push("a registration outside the temporary profiles changed");
      code = code || EXIT.FAILED;
    }
  } catch (error) {
    evidence.reasons.push(`artifacts cannot be re-read: ${error.message}`);
    code = code || EXIT.FAILED;
  }
  if (evidence.cleanup.ok === false) {
    evidence.reasons.push("cleanup incomplete");
    code = code || EXIT.FAILED;
  }
  if (evidence.isolation.status === "failed") code = code || EXIT.FAILED;
  if (evidence.scenarios.some((scenario) => scenario.status === "failed")) code = code || EXIT.FAILED;
  if (!interrupted && evidence.scenarios.length === 0 && code === EXIT.PASSED) {
    evidence.reasons.push("no scenario ran");
    code = EXIT.FAILED;
  }
  // A campaign whose planned scenarios did not all run is not PASSED, whatever the counters say (P3-D3): a browser that did
  // not grant the access request leaves the granted tier unavailable, and that is an incomplete campaign.
  if (deps.d3 && deps.scope !== "smoke" && !interrupted && evidence.executed) {
    for (const target of deps.d3.mode === "limited" ? [] : deps.targets) {
      const grant = evidence.d3.targets[target]?.grant;
      if (grant !== "granted") {
        evidence.reasons.push(
          `incomplete: ${target}-targeted artifact: the browser's answer to the access request is ${JSON.stringify(grant ?? null)}, so the granted D3 scenarios did not run`,
        );
        code = code || EXIT.FAILED;
      }
    }
    const recorded = evidence.scenarios.length;
    if (recorded < planned()) {
      evidence.reasons.push(`incomplete: ${planned() - recorded} planned scenarios were not recorded`);
      code = code || EXIT.FAILED;
    }
  }
  const status = interrupted || code !== EXIT.PASSED ? STATUS.FAILED : STATUS.PASSED;
  return finish(status, code);
}

/** The directory a runner-owned removal may touch: inside the temporary directory, under the work prefix. */
export function isOwnedDirectory(path, temporary) {
  const inside = relative(temporary, path);
  return (
    !isAbsolute(inside) &&
    !inside.startsWith("..") &&
    inside.split("/")[0].startsWith(WORK_PREFIX) &&
    inside.split("/").length === 1
  );
}
