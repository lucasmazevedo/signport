// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic artifacts in a verified browser against the synthetic host (plan P3 §7, D1). Nothing is downloaded and
// nothing runs unless an approved browser identity (tests/browser/approved-browser.json) is complete and the
// extracted tree matches it. See runner.mjs for the checks, identity.mjs for the policy.
//
//   SIGNPORT_BROWSER_PATH     the executable, inside the tree named by
//   SIGNPORT_BROWSER_DIR      the extracted, verified browser tree
//   SIGNPORT_BROWSER_ARCHIVE  optional: the archive, re-hashed against the approved digest
//   SIGNPORT_BROWSER_RESULT_DIR  required when a browser is requested: a writable directory OUTSIDE the repository tree,
//                             the harness and the browser tree (the result is an untrusted claim, see result-path.mjs)
//   SIGNPORT_BROWSER_HEADED=1 optional
//   SIGNPORT_BROWSER_SCOPE=smoke  optional: stop after the discovery-isolation experiment (two launches)
//   SIGNPORT_OBSERVATION_POINT=1  optional: at each observation point write "OBSERVE <phase>" on stdout and wait for one line
//                             on stdin; anything but "CONTINUE" stops the run. The supervisor inspects from outside there.
import { mkdir, readFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { BROWSERS } from "../../scripts/artifacts.mjs";
import { loadEvidence } from "../../scripts/evidence.mjs";
import { inventory, inventoryDigest, readFiles } from "../../scripts/inventory.mjs";
import { deferredScenarios, executedScenarios, GRANT_MODE } from "./d3-deferred.mjs";
import { humanRequired, runD3, suiteCounts } from "./d3-run.mjs";
import { D3_AUTO, D3_GRANTED, HUMAN } from "./d3-scenarios.mjs";
import { driver } from "./driver.mjs";
import { buildScenarios, counts, fixtureDigests } from "./fixtures.mjs";
import * as identity from "./identity.mjs";
import { ResultPathError, resolveResultDirectory, writeResult } from "./result-path.mjs";
import { run } from "./runner.mjs";
import { createSystem } from "./system.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const PLATFORMS = { "linux-x64": "linux64", "darwin-arm64": "mac-arm64", "darwin-x64": "mac-x64" };

// Validated before anything runs: a bad destination must not be discovered after a browser session.
let resultTarget;
try {
  resultTarget = await resolveResultDirectory({
    env: process.env,
    protectedRoots: [root, process.env.SIGNPORT_BROWSER_DIR],
    legacyDirectory: `${root}.output`,
  });
} catch (error) {
  if (!(error instanceof ResultPathError)) throw error;
  console.error(`result destination refused: ${error.message}`);
  process.exit(3);
}

const browsers = JSON.parse(
  await readFile(new URL("browsers.json", import.meta.resolve("playwright-core/package.json")), "utf8"),
);
const chromium = browsers.browsers.find((entry) => entry.name === "chromium");
const plan = buildScenarios();
plan.fixtureDigests = fixtureDigests();
plan.counts = counts(plan);
// Only a complete record (campaign and artifact verification) is evidence; anything else counts as absent, and every
// artifact digest is then reported as differing from the evidence build.
const loaded = await loadEvidence(`${root}.output`);
if (loaded.problems.length > 0) console.error(`build evidence ignored: ${loaded.problems.join("; ")}`);
const evidenceBuild = loaded.artifacts;

/** One line out, one line in: the external supervisor decides whether the run continues. Never trusts its own state. */
function observationPoint() {
  const lines = createInterface({ input: process.stdin, crlfDelay: Number.POSITIVE_INFINITY })[Symbol.asyncIterator]();
  return async (phase) => {
    process.stdout.write(`OBSERVE ${phase}\n`);
    const { value, done } = await lines.next();
    if (done || value !== "CONTINUE") throw new Error(`the external observation refused the run at ${phase}`);
  };
}

const { exitCode, evidence } = await run({
  env: process.env,
  scope: process.env.SIGNPORT_BROWSER_SCOPE === "smoke" ? "smoke" : "full",
  observe: process.env.SIGNPORT_OBSERVATION_POINT === "1" ? observationPoint() : undefined,
  platform: PLATFORMS[`${process.platform}-${process.arch}`] ?? `${process.platform}-${process.arch}`,
  pin: { version: chromium.browserVersion, revision: chromium.revision },
  approvedList: await identity.loadApproved(new URL("approved-browser.json", import.meta.url)),
  identity,
  driver,
  plan,
  // P3-D3: counted and reported apart from the D1 scenarios above.
  d3: {
    run: runD3,
    suiteCounts,
    mode: GRANT_MODE,
    auto: D3_AUTO.length,
    granted: D3_GRANTED.length,
    executed: executedScenarios(D3_AUTO).length,
    deferred: deferredScenarios(D3_AUTO, D3_GRANTED).length,
    humanRequired: humanRequired(HUMAN),
  },
  targets: BROWSERS,
  host: "org.signport.extensiontest",
  otherId: "01936f3c-0000-7000-8000-0000000000dd",
  artifacts: {
    evidence: evidenceBuild,
    directory: (name) => `${root}.output/${name}`,
    read: (name) => readFiles(`${root}.output/${name}`),
    inventory,
    digest: inventoryDigest,
  },
  fs: createSystem({ hostScript: fileURLToPath(new URL("../host/host.mjs", import.meta.url)) }),
  proc: process,
  clock: { setTimeout, clearTimeout },
  shutdownMs: 5000,
  log: (message) => console.error(message),
});

if (resultTarget.legacy) await mkdir(resultTarget.directory, { recursive: true });
try {
  await writeResult(resultTarget.directory, `${JSON.stringify(evidence, null, 1)}\n`, resultTarget.legacy);
} catch (error) {
  console.error(`result not written: ${error.code ?? error.name}`);
  process.exit(3);
}
console.log(
  JSON.stringify({
    status: evidence.status,
    executed: evidence.executed,
    counts: evidence.counts,
    reasons: evidence.reasons,
  }),
);
process.exit(exitCode);
