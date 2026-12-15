// SPDX-License-Identifier: GPL-3.0-or-later
// Eight clean builds (plan P3 §7, D1): candidate and synthetic, Chrome and Edge, twice each. Each pair must
// be identical, and a synthetic artifact may differ from its candidate only by the native host name,
// nothing else (no path is normalized). Prints the inventories and leaves .output/evidence-pending.json; the
// artifact verification (check-artifacts) publishes .output/evidence.json, and nothing else does (evidence.mjs).
import { spawnSync } from "node:child_process";
import { readdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ARTIFACTS, BROWSERS, BUILD_TARGETS, BUNDLED, INJECTED_RUNTIME } from "./artifacts.mjs";
import { readArtifact } from "./check-artifacts.mjs";
import { isMain } from "./entry.mjs";
import { concludeCampaign } from "./evidence.mjs";
import { generateValidators } from "./gen-validators.mjs";
import { inventory, inventoryDigest } from "./inventory.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));

function build(artifact, browser, out, extra = {}) {
  const run = spawnSync(join(root, "node_modules/.bin/wxt"), ["build", "-b", browser, "--mv3"], {
    cwd: root,
    env: { ...process.env, SIGNPORT_ARTIFACT: artifact, SIGNPORT_OUT: out, SIGNPORT_SOURCEMAP: "0", ...extra },
    encoding: "utf8",
  });
  if (run.status !== 0) throw new Error(`build ${artifact} ${browser} failed:\n${run.stdout}\n${run.stderr}`);
}

/**
 * Candidate against synthetic, file by file. The two must have the same paths and bytes, except that the
 * synthetic native host name stands where the candidate's does. No path is normalized: if a build derived
 * file names from the host, that appears here as a missing and an extra file and fails, instead of being
 * collapsed into one key (review B-07). Returns the differing paths and every unexplained difference.
 */
export function compareModes(candidate, synthetic) {
  const unexplained = [];
  const differing = [];
  for (const path of candidate.keys()) {
    if (!synthetic.has(path)) unexplained.push(`${path}: only in candidate`);
  }
  for (const [path, bytes] of synthetic) {
    if (!candidate.has(path)) {
      unexplained.push(`${path}: only in synthetic`);
      continue;
    }
    const mine = Buffer.from(bytes);
    const theirs = Buffer.from(candidate.get(path));
    if (mine.equals(theirs)) continue;
    differing.push(path);
    const restored = Buffer.from(mine.toString("utf8").replaceAll(ARTIFACTS.synthetic, ARTIFACTS.candidate), "utf8");
    if (!restored.equals(theirs)) unexplained.push(`${path}: differs beyond the host name`);
    if (!mine.includes(ARTIFACTS.synthetic)) unexplained.push(`${path}: differs without the synthetic host name`);
  }
  return { differing: differing.sort(), unexplained: unexplained.sort() };
}

/** Intended browser and targets against what Vite resolved, for every build of one run. */
export function checkConfigReports(lines, browser) {
  const failures = [];
  const reports = lines.map((line) => JSON.parse(line));
  if (reports.length === 0) failures.push(`${browser}: no resolved configuration was reported`);
  for (const report of reports) {
    if (report.browser !== browser) failures.push(`${browser}: build resolved for ${report.browser}`);
    if (report.manifestVersion !== 3) failures.push(`${browser}: manifest version ${report.manifestVersion}`);
    if (JSON.stringify(report.target) !== JSON.stringify(BUILD_TARGETS)) {
      failures.push(
        `${browser}: resolved target ${JSON.stringify(report.target)}, expected ${JSON.stringify(BUILD_TARGETS)}`,
      );
    }
  }
  return failures;
}

/** Third-party packages inside the output, read from the source maps of a build that is then discarded. */
async function bundledPackages(browser) {
  const out = `.output/sources-${browser}`;
  build("candidate", browser, out, { SIGNPORT_SOURCEMAP: "1" });
  const found = new Set();
  for (const name of await readdir(join(root, out), { recursive: true })) {
    if (!name.endsWith(".map")) continue;
    for (const source of JSON.parse(await readFile(join(root, out, name), "utf8")).sources) {
      const match = /node_modules\/\.pnpm\/(@[^+/]+\+[^@/]+|[^@/]+)@([^_/]+)/.exec(source);
      if (match) found.add(`${match[1].replace("+", "/")}@${match[2]}`);
    }
  }
  await rm(join(root, out), { recursive: true, force: true });
  return [...found].sort();
}

export function differences(left, right) {
  const paths = new Set([...left.keys(), ...right.keys()]);
  return [...paths]
    .filter(
      (path) =>
        !left.has(path) || !right.has(path) || !Buffer.from(left.get(path)).equals(Buffer.from(right.get(path))),
    )
    .sort();
}

async function main() {
  // Whatever an earlier run left, including its evidence, goes first; nothing below can resurrect it.
  await rm(join(root, ".output"), { recursive: true, force: true });
  await generateValidators();
  const report = { node: process.version, platform: `${process.platform}-${process.arch}`, artifacts: {} };
  const failures = [];
  for (const browser of BROWSERS) {
    const built = {};
    for (const artifact of Object.keys(ARTIFACTS)) {
      // Build 1 is the artifact that is checked and executed; build 2 only proves it repeats.
      build(artifact, browser, `.output/${artifact}`);
      build(artifact, browser, `.output/repeat/${artifact}`);
      const first = await readArtifact(join(root, ".output", artifact, `${browser}-mv3`));
      const second = await readArtifact(join(root, ".output/repeat", artifact, `${browser}-mv3`));
      const changed = differences(first, second);
      if (changed.length) failures.push(`${artifact}/${browser}: not deterministic: ${changed}`);
      built[artifact] = first;
      const files = inventory(first);
      report.artifacts[`${artifact}/${browser}-mv3`] = {
        digest: inventoryDigest(files),
        files,
        repeatIdentical: !changed.length,
      };
    }
    // Same paths and bytes, except the native host name.
    const equivalence = compareModes(built.candidate, built.synthetic);
    if (equivalence.unexplained.length) {
      failures.push(`${browser}: synthetic differs from candidate beyond the host: ${equivalence.unexplained}`);
    }
    report[`equivalence-${browser}`] = { differingFiles: equivalence.differing, unexplained: equivalence.unexplained };
    // What Vite resolved for this browser, from a build that is then discarded.
    const reportFile = join(root, `.output/config-${browser}.jsonl`);
    build("candidate", browser, `.output/config-${browser}`, { SIGNPORT_CONFIG_REPORT: reportFile });
    const reported = (await readFile(reportFile, "utf8")).split("\n").filter(Boolean);
    failures.push(...checkConfigReports(reported, browser));
    report[`resolvedConfig-${browser}`] = reported.map((line) => JSON.parse(line));
    const bundled = await bundledPackages(browser);
    if (bundled.join() !== BUNDLED.join()) failures.push(`${browser}: unexpected bundled packages: ${bundled}`);
    report[`bundled-${browser}`] = bundled;
    // The bundler's own helpers are in every output though no package of the graph contributes them.
    const worker = Buffer.from(built.candidate.get("background.js")).toString("utf8");
    const helpers =
      /Object\.getOwnPropertyNames/.test(worker) && /__esModule/.test(worker) && /Object\.getPrototypeOf/.test(worker);
    if (!helpers)
      failures.push(`${browser}: the Rolldown runtime helpers were not found where the notices say they are`);
    report[`injectedRuntime-${browser}`] = { present: helpers, components: INJECTED_RUNTIME };
  }
  // A failed campaign leaves no evidence file; a successful one leaves only the pending record.
  const result = await concludeCampaign(join(root, ".output"), report, failures);
  console.log(JSON.stringify(report, null, 1));
  if (!result.ok) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
}

if (isMain(import.meta.url)) await main();
