// SPDX-License-Identifier: GPL-3.0-or-later
// Eight clean builds (plan P3 §7, D1): candidate and synthetic, Chrome and Edge, twice each. Each pair must
// be identical, and a synthetic artifact may differ from its candidate only by the native host name and what
// the build derives from it (chunk names). Prints the inventories and writes .output/evidence.json.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ARTIFACTS, BROWSERS, BUNDLED } from "./artifacts.mjs";
import { readArtifact } from "./check-artifacts.mjs";
import { generateValidators } from "./gen-validators.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

function build(artifact, browser, out, extra = {}) {
  const run = spawnSync(join(root, "node_modules/.bin/wxt"), ["build", "-b", browser, "--mv3"], {
    cwd: root,
    env: { ...process.env, SIGNPORT_ARTIFACT: artifact, SIGNPORT_OUT: out, SIGNPORT_SOURCEMAP: "0", ...extra },
    encoding: "utf8",
  });
  if (run.status !== 0) throw new Error(`build ${artifact} ${browser} failed:\n${run.stdout}\n${run.stderr}`);
}

const inventory = (files) => Object.fromEntries([...files].map(([path, text]) => [path, sha256(text)]));
const digest = (hashes) =>
  sha256(
    Object.entries(hashes)
      .map(([path, hash]) => `${hash}  ${path}\n`)
      .join(""),
  );

/** A synthetic file with the test host name and derived chunk names put back to the candidate's. */
function asCandidate(files) {
  const chunk = (name) => name.replace(/chunks\/popup-[\w-]{8}\.js/g, "chunks/popup-HASH.js");
  return new Map(
    [...files].map(([path, text]) => [chunk(path), chunk(text).replaceAll(ARTIFACTS.synthetic, ARTIFACTS.candidate)]),
  );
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
  return [...paths].filter((path) => left.get(path) !== right.get(path)).sort();
}

async function main() {
  await generateValidators();
  await rm(join(root, ".output"), { recursive: true, force: true });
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
        digest: digest(files),
        files,
        repeatIdentical: !changed.length,
      };
    }
    // Chunk names are normalized on both sides; after that only the host name may have differed.
    const remaining = differences(asCandidate(built.candidate), asCandidate(built.synthetic));
    if (remaining.length) failures.push(`${browser}: synthetic differs from candidate beyond the host: ${remaining}`);
    report[`equivalence-${browser}`] = {
      differingFiles: differences(built.candidate, built.synthetic),
      unexplained: remaining,
    };
    const bundled = await bundledPackages(browser);
    if (bundled.join() !== BUNDLED.join()) failures.push(`${browser}: unexpected bundled packages: ${bundled}`);
    report[`bundled-${browser}`] = bundled;
  }
  await writeFile(join(root, ".output/evidence.json"), `${JSON.stringify(report, null, 1)}\n`);
  console.log(JSON.stringify(report, null, 1));
  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();
