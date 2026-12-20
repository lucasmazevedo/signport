// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
// Dependency and licence inventory of the Hub web surfaces (ADR-0020, MD-04).
//
//   node tools/web-dependencies.mjs check   offline CONSISTENCY check: package.json, the pnpm lockfile, the workspace
//                                           policy, the recorded inventory and the graph record agree. It contacts
//                                           nothing and verifies no signature or attestation.
//   node tools/web-dependencies.mjs write   network: rebuild web-dependencies.json from the npm registry and refresh the
//                                           hashes in web-graph-approval.json. It never sets an approval.
//
// The check passes while the graph is PENDING maintainer approval, and says so; "approved" is a human decision recorded
// in web-graph-approval.json by the maintainer, never written by this script.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { parseLockfile, splitKey } from "./web-lockfile.mjs";

const root = new URL("../", import.meta.url);
const REGISTRY = "https://registry.npmjs.org";
const EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

/** Declared licences accepted for this graph (permissive, compatible with AGPL-3.0-or-later). A new one fails. */
export const LICENCES = new Set([
  "0BSD",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "MIT",
  "MIT-0",
  "MPL-2.0",
  "MIT OR Apache-2.0",
  "(MIT OR Apache-2.0)",
  "(MIT AND Zlib)",
  "MIT AND Zlib",
  "BlueOak-1.0.0",
  "CC0-1.0",
]);

/** Packages that declare lifecycle scripts. None runs here (pnpm-workspace.yaml denies every build). */
export const LIFECYCLE_KNOWN = new Set(["pnpm@12.4.2", "fsevents@2.3.3"]);

/** Packages that declare bundledDependencies: the WebAssembly build of the Tailwind engine, which no supported host installs. */
export const BUNDLED_KNOWN = new Set(["@tailwindcss/oxide-wasm32-wasi@4.3.5"]);

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

export function readWorkspacePolicy(text) {
  const failures = [];
  let section = null;
  const seen = new Set();
  for (const raw of text.split("\n")) {
    if (raw.trim() === "" || raw.startsWith("#")) continue;
    if (/^\S/.test(raw)) {
      section = /^([A-Za-z]+):$/.exec(raw)?.[1] ?? null;
      if (section !== "allowBuilds") failures.push(`pnpm-workspace.yaml: unapproved setting: ${raw.trim()}`);
    } else {
      const entry = /^ {2}'?([^':\s]+)'?: (true|false)$/.exec(raw);
      if (section === "allowBuilds" && entry) {
        if (entry[2] !== "false") failures.push(`pnpm-workspace.yaml: a build is allowed: ${entry[1]}`);
        if (seen.has(entry[1])) failures.push(`pnpm-workspace.yaml: duplicate entry: ${entry[1]}`);
        seen.add(entry[1]);
      } else failures.push(`pnpm-workspace.yaml: unreadable line: ${raw.trim()}`);
    }
  }
  return failures;
}

/** Everything that can be checked without the inventory. */
export function checkManifest(manifest, lockText, workspaceText) {
  const failures = readWorkspacePolicy(workspaceText);
  let documents;
  try {
    documents = parseLockfile(lockText);
  } catch (error) {
    return { failures: [...failures, error.message], documents: null };
  }
  if (documents.length !== 2) failures.push("lockfile: expected the pnpm document and the project document");
  for (const key of Object.keys(manifest)) {
    if (["overrides", "pnpm", "resolutions", "patchedDependencies"].includes(key)) failures.push(`package.json: ${key} is not allowed`);
  }
  if (manifest.private !== true) failures.push("package.json: must be private");
  const direct = { ...manifest.dependencies, ...manifest.devDependencies };
  for (const [name, version] of Object.entries(direct)) {
    if (!EXACT.test(version)) failures.push(`package.json: ${name} is not an exact version: ${version}`);
  }
  const project = documents[1];
  if (project) {
    const locked = project.importers.get(".");
    const lockedDirect = new Map();
    for (const [key, value] of locked ?? []) {
      if (key.startsWith("dependencies:") || key.startsWith("devDependencies:")) lockedDirect.set(key.split(":")[1], value);
    }
    for (const [name, version] of Object.entries(direct)) {
      const entry = lockedDirect.get(name);
      if (!entry || entry.specifier !== version || entry.resolved !== `${name}@${version}`) failures.push(`lockfile: ${name} does not resolve to exactly ${version}`);
    }
    for (const name of lockedDirect.keys()) if (!(name in direct)) failures.push(`lockfile: ${name} is locked but not in package.json`);
  }
  const pnpm = documents[0]?.importers.get(".");
  const pinned = [...(pnpm ?? [])].find(([key]) => key.endsWith(":pnpm"))?.[1]?.resolved;
  if (pinned === undefined || manifest.packageManager !== pinned) failures.push("package.json: packageManager differs from the lockfile's pnpm");
  return { failures, documents };
}

function rowsOf(documents) {
  return documents.map((doc) => [...doc.packages.values()].map((p) => ({ key: p.key, integrity: p.integrity, bundled: p.bundled })));
}

export function checkInventory(documents, inventory) {
  const failures = [];
  if (!inventory || !Array.isArray(inventory.documents) || inventory.documents.length !== documents.length) return ["web-dependencies.json: unreadable or of another shape"];
  documents.forEach((doc, index) => {
    const rows = inventory.documents[index];
    const byKey = new Map(rows.map((row) => [`${row.name}@${row.version}`, row]));
    if (byKey.size !== rows.length) failures.push(`web-dependencies.json: document ${index + 1}: duplicate rows`);
    for (const pkg of doc.packages.values()) {
      const row = byKey.get(pkg.key);
      if (!row) {
        failures.push(`web-dependencies.json: no row for ${pkg.key}`);
        continue;
      }
      if (row.integrity !== pkg.integrity) failures.push(`web-dependencies.json: ${pkg.key}: integrity differs from the lockfile`);
      if (!LICENCES.has(row.licence)) failures.push(`web-dependencies.json: ${pkg.key}: licence not accepted: ${row.licence}`);
      if (row.lifecycle.length > 0 && !LIFECYCLE_KNOWN.has(pkg.key)) failures.push(`web-dependencies.json: ${pkg.key}: unexpected lifecycle script ${row.lifecycle.join(",")}`);
      if (pkg.bundled.length > 0 && !BUNDLED_KNOWN.has(pkg.key)) failures.push(`lockfile: ${pkg.key}: unexpected bundledDependencies`);
      if (row.integrityAtRegistry !== true) failures.push(`web-dependencies.json: ${pkg.key}: integrity not matched at the registry when recorded`);
    }
    for (const row of rows) if (!doc.packages.has(`${row.name}@${row.version}`)) failures.push(`web-dependencies.json: row without a locked package: ${row.name}@${row.version}`);
  });
  return failures;
}

export function checkRecord(record, lockText, inventoryText) {
  const failures = [];
  const keys = ["status", "note", "packages", "lockfileSha256", "inventoryFileSha256"];
  if (!record || typeof record !== "object" || Object.keys(record).join() !== keys.join()) return ["web-graph-approval.json: unreadable or of another shape"];
  if (!["pending-maintainer-approval", "approved-by-maintainer"].includes(record.status)) failures.push("web-graph-approval.json: unknown status");
  if (record.lockfileSha256 !== sha256(lockText)) failures.push("web-graph-approval.json: the lockfile changed since the record; rerun `write` and submit the new hashes for review");
  if (record.inventoryFileSha256 !== sha256(inventoryText)) failures.push("web-graph-approval.json: the inventory changed since the record");
  const rows = JSON.parse(inventoryText).documents?.reduce((n, d) => n + d.length, 0);
  if (record.packages !== rows) failures.push("web-graph-approval.json: the package count differs from the inventory");
  return failures;
}

async function readText(name) {
  return readFile(new URL(name, root), "utf8");
}

async function check() {
  const [manifestText, lockText, workspaceText, inventoryText, recordText] = await Promise.all(
    ["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "web-dependencies.json", "web-graph-approval.json"].map(readText),
  );
  const { failures, documents } = checkManifest(JSON.parse(manifestText), lockText, workspaceText);
  const record = JSON.parse(recordText);
  if (documents) failures.push(...checkInventory(documents, JSON.parse(inventoryText)));
  failures.push(...checkRecord(record, lockText, inventoryText));
  if (failures.length > 0) {
    console.error(`Web dependency checks failed:\n${failures.map((f) => `  - ${f}`).join("\n")}`);
    process.exit(1);
  }
  const total = documents.reduce((n, d) => n + d.packages.size, 0);
  console.log(`Recorded evidence checked for consistency (${total} packages); registry signatures and attestations were not reverified during this run.`);
  console.log(
    record.status === "approved-by-maintainer"
      ? "Graph status: approved by the maintainer (as recorded in web-graph-approval.json)."
      : "Graph status: PENDING maintainer approval (MD-04). No human approval is recorded for this exact graph.",
  );
}

async function fetchMeta(name, version) {
  const url = `${REGISTRY}/${name.replace("/", "%2F")}/${version}`;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const response = await fetch(url, { headers: { accept: "application/json" } });
    if (response.ok) return response.json();
    await new Promise((resolve) => setTimeout(resolve, 500 * (attempt + 1)));
  }
  throw new Error(`registry: could not read ${name}@${version}`);
}

async function write() {
  const lockText = await readText("pnpm-lock.yaml");
  const documents = parseLockfile(lockText);
  const out = { documents: [] };
  for (const doc of documents) {
    const rows = [];
    const packages = [...doc.packages.values()];
    for (let i = 0; i < packages.length; i += 8) {
      await Promise.all(
        packages.slice(i, i + 8).map(async (pkg) => {
          const { name, version } = splitKey(pkg.key);
          const meta = await fetchMeta(name, version);
          const licence = typeof meta.license === "string" ? meta.license : (meta.license?.type ?? "UNKNOWN");
          const scripts = meta.scripts ?? {};
          rows.push({
            name,
            version,
            integrity: pkg.integrity,
            integrityAtRegistry: meta.dist?.integrity === pkg.integrity,
            licence,
            lifecycle: ["preinstall", "install", "postinstall"].filter((s) => s in scripts),
            bundled: pkg.bundled,
            os: pkg.os,
            cpu: pkg.cpu,
            signatureListed: Array.isArray(meta.dist?.signatures) && meta.dist.signatures.length > 0,
            attestationListed: meta.dist?.attestations !== undefined,
          });
        }),
      );
    }
    rows.sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`));
    out.documents.push(rows);
  }
  const inventoryText = `${JSON.stringify(out, null, 1)}\n`;
  await writeFile(new URL("web-dependencies.json", root), inventoryText);
  const total = out.documents.reduce((n, d) => n + d.length, 0);
  const record = {
    status: "pending-maintainer-approval",
    note: "Written by `write`. It records the hashes of the graph submitted for review (MD-04); it never grants approval. The maintainer changes `status` after reviewing this exact graph.",
    packages: total,
    lockfileSha256: sha256(lockText),
    inventoryFileSha256: sha256(inventoryText),
  };
  await writeFile(new URL("web-graph-approval.json", root), `${JSON.stringify(record, null, 1)}\n`);
  console.log(`Wrote ${total} rows; status ${record.status}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const command = process.argv[2];
  if (command === "check") await check();
  else if (command === "write") await write();
  else {
    console.error("usage: web-dependencies.mjs check|write");
    process.exit(2);
  }
}
