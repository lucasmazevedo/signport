// SPDX-License-Identifier: GPL-3.0-or-later
// Dependency and licence inventory (plan P3 §11).
//
//   node scripts/dependencies.mjs check            offline CONSISTENCY check: the lockfile, the recorded inventory,
//                                                  package.json, the workspace policy and the approved graph agree.
//                                                  It does not contact the registry and does not verify any
//                                                  signature or attestation: those are recorded evidence.
//   node scripts/dependencies.mjs write            network: rebuild dependencies.json from the npm registry,
//                                                  verifying each integrity and registry signature
import { createHash, createPublicKey, createVerify } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { parseLockfile, splitKey } from "./lockfile.mjs";

const root = new URL("..", import.meta.url);
const REGISTRY = "https://registry.npmjs.org";
/** Declared licences seen in this graph and accepted for it. A new expression fails the check. */
export const LICENCES = new Set([
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "MIT",
  "MIT OR Apache-2.0",
  "MPL-2.0",
]);

/** Packages that declare lifecycle scripts, none of which runs here. A new one, or a new version, fails. */
export const NEVER_RUN = new Set([
  // Self-management entry of the pnpm document; the pinned pnpm is already the one running.
  "pnpm@12.4.2",
  // macOS file watcher shipped with a prebuilt binary; denied in pnpm-workspace.yaml.
  "fsevents@2.3.3",
]);

/** `allowBuilds` of pnpm-workspace.yaml. Any other key, or a form not read here, is a failure. */
export function readWorkspacePolicy(text) {
  const failures = [];
  const allowBuilds = new Map();
  let section = null;
  for (const raw of text.split("\n")) {
    if (raw.trim() === "" || raw.startsWith("#")) continue;
    if (/^\S/.test(raw)) {
      const key = /^([A-Za-z]+):$/.exec(raw)?.[1];
      section = key ?? null;
      if (key !== "allowBuilds") failures.push(`pnpm-workspace.yaml: unapproved setting: ${raw.trim()}`);
      continue;
    }
    const entry = /^ {2}'?([^':\s]+)'?: (true|false)$/.exec(raw);
    if (section === "allowBuilds" && entry) allowBuilds.set(entry[1], entry[2] === "true");
    else failures.push(`pnpm-workspace.yaml: unreadable line: ${raw.trim()}`);
  }
  return { allowBuilds, failures };
}

/**
 * Checks the lockfile, the inventory, the manifest and the workspace policy against the approved policy.
 * From the lockfile alone: structure, sources, integrity values, platform fields, direct dependencies,
 * the importer set. From the inventory only as RECORDED data (nothing is re-read from the registry here):
 * licences, lifecycle scripts, bundledDependencies and the signature state. Absence in that recorded data is
 * a recorded observation, not proof that the feature is absent from a package.
 */
export function check(lockText, inventory, manifest, workspaceText = "", approval = null) {
  const documents = parseLockfile(lockText);
  const failures = [];
  if (documents.length !== 2) failures.push(`lockfile has ${documents.length} documents, expected 2`);
  if (documents.length !== inventory.documents.length) {
    failures.push(`lockfile has ${documents.length} documents, inventory ${inventory.documents.length}`);
  }
  const policy = readWorkspacePolicy(workspaceText);
  failures.push(...policy.failures);
  for (const name of NEVER_RUN) {
    if (name.startsWith("pnpm@")) continue;
    if (policy.allowBuilds.get(splitKey(name).name) !== false)
      failures.push(`${name}: build not denied in allowBuilds`);
  }
  for (const [name, allowed] of policy.allowBuilds) {
    if (allowed) failures.push(`allowBuilds permits ${name}`);
    if (![...NEVER_RUN].some((key) => splitKey(key).name === name))
      failures.push(`allowBuilds lists unapproved ${name}`);
  }
  documents.forEach((document, index) => {
    const rows = inventory.documents[index] ?? [];
    if (rows.length !== document.packages.size) {
      failures.push(`document ${index + 1}: ${document.packages.size} packages, ${rows.length} rows`);
    }
    const byKey = new Map();
    for (const row of rows) {
      const key = `${row.name}@${row.version}`;
      if (byKey.has(key)) failures.push(`${key}: duplicate inventory row`);
      byKey.set(key, row);
      if (!document.packages.has(key)) failures.push(`${key}: inventory row without a lockfile package`);
    }
    for (const [key, entry] of document.packages) {
      const row = byKey.get(key);
      if (!row) failures.push(`${key}: not in the inventory`);
      else if (row.integrity !== entry.integrity) failures.push(`${key}: integrity differs`);
      else if ((row.os ?? null) !== entry.os || (row.cpu ?? null) !== entry.cpu) {
        failures.push(`${key}: platform fields differ from the lockfile`);
      } else if (!LICENCES.has(row.licence)) failures.push(`${key}: licence not accepted: ${row.licence}`);
      else if (row.signature !== "verified")
        failures.push(`${key}: recorded registry signature state ${row.signature}`);
      else if (!Array.isArray(row.bundled) || row.bundled.length > 0) {
        failures.push(`${key}: bundledDependencies recorded or unreadable`);
      } else if (!Array.isArray(row.lifecycle)) failures.push(`${key}: lifecycle record unreadable`);
      else if (row.lifecycle.length > 0 && !NEVER_RUN.has(key))
        failures.push(`${key}: lifecycle script ${row.lifecycle.join(",")}`);
    }
    // Direct dependencies of every importer: the set, not only the count, is the approved one.
    const importers = [...document.importers.keys()];
    if (importers.join() !== ".")
      failures.push(`document ${index + 1}: importers ${importers.join(",")}, expected "."`);
    for (const [direct] of document.importers.get(".") ?? []) {
      const section = direct.split(":")[0];
      const allowed = index === 0 ? "packageManagerDependencies" : "devDependencies";
      if (section !== allowed) failures.push(`document ${index + 1}: unapproved ${section} entry ${direct}`);
    }
  });
  // The project document: its direct dependencies equal package.json, exactly.
  const project = documents[1]?.importers.get(".") ?? new Map();
  for (const [name, version] of Object.entries(manifest.devDependencies)) {
    if (!/^\d+\.\d+\.\d+$/.test(version)) failures.push(`${name}: version is not exact`);
    const locked = project.get(`devDependencies:${name}`);
    if (!locked || locked.specifier !== version || locked.resolved !== `${name}@${version}`) {
      failures.push(`${name}@${version}: direct dependency not locked as specified`);
    }
  }
  const declared = new Set(Object.keys(manifest.devDependencies));
  for (const direct of project.keys()) {
    if (!declared.has(direct.split(":")[1])) failures.push(`${direct}: locked direct dependency not in package.json`);
  }
  const manager = documents[0]?.importers.get(".")?.get("packageManagerDependencies:pnpm");
  if (manifest.packageManager !== `pnpm@${manager?.resolved.split("@").at(-1)}`) {
    failures.push("packageManager in package.json differs from the pnpm document");
  }
  if (manifest.dependencies) failures.push("runtime dependencies are not expected");
  for (const key of [
    "overrides",
    "pnpm",
    "resolutions",
    "patchedDependencies",
    "bundledDependencies",
    "bundleDependencies",
  ]) {
    if (key in manifest) failures.push(`package.json: unapproved ${key}`);
  }
  if (approval) {
    const total = documents.reduce((sum, document) => sum + document.packages.size, 0);
    if (total !== approval.packages)
      failures.push(`graph has ${total} packages, the approved graph ${approval.packages}`);
    if (sha256(lockText) !== approval.lockfileSha256) failures.push("pnpm-lock.yaml differs from the approved graph");
    if (sha256(JSON.stringify(inventory)) !== approval.inventoryCanonicalSha256) {
      failures.push("dependencies.json differs from the approved graph");
    }
  }
  return failures;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

async function json(url) {
  const response = await fetch(url, { redirect: "error" });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
}

async function registryKeys() {
  const { keys } = await json(`${REGISTRY}/-/npm/v1/keys`);
  return new Map(
    keys.map((key) => [
      key.keyid,
      createPublicKey({ key: Buffer.from(key.key, "base64"), format: "der", type: "spki" }),
    ]),
  );
}

function signatureState(name, version, dist, keys) {
  if (!dist.signatures?.length) return "missing";
  const message = `${name}@${version}:${dist.integrity}`;
  const verified = dist.signatures.some((entry) => {
    const key = keys.get(entry.keyid);
    return key && createVerify("SHA256").update(message).verify(key, entry.sig, "base64");
  });
  return verified ? "verified" : "failed";
}

async function build(lockText) {
  const documents = parseLockfile(lockText);
  const keys = await registryKeys();
  const packuments = new Map();
  const packument = (name) => {
    if (!packuments.has(name)) packuments.set(name, json(`${REGISTRY}/${name.replace("/", "%2F")}`));
    return packuments.get(name);
  };
  const result = [];
  for (const document of documents) {
    const rows = [];
    for (const [key, entry] of document.packages) {
      const { name, version } = splitKey(key);
      const published = (await packument(name)).versions[version];
      if (!published) throw new Error(`${key}: not in the registry`);
      if (published.dist.integrity !== entry.integrity) throw new Error(`${key}: registry integrity differs`);
      const tarball = new URL(published.dist.tarball);
      if (tarball.origin !== REGISTRY) throw new Error(`${key}: tarball outside the registry`);
      const licence = typeof published.license === "string" ? published.license : (published.license?.type ?? "");
      rows.push({
        name,
        version,
        integrity: entry.integrity,
        licence: licence.replace(/^\((.*)\)$/, "$1"),
        signature: signatureState(name, version, published.dist, keys),
        attestation: Boolean(published.dist.attestations?.provenance),
        lifecycle: ["preinstall", "install", "postinstall"].filter((script) => published.scripts?.[script]),
        bundled: published.bundleDependencies ?? published.bundledDependencies ?? [],
        ...(entry.os ? { os: entry.os } : {}),
        ...(entry.cpu ? { cpu: entry.cpu } : {}),
      });
    }
    result.push(rows);
  }
  return { documents: result };
}

async function main(mode) {
  const lockText = await readFile(new URL("pnpm-lock.yaml", root), "utf8");
  const manifest = JSON.parse(await readFile(new URL("package.json", root), "utf8"));
  const path = new URL("dependencies.json", root);
  if (mode === "write") {
    await writeFile(path, `${JSON.stringify(await build(lockText), null, 1)}\n`);
  }
  const inventory = JSON.parse(await readFile(path, "utf8"));
  const workspace = await readFile(new URL("pnpm-workspace.yaml", root), "utf8");
  const approval = JSON.parse(await readFile(new URL("graph-approval.json", root), "utf8"));
  const failures = check(lockText, inventory, manifest, workspace, approval);
  const rows = inventory.documents.flat();
  const licences = {};
  for (const row of rows) licences[row.licence] = (licences[row.licence] ?? 0) + 1;
  console.log(
    JSON.stringify({
      // A consistency check only. Registry signatures and attestations are RECORDED evidence from an earlier
      // online run; nothing was cryptographically reverified in this run.
      mode: "offline consistency of recorded evidence",
      cryptographicReverification: false,
      documents: inventory.documents.map((document) => document.length),
      lockfileSha256: sha256(lockText),
      inventorySha256: sha256(JSON.stringify(inventory)),
      signaturesRecordedAsVerified: rows.filter((row) => row.signature === "verified").length,
      attestationsRecorded: rows.filter((row) => row.attestation).length,
      withLifecycleScripts: rows.filter((row) => row.lifecycle.length > 0).map((row) => row.name),
      withBundled: rows.filter((row) => row.bundled.length > 0 || row.bundled === true).map((row) => row.name),
      licences,
    }),
  );
  console.log(
    "Recorded evidence checked for consistency; publisher signatures and attestations were not cryptographically reverified during this run.",
  );
  if (failures.length > 0) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const mode = process.argv[2];
  if (mode !== "check" && mode !== "write") {
    console.error("usage: dependencies.mjs check|write");
    process.exit(64);
  }
  await main(mode);
}
