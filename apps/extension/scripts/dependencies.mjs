// SPDX-License-Identifier: GPL-3.0-or-later
// Dependency and licence inventory (plan P3 §11).
//
//   node scripts/dependencies.mjs check            offline: the lockfile equals dependencies.json
//   node scripts/dependencies.mjs write            network: rebuild dependencies.json from the npm registry,
//                                                  verifying each integrity and registry signature
import { createPublicKey, createVerify } from "node:crypto";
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

export function check(lockText, inventory, manifest) {
  const documents = parseLockfile(lockText);
  const failures = [];
  if (documents.length !== inventory.documents.length) {
    failures.push(`lockfile has ${documents.length} documents, inventory ${inventory.documents.length}`);
  }
  documents.forEach((document, index) => {
    const rows = inventory.documents[index] ?? [];
    if (rows.length !== document.packages.size) {
      failures.push(`document ${index + 1}: ${document.packages.size} packages, ${rows.length} rows`);
    }
    const byKey = new Map(rows.map((row) => [`${row.name}@${row.version}`, row]));
    for (const [key, entry] of document.packages) {
      const row = byKey.get(key);
      if (!row) failures.push(`${key}: not in the inventory`);
      else if (row.integrity !== entry.integrity) failures.push(`${key}: integrity differs`);
      else if (!LICENCES.has(row.licence)) failures.push(`${key}: licence not accepted: ${row.licence}`);
      else if (row.signature !== "verified") failures.push(`${key}: registry signature ${row.signature}`);
      else if (row.lifecycle.length > 0 && !NEVER_RUN.has(key))
        failures.push(`${key}: lifecycle script ${row.lifecycle.join(",")}`);
    }
  });
  const keys = new Set(documents.flatMap((document) => [...document.packages.keys()]));
  for (const [name, version] of Object.entries(manifest.devDependencies)) {
    if (!/^\d+\.\d+\.\d+$/.test(version)) failures.push(`${name}: version is not exact`);
    if (!keys.has(`${name}@${version}`)) failures.push(`${name}@${version}: direct dependency not locked`);
  }
  if (manifest.dependencies) failures.push("runtime dependencies are not expected");
  return failures;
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
  const failures = check(lockText, inventory, manifest);
  const rows = inventory.documents.flat();
  const licences = {};
  for (const row of rows) licences[row.licence] = (licences[row.licence] ?? 0) + 1;
  console.log(
    JSON.stringify({
      documents: inventory.documents.map((document) => document.length),
      signaturesVerified: rows.filter((row) => row.signature === "verified").length,
      withAttestation: rows.filter((row) => row.attestation).length,
      withLifecycleScripts: rows.filter((row) => row.lifecycle.length > 0).map((row) => row.name),
      withBundled: rows.filter((row) => row.bundled.length > 0 || row.bundled === true).map((row) => row.name),
      licences,
    }),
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
