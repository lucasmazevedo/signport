// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
// Derived from apps/extension/scripts/lockfile.mjs (GPL-3.0-or-later, unchanged there). Every commit that ever touched the
// original has the same single author, who holds the copyright; no third-party code or outside contribution is in it.
// The copyright holder licenses this derived copy under the Hub's licence (maintainer decision, Prompt 40.3, 19/12/2026).
// Strict reader for the pnpm lockfile, without a YAML dependency (plan P3 §11).
//
// It accepts only the subset of YAML that pnpm 12 writes for lockfileVersion 9.0: block mappings with
// even indentation (every level is exactly two spaces deeper), `key: scalar`, `key: {flow}`, `key: [flow]` and `- scalar` lists. Every line must be
// consumed. Comments, tabs, CRLF, anchors, multi-line scalars, unknown section headers, unknown package
// or snapshot fields, duplicate keys and unresolved references stop the run with an error. Nothing is
// skipped: the previous reader let a column-zero comment open an ignored "section".
//
// What this establishes: every package record and dependency snapshot in both documents is read and
// cross-checked inside the lockfile. It does not read package contents or registry metadata.

const SCALAR = String.raw`(?:'[^']*'|[^\s'"#{}\[\],][^\n]*)`;
const KEY = String.raw`(?:'[^']+'|[^\s'"#:{}\[\],-][^\s:]*|-[^\s:][^\s:]*)`;
const LINE = new RegExp(String.raw`^( *)(?:- (${SCALAR})|(${KEY}):(?: (${SCALAR}|\{[^\n]*\}|\[[^\n]*\]))?)$`);
// Any resolution other than a registry integrity, and any rewrite of the graph.
const FOREIGN =
  /resolution: \{(?!integrity: sha512-[A-Za-z0-9+/=]+\}$)|git\+|^\s*(patchedDependencies|overrides|catalogs|pnpmfileChecksum|ignoredOptionalDependencies):/;

// A package key is `name@x.y.z[-pre][+build]`: registry-style ASCII names only (no other characters, so no
// look-alike names and no second `@` that would make the identity ambiguous), anchored at both ends.
const PACKAGE_KEY = /^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const INTEGRITY = /^sha512-[A-Za-z0-9+/]{86}==$/;

const TOP_LEVEL = ["lockfileVersion", "settings", "importers", "packages", "snapshots"];
const PACKAGE_FIELDS = new Set([
  "resolution",
  "engines",
  "cpu",
  "os",
  "libc",
  "hasBin",
  "peerDependencies",
  "peerDependenciesMeta",
  // Hub only: the WebAssembly build of Tailwind's engine bundles its runtime. The gate lists every package with it.
  "bundledDependencies",
]);
const SNAPSHOT_FIELDS = new Set(["dependencies", "optionalDependencies", "optional", "transitivePeerDependencies"]);
const IMPORTER_SECTIONS = new Set([
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "configDependencies",
  "packageManagerDependencies",
]);

function unquote(value) {
  return value.startsWith("'") ? value.slice(1, -1).replaceAll("''", "'") : value;
}

/** Block structure of one document as nested Maps. Leaves are strings, arrays (lists) or flow strings. */
function readTree(document, label) {
  const root = new Map();
  const stack = [{ indent: -2, node: root }];
  document.split("\n").forEach((raw, number) => {
    const where = `${label} line ${number + 1}`;
    if (raw.trim() === "") return;
    if (/[\t\r]/.test(raw)) throw new Error(`lockfile: ${where}: tab or carriage return`);
    const match = LINE.exec(raw);
    if (!match) throw new Error(`lockfile: ${where}: unsupported line: ${raw.trim().slice(0, 60)}`);
    const indent = match[1].length;
    while (stack.length > 1 && indent <= stack.at(-1).indent) stack.pop();
    const parent = stack.at(-1);
    if (indent !== parent.indent + 2) throw new Error(`lockfile: ${where}: unexpected indentation`);
    if (match[2] !== undefined) {
      if (!Array.isArray(parent.node)) {
        if (parent.node.size !== 0 || parent.holder === undefined) {
          throw new Error(`lockfile: ${where}: list item outside a list`);
        }
        const list = [];
        parent.holder.map.set(parent.holder.key, list);
        parent.node = list;
      }
      parent.node.push(unquote(match[2]));
      return;
    }
    if (Array.isArray(parent.node)) throw new Error(`lockfile: ${where}: key inside a list`);
    const key = unquote(match[3]);
    if (parent.node.has(key)) throw new Error(`lockfile: ${where}: duplicate key ${key}`);
    if (match[4] === undefined) {
      const child = new Map();
      parent.node.set(key, child);
      stack.push({ indent, node: child, holder: { map: parent.node, key } });
    } else {
      parent.node.set(key, match[4].startsWith("{") || match[4].startsWith("[") ? match[4] : unquote(match[4]));
    }
  });
  return root;
}

/** `{a: b, c: d}` as written by pnpm for the fields read here. */
function flowMap(value, where) {
  if (value === "{}") return {};
  const match = /^\{(.*)\}$/.exec(typeof value === "string" ? value : "");
  if (!match) throw new Error(`lockfile: ${where}: expected a flow mapping`);
  const entries = {};
  for (const part of match[1].split(", ")) {
    const pair = /^([A-Za-z]+): (.+)$/.exec(part);
    if (!pair || pair[1] in entries) throw new Error(`lockfile: ${where}: unreadable flow mapping`);
    entries[pair[1]] = unquote(pair[2]);
  }
  return entries;
}

function flowList(value, where) {
  const match = /^\[(.*)\]$/.exec(typeof value === "string" ? value : "");
  if (!match) throw new Error(`lockfile: ${where}: expected a flow list`);
  return match[1] === "" ? [] : match[1].split(", ").map(unquote);
}

/** Version of a dependency reference without its peer-set suffix. Anything but a plain version is refused. */
function baseVersion(reference, where) {
  const base = reference.replace(/\(.*$/, "");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(base)) {
    throw new Error(`lockfile: ${where}: dependency reference is not a registry version: ${reference}`);
  }
  return base;
}

export function splitKey(key) {
  const at = key.lastIndexOf("@");
  return { name: key.slice(0, at), version: key.slice(at + 1) };
}

function section(tree, name, where) {
  const value = tree.get(name);
  if (!(value instanceof Map)) throw new Error(`lockfile: ${where}: missing or unreadable section ${name}`);
  return value;
}

function readDocument(text, index) {
  const label = `document ${index + 1}`;
  const tree = readTree(text, label);
  const keys = [...tree.keys()];
  for (const key of keys) {
    if (!TOP_LEVEL.includes(key)) throw new Error(`lockfile: ${label}: unexpected top-level key ${key}`);
  }
  // pnpm writes the sections in a fixed order; a different order is an unexpected shape.
  if (keys.join() !== TOP_LEVEL.filter((key) => keys.includes(key)).join()) {
    throw new Error(`lockfile: ${label}: sections out of order`);
  }
  if (tree.get("lockfileVersion") !== "9.0") throw new Error(`lockfile: ${label}: lockfileVersion is not 9.0`);

  const packages = new Map();
  for (const [key, fields] of section(tree, "packages", label)) {
    const where = `${label} package ${key}`;
    if (!(fields instanceof Map)) throw new Error(`lockfile: ${where}: not a mapping`);
    if (!PACKAGE_KEY.test(key)) throw new Error(`lockfile: ${where}: unreadable key`);
    for (const field of fields.keys()) {
      if (!PACKAGE_FIELDS.has(field)) throw new Error(`lockfile: ${where}: unknown field ${field}`);
    }
    const resolution = flowMap(fields.get("resolution"), where);
    if (Object.keys(resolution).join() !== "integrity" || !INTEGRITY.test(resolution.integrity)) {
      throw new Error(`lockfile: ${where}: resolution is not a registry integrity`);
    }
    const platform = (field) => (fields.has(field) ? flowList(fields.get(field), where).join(", ") : null);
    packages.set(key, {
      key,
      integrity: resolution.integrity,
      os: platform("os"),
      cpu: platform("cpu"),
      libc: platform("libc"),
      bundled: fields.has("bundledDependencies") ? [...fields.get("bundledDependencies")] : [],
    });
  }
  if (packages.size === 0) throw new Error(`lockfile: ${label}: no packages`);

  const snapshots = new Map();
  for (const [key, fields] of section(tree, "snapshots", label)) {
    const where = `${label} snapshot ${key}`;
    const base = key.replace(/\(.*$/, "");
    if (!packages.has(base)) throw new Error(`lockfile: ${where}: snapshot without package`);
    if (fields !== "{}" && !(fields instanceof Map)) throw new Error(`lockfile: ${where}: unreadable snapshot`);
    const dependencies = [];
    if (fields instanceof Map) {
      for (const [field, value] of fields) {
        if (!SNAPSHOT_FIELDS.has(field)) throw new Error(`lockfile: ${where}: unknown field ${field}`);
        if (field === "optional" && value !== "true") throw new Error(`lockfile: ${where}: optional is not true`);
        if (field === "dependencies" || field === "optionalDependencies") {
          if (!(value instanceof Map)) throw new Error(`lockfile: ${where}: ${field} is not a mapping`);
          for (const [name, reference] of value) {
            if (typeof reference !== "string") throw new Error(`lockfile: ${where}: unreadable dependency ${name}`);
            dependencies.push(`${name}@${baseVersion(reference, where)}`);
          }
        }
      }
    }
    snapshots.set(key, dependencies);
  }
  // Every package has a snapshot and every referenced dependency is a package of this document.
  const snapshotBases = new Set([...snapshots.keys()].map((key) => key.replace(/\(.*$/, "")));
  for (const key of packages.keys()) {
    if (!snapshotBases.has(key)) throw new Error(`lockfile: ${label}: package without snapshot: ${key}`);
  }
  for (const [key, dependencies] of snapshots) {
    for (const dependency of dependencies) {
      if (!packages.has(dependency)) throw new Error(`lockfile: ${label}: ${key} depends on unlocked ${dependency}`);
    }
  }

  const importers = new Map();
  for (const [importer, sections] of section(tree, "importers", label)) {
    const where = `${label} importer ${importer}`;
    if (!(sections instanceof Map)) throw new Error(`lockfile: ${where}: not a mapping`);
    const direct = new Map();
    for (const [name, entries] of sections) {
      if (!IMPORTER_SECTIONS.has(name)) throw new Error(`lockfile: ${where}: unknown section ${name}`);
      if (entries === "{}") continue;
      if (!(entries instanceof Map)) throw new Error(`lockfile: ${where}: ${name} is not a mapping`);
      for (const [dependency, fields] of entries) {
        if (!(fields instanceof Map)) throw new Error(`lockfile: ${where}: ${name} ${dependency} is not a mapping`);
        const extra = [...fields.keys()].filter((field) => field !== "specifier" && field !== "version");
        if (
          extra.length > 0 ||
          typeof fields.get("specifier") !== "string" ||
          typeof fields.get("version") !== "string"
        ) {
          throw new Error(`lockfile: ${where}: ${name} ${dependency}: unexpected shape`);
        }
        const resolved = `${dependency}@${baseVersion(fields.get("version"), where)}`;
        if (!packages.has(resolved))
          throw new Error(`lockfile: ${where}: ${dependency} resolves to unlocked ${resolved}`);
        direct.set(`${name}:${dependency}`, { specifier: fields.get("specifier"), resolved });
      }
    }
    importers.set(importer, direct);
  }
  if (importers.size === 0) throw new Error(`lockfile: ${label}: no importers`);
  return { packages, snapshots, importers };
}

export function parseLockfile(text) {
  if (typeof text !== "string" || !text.startsWith("---\n"))
    throw new Error("lockfile: must start with a document marker");
  if (!text.endsWith("\n") || text.endsWith("\n\n")) throw new Error("lockfile: must end with exactly one newline");
  const documents = [[]];
  for (const line of text.slice(4, -1).split("\n")) {
    if (line === "---") documents.push([]);
    else if (/^(?:---|\.\.\.)/.test(line))
      throw new Error(`lockfile: malformed document boundary: ${line.slice(0, 20)}`);
    else documents.at(-1).push(line);
  }
  const bodies = documents.map((document) => document.join("\n"));
  bodies.forEach((body, index) => {
    if (body.trim() === "") throw new Error(`lockfile: document ${index + 1} is empty`);
    for (const line of body.split("\n")) {
      if (FOREIGN.test(line)) throw new Error(`lockfile: unexpected source or rewrite: ${line.trim()}`);
    }
  });
  return bodies.map(readDocument);
}
