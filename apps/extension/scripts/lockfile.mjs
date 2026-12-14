// SPDX-License-Identifier: GPL-3.0-or-later
// Reads a pnpm lockfile without a YAML dependency. Every document and both `packages` and `snapshots` are
// read; anything outside the shape pnpm writes stops the run instead of being skipped (plan P3 §11).

const KEY = /^ {2}(?:'([^']+)'|([^\s'][^:]*)):(?: \{\})?$/;
// Any resolution other than a registry integrity, and any rewrite of the graph.
const FOREIGN = /resolution: \{(?!integrity: sha512-[^,}]+\}$)|git\+|^\s*(patchedDependencies|overrides):/;

export function parseLockfile(text) {
  const documents = text
    .split(/^---$/m)
    .map((part) => part.trim())
    .filter(Boolean);
  if (documents.length === 0) throw new Error("lockfile: no document");
  return documents.map((document, index) => {
    const packages = new Map();
    const snapshots = [];
    let section = "";
    let entry = null;
    for (const line of document.split("\n")) {
      if (FOREIGN.test(line)) throw new Error(`lockfile: unexpected source or rewrite: ${line.trim()}`);
      if (/^\S/.test(line)) {
        section = line.split(":")[0];
        entry = null;
        continue;
      }
      if (section !== "packages" && section !== "snapshots") continue;
      if (/^ {2}\S/.test(line)) {
        const match = KEY.exec(line);
        if (!match) throw new Error(`lockfile: unreadable entry: ${line.trim()}`);
        const key = match[1] ?? match[2];
        if (section === "snapshots") snapshots.push(key);
        else {
          if (packages.has(key)) throw new Error(`lockfile: duplicate package ${key}`);
          entry = { key, integrity: null, os: null, cpu: null };
          packages.set(key, entry);
        }
        continue;
      }
      if (section !== "packages" || !entry) continue;
      const integrity = /^ {4}resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)\}$/.exec(line);
      if (integrity) entry.integrity = integrity[1];
      const platform = /^ {4}(os|cpu): \[(.*)\]$/.exec(line);
      if (platform) entry[platform[1]] = platform[2];
    }
    for (const found of packages.values()) {
      if (!found.integrity) throw new Error(`lockfile: no integrity for ${found.key}`);
    }
    // A snapshot key is the package key, optionally followed by its peer set in parentheses.
    for (const key of snapshots) {
      const base = key.replace(/\(.*$/, "");
      if (!packages.has(base)) throw new Error(`lockfile: snapshot without package: ${key}`);
    }
    if (packages.size === 0) throw new Error(`lockfile: document ${index + 1} has no packages`);
    return { packages, snapshots };
  });
}

export function splitKey(key) {
  const at = key.lastIndexOf("@");
  return { name: key.slice(0, at), version: key.slice(at + 1) };
}
