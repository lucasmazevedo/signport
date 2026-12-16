// SPDX-License-Identifier: GPL-3.0-or-later
// File inventories of an artifact, over the exact BYTES of each file (review B-09). Nothing here decodes text.
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";

export const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Every regular file below `directory`, as path to bytes, sorted by path. Anything else is an error. */
export async function readFiles(directory) {
  const files = new Map();
  for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error(`${entry.name}: not a regular file`);
    const path = join(entry.parentPath, entry.name);
    files.set(relative(directory, path).split(sep).join("/"), await readFile(path));
  }
  return new Map([...files].sort(([a], [b]) => (a < b ? -1 : 1)));
}

/** `{path: {bytes, sha256}}` in path order. Accepts Buffers; a string is taken as its UTF-8 bytes. */
export function inventory(files) {
  return Object.fromEntries(
    [...files].map(([path, content]) => {
      const bytes = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
      return [path, { bytes: bytes.length, sha256: sha256(bytes) }];
    }),
  );
}

/** One digest over the sorted inventory: `sha256  bytes  path` per line. */
export function inventoryDigest(entries) {
  return sha256(
    Object.entries(entries)
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([path, { bytes, sha256: hash }]) => `${hash}  ${bytes}  ${path}\n`)
      .join(""),
  );
}
