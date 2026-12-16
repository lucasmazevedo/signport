// SPDX-License-Identifier: GPL-3.0-or-later
// Where a browser run may write its result (plan P3, B-3). The result is an UNTRUSTED claim made by the process that
// ran next to the browser; it must never land in the protected inputs (the repository tree with the built artifacts,
// the harness, the browser tree) and a symbolic link must not redirect it there. The decision uses resolved paths and
// refuses on any doubt. Only the legacy "browser not requested" run keeps the old location, because it writes the
// NOT RUN record that Quick CI asserts.
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import path from "node:path";

export const RESULT_DIR_VARIABLE = "SIGNPORT_BROWSER_RESULT_DIR";
export const RESULT_FILE = "browser-evidence.json";

export class ResultPathError extends Error {}

const inside = (child, parent) =>
  child === parent || child.startsWith(parent.endsWith(path.sep) ? parent : parent + path.sep);

/**
 * @param {{ env: Record<string,string|undefined>, protectedRoots: string[], legacyDirectory: string, fs?: object }} input
 * @returns {Promise<{ directory: string, legacy: boolean }>}
 */
export async function resolveResultDirectory({ env, protectedRoots, legacyDirectory, fs = { lstat, realpath } }) {
  const requested = env[RESULT_DIR_VARIABLE];
  const browserRequested = Boolean(env.SIGNPORT_BROWSER_PATH || env.SIGNPORT_BROWSER_DIR);
  if (requested === undefined || requested === "") {
    if (browserRequested) throw new ResultPathError(`${RESULT_DIR_VARIABLE} is required when a browser is requested`);
    return { directory: legacyDirectory, legacy: true };
  }
  if (!path.isAbsolute(requested) || requested.includes("\0") || path.normalize(requested) !== requested) {
    throw new ResultPathError("the result directory must be a normalized absolute path");
  }
  let link;
  try {
    link = await fs.lstat(requested);
  } catch {
    throw new ResultPathError("the result directory does not exist");
  }
  if (link.isSymbolicLink() || !link.isDirectory())
    throw new ResultPathError("the result directory is a link or not a directory");
  const resolved = await fs.realpath(requested);
  if (resolved !== requested) throw new ResultPathError("the result directory is not its own resolved path");
  for (const protectedRoot of protectedRoots) {
    if (!protectedRoot) continue;
    let target;
    try {
      target = await fs.realpath(protectedRoot);
    } catch {
      throw new ResultPathError("a protected root cannot be resolved");
    }
    // Neither inside a protected tree nor containing one: a parent of the artifacts is just as writable a route.
    if (inside(resolved, target) || inside(target, resolved)) {
      throw new ResultPathError("the result directory overlaps a protected input tree");
    }
  }
  return { directory: resolved, legacy: false };
}

/** Exclusive, no-follow creation: an existing file or link is a failure, never an overwrite. */
export async function writeResult(directory, text, legacy) {
  const target = path.join(directory, RESULT_FILE);
  const flags = legacy
    ? constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW
    : constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;
  const handle = await open(target, flags, 0o600);
  try {
    await handle.writeFile(text);
  } finally {
    await handle.close();
  }
  return target;
}
