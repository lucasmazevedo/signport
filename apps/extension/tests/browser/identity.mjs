// SPDX-License-Identifier: GPL-3.0-or-later
// Identity of the browser a run may execute (plan P3, P3-Q10). Nothing here downloads or extracts anything and
// nothing here runs a browser. The policy it prepares, for a separately authorized acquisition:
//
//   1. the archive is hashed and compared with the approved SHA-256 BEFORE it is extracted;
//   2. the extracted tree is hashed file by file (size, SHA-256, executable bit) and the digest compared with
//      the approved tree digest BEFORE anything in it is executed: pinning only the main executable would
//      leave its libraries and resources replaceable;
//   3. only regular files are accepted in the tree; a symbolic link, device or other entry is a failure.
//
// An approved entry that is missing, partial or not a SHA-256 fails closed: there is no default and no
// placeholder that permits execution. A SHA-256 taken from a first download is identity pinning, not
// publisher authentication; this module cannot make it more.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { lstat, readdir, readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";

const SHA256 = /^[0-9a-f]{64}$/;
const FIELDS = ["platform", "version", "revision", "archiveSha256", "archiveBytes", "treeDigest", "executable"];

export async function loadApproved(file) {
  const parsed = JSON.parse(await readFile(file, "utf8"));
  if (!Array.isArray(parsed.approved)) throw new Error("approved-browser.json: no approved list");
  return parsed.approved;
}

/** The complete entry for this platform and pin, or a list of reasons it cannot be used. */
export function selectApproved(list, { platform, version, revision }) {
  const candidates = list.filter(
    (entry) => entry.platform === platform && entry.version === version && entry.revision === revision,
  );
  if (candidates.length === 0)
    return { failures: [`no approved browser identity for ${platform} ${version} (revision ${revision})`] };
  if (candidates.length > 1) return { failures: ["ambiguous approved browser identity"] };
  const [entry] = candidates;
  const failures = FIELDS.filter(
    (field) => entry[field] === undefined || entry[field] === null || entry[field] === "",
  ).map((field) => `approved identity lacks ${field}`);
  for (const field of ["archiveSha256", "treeDigest"]) {
    if (entry[field] !== undefined && !SHA256.test(entry[field])) failures.push(`approved ${field} is not a SHA-256`);
  }
  if (!Number.isSafeInteger(entry.archiveBytes) || entry.archiveBytes <= 0)
    failures.push("approved archiveBytes is not a size");
  if (
    typeof entry.executable === "string" &&
    (entry.executable.startsWith("/") || entry.executable.split("/").includes(".."))
  ) {
    failures.push("approved executable is not a path inside the tree");
  }
  return failures.length > 0 ? { failures } : { entry, failures: [] };
}

export function hashFile(path) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    let bytes = 0;
    createReadStream(path)
      .on("data", (chunk) => {
        hash.update(chunk);
        bytes += chunk.length;
      })
      .on("error", reject)
      .on("end", () => resolve({ sha256: hash.digest("hex"), bytes }));
  });
}

/** Archive digest and size against the approved entry. Run before extraction. */
export async function verifyArchive(path, entry, hash = hashFile) {
  const { sha256, bytes } = await hash(path);
  const failures = [];
  if (bytes !== entry.archiveBytes) failures.push(`archive is ${bytes} bytes, approved ${entry.archiveBytes}`);
  if (sha256 !== entry.archiveSha256) failures.push("archive SHA-256 differs from the approved digest");
  return { sha256, bytes, failures };
}

/** Every file of an extracted tree. A non-regular entry stops the run. The digest covers path, mode bit, size, hash. */
export async function hashTree(directory, hash = hashFile) {
  const files = {};
  for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
    const path = join(entry.parentPath, entry.name);
    const stat = await lstat(path);
    if (stat.isDirectory()) continue;
    if (!stat.isFile()) throw new Error(`${relative(directory, path)}: not a regular file`);
    const { sha256, bytes } = await hash(path);
    files[relative(directory, path).split(sep).join("/")] = { bytes, sha256, executable: (stat.mode & 0o111) !== 0 };
  }
  const lines = Object.keys(files)
    .sort()
    .map((path) => `${files[path].sha256}  ${files[path].bytes}  ${files[path].executable ? "x" : "-"}  ${path}\n`);
  return { files, digest: createHash("sha256").update(lines.join("")).digest("hex") };
}

/** The extracted tree and the executable inside it against the approved entry. Run before the first launch. */
export async function verifyTree(directory, executablePath, entry, tree = hashTree) {
  const failures = [];
  let result;
  try {
    result = await tree(directory);
  } catch (error) {
    return { failures: [`tree cannot be verified: ${error.message}`] };
  }
  if (result.digest !== entry.treeDigest) failures.push("extracted tree digest differs from the approved digest");
  const expected = join(directory, entry.executable);
  if (executablePath !== expected) failures.push("the executable is not the approved path inside the verified tree");
  if (!result.files[entry.executable]?.executable)
    failures.push("the approved executable is not an executable file of the tree");
  return { digest: result.digest, fileCount: Object.keys(result.files).length, failures };
}
