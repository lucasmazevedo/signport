// SPDX-License-Identifier: GPL-3.0-or-later
// The golden answers of the Desktop host (apps/desktop/tests/golden), read as the host's tests reproduce them.
// Test only: it reads two files and nothing else.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const directory = join(dirname(fileURLToPath(import.meta.url)), "../../../desktop/tests/golden");

/** The lines of one golden file: `{ name, response }` each. */
export function goldenLines(file) {
  return readFileSync(join(directory, file), "utf8")
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
}
