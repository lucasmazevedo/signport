// SPDX-License-Identifier: GPL-3.0-or-later
// Whether a script was started as the program (not imported). Both paths are resolved first: the plain
// comparison `process.argv[1] === fileURLToPath(import.meta.url)` is false when the checkout is reached through a
// symbolic link (for example /var -> /private/var on macOS), and the gate then exits 0 without running anything.
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function isMain(metaUrl, argv1 = process.argv[1]) {
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}
