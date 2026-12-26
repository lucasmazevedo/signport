// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The PDF viewer's worker and data files are served by this origin under /build/pdfjs/<version>/, with their own names
// (the engine looks them up by name). Only what the viewer needs is copied: no WebAssembly and no scripting sandbox.
export function pdfjsAssets() {
  const root = fileURLToPath(new URL("../node_modules/pdfjs-dist/", import.meta.url));
  let outDir = fileURLToPath(new URL("../public/build/", import.meta.url));
  const copy = async () => {
    const { version } = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
    // The version names a folder that is removed and written: only the form the Hub serves, never a path.
    if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("unexpected pdfjs-dist version");
    const target = join(outDir, "pdfjs", version);
    await rm(target, { recursive: true, force: true });
    await mkdir(target, { recursive: true });
    // Served as .js: web servers know that type, not .mjs, and a module worker needs a JavaScript media type.
    await cp(join(root, "build/pdf.worker.min.mjs"), join(target, "pdf.worker.min.js"));
    for (const dir of ["cmaps", "standard_fonts", "iccs"]) await cp(join(root, dir), join(target, dir), { recursive: true });
    // The two no-WebAssembly fallbacks and the licence notices of what they contain (not the .wasm files).
    await mkdir(join(target, "wasm"), { recursive: true });
    for (const file of ["jbig2_nowasm_fallback.js", "openjpeg_nowasm_fallback.js"]) {
      await cp(join(root, "wasm", file), join(target, "wasm", file));
    }
    for (const file of ["LICENSE_JBIG2", "LICENSE_OPENJPEG", "LICENSE_PDFJS_JBIG2", "LICENSE_PDFJS_OPENJPEG"]) {
      await cp(join(root, "wasm", file), join(target, "wasm", file));
    }
  };
  // One copy at a time: a rebuild of the watcher must not remove the folder while the previous copy still writes to it.
  let running = Promise.resolve();
  const copyInTurn = () => {
    running = running.catch(() => {}).then(copy);
    return running;
  };
  return {
    name: "signport-pdfjs-assets",
    // The build's own output directory; the development server uses the default one, where the Hub looks.
    configResolved(config) {
      if (config.command === "build") outDir = resolve(config.root, config.build.outDir);
    },
    configureServer: copyInTurn,
    // Part of the build itself (awaited before the next rebuild can empty the output folder), unlike closeBundle.
    writeBundle: copyInTurn,
  };
}

