// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
// Checks of the generated web build (public/build), not of the source configuration, plus negative controls: each
// material check must refuse a copy of the real build that violates it.
//
//   node tools/check-web-artifacts.mjs [build directory]   (default public/build)
import { cp, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL("../", import.meta.url));

// URLs that appear in the output of React and SVG, none of which is fetched.
const ALLOWED_URLS = [
  /^http:\/\/www\.w3\.org\//,
  /^https:\/\/react\.dev\/errors\/?$/,
  /^https:\/\/tailwindcss\.com$/, // the licence banner comment of Tailwind CSS
  /^http:\/\/localhost$/, // React DOM compares against it to detect a development origin; it is not requested
  // pdf.js (the document viewer) carries XML namespace identifiers and the Apache licence header: names, never requested.
  /^http:\/\/(?:www\.apache\.org\/licenses\/LICENSE-2\.0|ns\.adobe\.com\/|www\.w3\.org\/|www\.xfa\.org\/schema\/|\$\{[a-z]\})/,
  /^https?:\/\/(?:example\.com|foo\.bar)$/, // pdf.js self-tests of its URL parser; never requested
];

// The viewer's own files (see vite.config.ts): the worker, the data files it reads by name, and nothing executable else.
const PDFJS_FILE = /^pdfjs\/[0-9.]+\/(?:pdf\.worker\.min\.js|wasm\/(?:(?:jbig2|openjpeg)_nowasm_fallback\.js|LICENSE_[A-Z_0-9]+)|(?:cmaps|standard_fonts|iccs)\/[A-Za-z0-9._-]+)$/;
const PDFJS_TEXT = /\.(?:mjs|js)$/;

/** Every file of the build, recursively, as paths relative to the directory. */
async function walk(dir, prefix = "") {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...(await walk(join(dir, entry.name), rel)));
    else out.push(rel);
  }
  return out;
}

/** Returns the list of violations; empty means the build passes. */
export async function check(dir) {
  const problems = [];
  let files;
  try {
    files = await walk(dir);
  } catch {
    return [`build directory not readable: ${dir}`];
  }
  if (!files.includes("manifest.json")) problems.push("manifest.json is missing");
  if (files.some((f) => f.endsWith(".map"))) problems.push("source maps are published");
  if (files.some((f) => f === "hot" || f.endsWith("/hot"))) problems.push("a Vite dev-server marker is present");
  const scripts = files.filter((f) => f.endsWith(".js") && !f.startsWith("pdfjs/"));
  const styles = files.filter((f) => f.endsWith(".css"));
  if (scripts.length === 0) problems.push("no JavaScript was built");
  if (styles.length === 0) problems.push("no CSS was built");
  for (const file of files) {
    const viewer = PDFJS_FILE.test(file);
    if (file.startsWith("pdfjs/") && !viewer) {
      problems.push(`unexpected file in the viewer assets: ${file}`);
      continue;
    }
    if (!viewer && !/\.(js|css|json)$/.test(file)) {
      problems.push(`unexpected file type in the build: ${file}`);
      continue;
    }
    // Binary data files (fonts, character maps, colour profiles) are not text: only their name is checked.
    if (viewer && !PDFJS_TEXT.test(file)) continue;
    const text = await readFile(join(dir, file), "utf8");
    for (const url of text.match(/(?:https?|wss?):\/\/[^\s"'`)\\<>]+/g) ?? []) {
      if (!ALLOWED_URLS.some((re) => re.test(url))) problems.push(`${file}: external URL ${url}`);
    }
    if (/\/\/#\s*sourceMappingURL=/.test(text)) problems.push(`${file}: sourceMappingURL comment`);
    if (/@vite\/client|__vite_ssr|import\.meta\.hot/.test(text)) problems.push(`${file}: development client code`);
    if (/\b(?:127\.0\.0\.1|localhost):\d+/.test(text)) problems.push(`${file}: loopback address with a port`);
    if (/\bnew Function\s*\(|\beval\s*\(/.test(text) && PDFJS_TEXT.test(file)) problems.push(`${file}: dynamic code evaluation`);
    if (file.endsWith(".js") && /\bBEGIN (?:RSA |EC )?PRIVATE KEY\b/.test(text)) problems.push(`${file}: key material`);
    if (file.endsWith(".css") && /@import\s+url\(\s*["']?https?:/.test(text)) problems.push(`${file}: remote CSS import`);
    // Also protocol-relative (//host), which a stylesheet resolves to a remote origin.
    if (file.endsWith(".css") && /(?:url\(|@import)\s*["']?(?:https?:)?\/\//.test(text)) problems.push(`${file}: remote CSS resource`);
  }
  // The manifest must point at files that exist.
  if (files.includes("manifest.json")) {
    const manifest = JSON.parse(await readFile(join(dir, "manifest.json"), "utf8"));
    for (const entry of Object.values(manifest)) {
      for (const key of ["file", ...(entry.css ?? []).map((_, i) => `css:${i}`)]) {
        const target = key === "file" ? entry.file : entry.css[Number(key.slice(4))];
        if (!files.includes(target)) problems.push(`manifest names a missing file: ${target}`);
      }
    }
  }
  return problems;
}

/** Each control copies the real build, breaks one property and expects `check` to refuse it. */
async function controls(dir) {
  const files = await walk(dir);
  const js = files.find((f) => f.endsWith(".js") && !f.startsWith("pdfjs/"));
  const css = files.find((f) => f.endsWith(".css"));
  const cases = [
    ["a source map", async (d) => writeFile(join(d, `${js}.map`), "{}")],
    ["an external script URL", async (d) => writeFile(join(d, js), `${await readFile(join(d, js), "utf8")}\nfetch("https://cdn.example.invalid/x.js");`)],
    ["a development client", async (d) => writeFile(join(d, js), `${await readFile(join(d, js), "utf8")}\nimport("/@vite/client");`)],
    ["dynamic evaluation", async (d) => writeFile(join(d, js), `${await readFile(join(d, js), "utf8")}\neval("1");`)],
    ["a remote stylesheet resource", async (d) => writeFile(join(d, css), `${await readFile(join(d, css), "utf8")}\n.x{background:url(https://cdn.example.invalid/a.png)}`)],
    ["a protocol-relative stylesheet resource", async (d) => writeFile(join(d, css), `${await readFile(join(d, css), "utf8")}\n.y{background:url(//cdn.example.invalid/a.png)}`)],
    ["a WebSocket URL", async (d) => writeFile(join(d, js), `${await readFile(join(d, js), "utf8")}\nnew WebSocket("wss://cdn.example.invalid/x");`)],
    ["a loopback address", async (d) => writeFile(join(d, js), `${await readFile(join(d, js), "utf8")}\n"http://127.0.0.1:5173";`)],
    ["a missing manifest", async (d) => rm(join(d, "manifest.json"))],
    ["a manifest naming a missing file", async (d) => writeFile(join(d, "manifest.json"), JSON.stringify({ x: { file: "assets/gone.js" } }))],
    ["an unexpected file type", async (d) => writeFile(join(d, "assets", "x.html"), "<script>1</script>")],
    ["an unlisted file among the viewer assets", async (d) => writeFile(join(d, files.find((f) => f.startsWith("pdfjs/")) ? `${files.find((f) => f.startsWith("pdfjs/")).split("/").slice(0, 2).join("/")}/extra.mjs` : "pdfjs/x/extra.mjs"), "1")],
    ["a WebAssembly file among the viewer assets", async (d) => writeFile(join(d, files.find((f) => f.startsWith("pdfjs/")).split("/").slice(0, 2).join("/"), "wasm", "x.wasm"), "\0asm")],
    ["dynamic evaluation in the viewer worker", async (d) => { const w = files.find((f) => f.endsWith("pdf.worker.min.js")); await writeFile(join(d, w), `${await readFile(join(d, w), "utf8")}\neval("1");`); }],
    ["a dev-server marker", async (d) => writeFile(join(d, "hot"), "http://127.0.0.1:5173")],
  ];
  const failures = [];
  for (const [name, mutate] of cases) {
    const tmp = await mkdtemp(join(tmpdir(), "signport-web-control-"));
    try {
      const copy = join(tmp, "build");
      await cp(dir, copy, { recursive: true });
      await mutate(copy);
      if ((await check(copy)).length === 0) failures.push(`negative control did not fail: ${name}`);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  }
  return { count: cases.length, failures };
}

async function main() {
  const dir = resolve(process.argv[2] ?? join(here, "public/build"));
  await stat(dir).catch(() => {
    console.error(`No build at ${dir}. Run the build first.`);
    process.exit(2);
  });
  const problems = await check(dir);
  if (problems.length > 0) {
    console.error(`Web build checks failed:\n${problems.map((p) => `  - ${p}`).join("\n")}`);
    process.exit(1);
  }
  const { count, failures } = await controls(dir);
  if (failures.length > 0) {
    console.error(`Negative controls failed:\n${failures.map((p) => `  - ${p}`).join("\n")}`);
    process.exit(1);
  }
  console.log(`Web build checks passed (${(await walk(dir)).length} files); ${count} negative controls refused as expected.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
