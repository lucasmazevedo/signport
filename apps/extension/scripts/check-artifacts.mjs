// SPDX-License-Identifier: GPL-3.0-or-later
// Checks of the generated output, not of the source configuration (plan P3 §10), and the negative controls:
// each material check must refuse a copy of the real artifact that violates it.
//
//   node scripts/check-artifacts.mjs [directory holding candidate/ and synthetic/]   (default .output)
import { readdir, readFile } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseAst } from "vite";
import { ARTIFACTS, BROWSERS } from "./artifacts.mjs";

const root = new URL("../", import.meta.url);

/** The whole manifest, the same for both browsers and both modes: anything more or less fails. */
export function expectedManifest(version) {
  return {
    manifest_version: 3,
    name: "SignPort",
    description: "SignPort browser extension (development build).",
    version,
    permissions: ["nativeMessaging"],
    minimum_chrome_version: "111",
    background: { service_worker: "background.js" },
    action: { default_title: "SignPort diagnostics", default_popup: "popup.html" },
  };
}

const ALLOWED_FILES = [/^manifest\.json$/, /^background\.js$/, /^popup\.html$/, /^chunks\/popup-[\w-]{8}\.js$/];
/** Ajv keeps, as data, the source text of its two runtime helpers. Nothing else may spell require(. */
const INERT_REQUIRE = /`require\("ajv\/dist\/runtime\/(?:ucs2length|equal)"\)\.default`/g;
const FORBIDDEN_NAMES = new Set([
  "eval",
  "Function",
  "require",
  "importScripts",
  "process",
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "onMessageExternal",
  "onConnectExternal",
  "onConnect",
]);

function walk(node, visit) {
  if (Array.isArray(node)) {
    for (const item of node) walk(item, visit);
  } else if (node && typeof node === "object") {
    if (typeof node.type === "string") visit(node);
    for (const value of Object.values(node)) walk(value, visit);
  }
}

function checkScript(path, text, failures) {
  if (text.replace(INERT_REQUIRE, "").includes("require(")) failures.push(`${path}: residual require(`);
  walk(parseAst(text), (node) => {
    // A forbidden name anywhere, as a reference, a member or a computed string key.
    if (node.type === "Identifier" && FORBIDDEN_NAMES.has(node.name)) failures.push(`${path}: uses ${node.name}`);
    if (node.type === "MemberExpression" && node.computed && FORBIDDEN_NAMES.has(node.property?.value)) {
      failures.push(`${path}: uses ${node.property.value}`);
    }
    if (node.type === "ImportExpression") failures.push(`${path}: dynamic import`);
    const source = /^(Import|Export)\w*Declaration$/.test(node.type) ? node.source?.value : undefined;
    if (source !== undefined && !/^\.{0,2}\//.test(source)) failures.push(`${path}: imports ${source}`);
    const called = node.type === "CallExpression" && /^set(Timeout|Interval)$/.test(node.callee?.name ?? "");
    if (called && typeof node.arguments[0]?.value === "string") failures.push(`${path}: timer evaluates a string`);
  });
}

function checkPage(path, text, failures) {
  for (const [, attributes, body] of text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const source = /\bsrc="([^"]*)"/.exec(attributes)?.[1];
    if (body.trim() || source === undefined) failures.push(`${path}: inline script`);
    else if (!/^\/(?!\/)/.test(source)) failures.push(`${path}: remote or relative script ${source}`);
  }
  if (/\son[a-z]+\s*=/i.test(text)) failures.push(`${path}: inline event handler`);
  if (/<(link|iframe|object|embed|base|form)\b/i.test(text)) failures.push(`${path}: unexpected element`);
  if (/(?:src|href)\s*=\s*["']?\s*(?:https?:)?\/\//i.test(text)) failures.push(`${path}: remote resource`);
}

/** `files` maps a relative path to its text. Returns every failure; an empty list is a pass. */
export function checkArtifact(files, { artifact, version }) {
  const failures = [];
  for (const path of files.keys()) {
    if (!ALLOWED_FILES.some((allowed) => allowed.test(path))) failures.push(`${path}: unexpected file`);
  }
  for (const required of ["manifest.json", "background.js", "popup.html"]) {
    if (!files.has(required)) failures.push(`${required}: missing`);
  }
  const manifest = JSON.parse(files.get("manifest.json") ?? "{}");
  const expected = expectedManifest(version);
  for (const key of new Set([...Object.keys(manifest), ...Object.keys(expected)])) {
    if (JSON.stringify(manifest[key]) !== JSON.stringify(expected[key])) {
      failures.push(`manifest.json: unexpected ${key}`);
    }
  }
  const hosts = new Set();
  for (const [path, text] of files) {
    for (const [name] of text.matchAll(/org\.signport\.[a-z]+/g)) hosts.add(name);
    if (path.endsWith(".js")) checkScript(path, text, failures);
    if (path.endsWith(".html")) checkPage(path, text, failures);
  }
  const host = ARTIFACTS[artifact];
  if (hosts.size !== 1 || !hosts.has(host)) failures.push(`native host: expected only ${host}, found ${[...hosts]}`);
  return [...new Set(failures)];
}

const manifestControl = (change) => (files) => {
  const manifest = JSON.parse(files.get("manifest.json"));
  change(manifest);
  files.set("manifest.json", JSON.stringify(manifest));
};
const append = (path, text) => (files) => files.set(path, `${files.get(path)}\n${text}`);
const key = (name, value) => manifestControl((manifest) => Object.assign(manifest, { [name]: value }));

/** [name, expected failure, change]. */
export const CONTROLS = [
  ["extra permission", /unexpected permissions/, key("permissions", ["nativeMessaging", "tabs"])],
  ["optional permission", /unexpected optional_permissions/, key("optional_permissions", ["tabs"])],
  ["host permission", /unexpected host_permissions/, key("host_permissions", ["https://*/*"])],
  ["optional host permission", /unexpected optional_host_perm/, key("optional_host_permissions", ["https://*/*"])],
  ["content script", /unexpected content_scripts/, key("content_scripts", [{ matches: ["<all_urls>"] }])],
  ["externally connectable", /unexpected externally_connectable/, key("externally_connectable", { matches: [] })],
  ["web-accessible resource", /unexpected web_accessible/, key("web_accessible_resources", [])],
  ["CSP", /unexpected content_security_policy/, key("content_security_policy", { extension_pages: "" })],
  ["sandbox", /unexpected sandbox/, key("sandbox", { pages: [] })],
  ["development key", /unexpected key/, key("key", "MIIB")],
  ["update url", /unexpected update_url/, key("update_url", "https://example.invalid/u")],
  ["unexpected file", /extra\.js: unexpected file/, (files) => files.set("extra.js", "1;")],
  ["remote script", /remote resource/, append("popup.html", '<script src="https://example.invalid/a.js"></script>')],
  ["inline script", /inline script/, append("popup.html", "<script>1</script>")],
  ["remote import", /imports https/, append("background.js", 'import "https://example.invalid/a.js";')],
  ["dynamic import", /dynamic import/, append("background.js", 'import("https://example.invalid/a.js");')],
  ["node built-in", /imports node:fs/, append("background.js", 'import "node:fs";')],
  ["residual require", /residual require/, append("background.js", 'require("fs");')],
  ["eval", /uses eval/, append("background.js", '(0, eval)("1");')],
  ["computed eval", /uses eval/, append("background.js", 'globalThis["eval"]("1");')],
  ["Function constructor", /uses Function/, append("background.js", 'new Function("return 1");')],
  ["string timer", /timer evaluates/, append("background.js", 'setTimeout("x()", 1);')],
  ["network", /uses fetch/, append("background.js", 'fetch("/a");')],
  ["external listener", /uses onMessageExternal/, append("background.js", "chrome.runtime.onMessageExternal;")],
  [
    "other host name",
    /native host: expected only/,
    append("background.js", 'const other = "org.signport.hardwareacceptance";'),
  ],
];

export async function readArtifact(directory) {
  const files = new Map();
  for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error(`${entry.name}: not a regular file`);
    const path = join(entry.parentPath, entry.name);
    files.set(relative(directory, path).split(sep).join("/"), await readFile(path, "utf8"));
  }
  return new Map([...files].sort(([a], [b]) => (a < b ? -1 : 1)));
}

export async function version() {
  return JSON.parse(await readFile(new URL("package.json", root), "utf8")).version;
}

async function main(base) {
  const expected = await version();
  let failed = false;
  for (const artifact of Object.keys(ARTIFACTS)) {
    for (const browser of BROWSERS) {
      const name = `${artifact}/${browser}-mv3`;
      const files = await readArtifact(join(base, name));
      const failures = checkArtifact(files, { artifact, version: expected });
      let rejected = 0;
      for (const [control, message, change] of CONTROLS) {
        const copy = new Map(files);
        change(copy);
        if (checkArtifact(copy, { artifact, version: expected }).some((failure) => message.test(failure))) rejected++;
        else failures.push(`negative control not rejected: ${control}`);
      }
      console.log(`${name}: ${files.size} files, ${rejected}/${CONTROLS.length} negative controls rejected`);
      for (const failure of failures) console.error(`  ${failure}`);
      failed ||= failures.length > 0;
    }
  }
  if (failed) process.exit(1);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await main(resolve(process.argv[2] ?? fileURLToPath(new URL(".output", root))));
}
