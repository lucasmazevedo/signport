// SPDX-License-Identifier: GPL-3.0-or-later
// Checks of the generated output, not of the source configuration (plan P3 §10), and the negative controls:
// each material check must refuse a copy of the real artifact that violates it.
//
//   node scripts/check-artifacts.mjs [directory holding candidate/ and synthetic/]   (default .output)
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseAst } from "vite";
import { ARTIFACTS, BROWSERS } from "./artifacts.mjs";
import { isMain } from "./entry.mjs";
import { readFiles } from "./inventory.mjs";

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

const NATIVE_CALLS = new Set(["connectNative", "sendNativeMessage"]);
const WINDOW_OBJECTS = new Set(["window", "self", "globalThis", "top", "parent", "opener"]);
const NETWORK_ELEMENTS = /^(img|script|iframe|link|object|embed|video|audio|source|track|image|frame)$/i;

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
  "WebAssembly",
  "Worker",
  "SharedWorker",
  // Network-capable APIs beyond fetch: the extension has no use for any of them. The default MV3 CSP does not
  // restrict connect-src or img-src, so this list, not the CSP, is what keeps them out.
  "sendBeacon",
  "EventSource",
  "WebTransport",
  "RTCPeerConnection",
  "Image",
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

/** The value of a node that is a string known at build time: a literal, a plain template, or a "+" of those. */
function staticString(node) {
  if (!node) return undefined;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0]?.value.cooked ?? "";
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = staticString(node.left);
    const right = staticString(node.right);
    return left !== undefined && right !== undefined ? left + right : undefined;
  }
  return undefined;
}

/** A first argument that is, or is built from, text: it would be compiled as code by the timer functions. */
function isTextual(node) {
  if (!node) return false;
  return (
    staticString(node) !== undefined ||
    node.type === "TemplateLiteral" ||
    (node.type === "BinaryExpression" && node.operator === "+" && (isTextual(node.left) || isTextual(node.right)))
  );
}

/** `setTimeout`, `globalThis.setTimeout`, `self["setTimeout"]`, `window[`set${"Timeout"}`]`: the called name when static. */
function calleeName(callee) {
  if (callee?.type === "Identifier") return callee.name;
  if (callee?.type === "MemberExpression") {
    return callee.computed ? staticString(callee.property) : callee.property?.name;
  }
  return undefined;
}

/**
 * Static checks of one script. They are a tripwire, not a proof: a name computed at run time, or code that is
 * obfuscated enough, is not recognized here. The barrier is the Manifest V3 extension-page CSP, which forbids
 * eval, remote code and inline script, together with the restricted manifest and the file allow-list.
 */
function checkScript(path, text, failures, host) {
  if (text.replace(INERT_REQUIRE, "").includes("require(")) failures.push(`${path}: residual require(`);
  const callees = new WeakSet();
  const hostConstants = []; // identifiers declared with exactly the approved host name
  const hostOptions = []; // `host: value` of an object expression
  walk(parseAst(text), (node) => {
    // A forbidden name anywhere, as a reference, a member, or a computed key known at build time.
    if (node.type === "Identifier" && FORBIDDEN_NAMES.has(node.name)) failures.push(`${path}: uses ${node.name}`);
    if (node.type === "MemberExpression" && node.computed) {
      const key = staticString(node.property);
      if (key !== undefined && FORBIDDEN_NAMES.has(key)) failures.push(`${path}: uses ${key}`);
    }
    if (node.type === "ImportExpression") failures.push(`${path}: dynamic import`);
    const source = /^(Import|Export)\w*Declaration$/.test(node.type) ? node.source?.value : undefined;
    // Relative ("./x", "../x") or root-absolute with a single slash. "//host/x" is protocol-relative: remote.
    if (source !== undefined && !/^(?:\.{1,2}\/|\/(?!\/))/.test(source)) failures.push(`${path}: imports ${source}`);
    if (node.type === "CallExpression" || node.type === "NewExpression") checkCall(path, node, failures, host, callees);
    // A native API read without being called directly (`const f = runtime.connectNative`) hides its argument.
    if (node.type === "MemberExpression" && !callees.has(node)) {
      const member = node.computed ? staticString(node.property) : node.property?.name;
      if (NATIVE_CALLS.has(member ?? "")) failures.push(`${path}: native API referenced without a direct call`);
    }
    // Navigation: assigning to the location moves the page or the worker to an arbitrary address.
    if (node.type === "AssignmentExpression") {
      const target = node.left;
      const base = target.type === "MemberExpression" ? target.object : target;
      const name = base.type === "Identifier" ? base.name : base.type === "MemberExpression" ? calleeName(base) : "";
      if (name === "location") failures.push(`${path}: assigns the location`);
    }
    // The host name: one constant of the approved name, handed on as the one `host` option.
    if (node.type === "VariableDeclarator" && node.id.type === "Identifier" && staticString(node.init) === host) {
      hostConstants.push(node.id.name);
    }
    // The transport configuration: the object that carries both the `api` and the `host` option.
    if (node.type === "ObjectExpression") {
      const keyOf = (property) =>
        property.type === "Property" && !property.computed ? (property.key?.name ?? property.key?.value) : undefined;
      if (node.properties.some((property) => keyOf(property) === "api")) {
        for (const property of node.properties) if (keyOf(property) === "host") hostOptions.push(property);
      }
    }
    // Any string that names a SignPort native host must be exactly the one this artifact is allowed.
    const literal =
      node.type === "Literal" ? node.value : node.type === "TemplateElement" ? node.value.cooked : undefined;
    if (typeof literal === "string" && literal.includes("org.signport.") && literal !== host) {
      failures.push(`native host: string "${literal.slice(0, 60)}" is not ${host}`);
    }
  });
  if (path === "background.js") {
    // The approved name enters the transport only as `{ api, host: <constant> }`, exactly once.
    const [option] = hostOptions.map((property) => property.value);
    if (
      hostConstants.length !== 1 ||
      hostOptions.length !== 1 ||
      option?.type !== "Identifier" ||
      option.name !== hostConstants[0]
    ) {
      failures.push(`native host: the host option must be the single constant ${host}`);
    }
  }
}

/** Calls and constructions: timers given text, the Function constructor, network elements, native API calls. */
function checkCall(path, node, failures, host, callees) {
  callees.add(node.callee);
  const name = calleeName(node.callee);
  const [first, second, third] = node.arguments;
  const isTimer = (candidate) => /^set(Timeout|Interval)$/.test(calleeName(candidate) ?? "");
  if (isTimer(node.callee) && isTextual(first)) failures.push(`${path}: timer evaluates a string`);
  // The same timers through call, apply or Reflect.apply.
  if (name === "call" && isTimer(node.callee.object) && isTextual(second)) {
    failures.push(`${path}: timer evaluates a string (call)`);
  }
  if (name === "apply" && node.callee.type === "MemberExpression") {
    const list = (array) => array?.type === "ArrayExpression" && isTextual(array.elements[0]);
    if (isTimer(node.callee.object) && list(second)) failures.push(`${path}: timer evaluates a string (apply)`);
    if (node.callee.object?.name === "Reflect" && isTimer(first) && list(third)) {
      failures.push(`${path}: timer evaluates a string (Reflect.apply)`);
    }
  }
  // `(function () {}).constructor("code")`, `x.constructor.constructor("code")`, `.constructor("code")`: Function.
  if (name === "constructor" && node.callee.type === "MemberExpression" && node.arguments.length > 0) {
    const object = node.callee.object;
    const viaFunction =
      object?.type === "FunctionExpression" ||
      object?.type === "ArrowFunctionExpression" ||
      (object?.type === "MemberExpression" && calleeName(object) === "constructor");
    if (viaFunction || isTextual(first)) failures.push(`${path}: Function constructor through constructor`);
  }
  // Network-capable elements and navigation.
  if (name === "createElement" && NETWORK_ELEMENTS.test(staticString(first) ?? "")) {
    failures.push(`${path}: creates a network-capable element`);
  }
  if (name === "open" && (node.callee.type === "Identifier" || WINDOW_OBJECTS.has(node.callee.object?.name))) {
    failures.push(`${path}: opens a window`);
  }
  // Every call of the native API names the approved host: a string literal must equal it, anything else must be
  // a plain identifier (a pass-through parameter or the host option), never a computed or missing value.
  if (NATIVE_CALLS.has(name ?? "")) {
    const given = staticString(first);
    if (given !== undefined) {
      if (given !== host) failures.push(`native host: ${name} is called with ${given.slice(0, 60)}, not ${host}`);
    } else if (first?.type !== "Identifier") {
      failures.push(`native host: ${name} is called with a computed or missing host`);
    }
  }
}

function checkPage(path, text, failures) {
  for (const [, attributes, body] of text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const source = /\bsrc="([^"]*)"/.exec(attributes)?.[1];
    if (body.trim() || source === undefined) failures.push(`${path}: inline script`);
    else if (!/^\/(?!\/)/.test(source)) failures.push(`${path}: remote or relative script ${source}`);
  }
  if (/\son[a-z]+\s*=/i.test(text)) failures.push(`${path}: inline event handler`);
  if (/<(link|iframe|object|embed|base|form|img|video|audio|source|track|svg|math)\b/i.test(text)) {
    failures.push(`${path}: unexpected element`);
  }
  // Only the two inert meta elements of the popup: the character set and the viewport.
  for (const [meta] of text.matchAll(/<meta\b[^>]*>/gi)) {
    if (!/^<meta (?:charset="utf-8"|name="viewport" content="[\w=,. -]*")\s*\/?>$/i.test(meta)) {
      failures.push(`${path}: meta http-equiv (refresh or policy) or unexpected meta`);
    }
  }
  if (/(?:src|href|action|formaction|poster|srcset|ping|data)\s*=\s*["']?\s*(?:https?:)?\/\//i.test(text)) {
    failures.push(`${path}: remote resource`);
  }
  if (/(?:src|href|action|formaction|poster|srcset|data)\s*=\s*["']?\s*(?:javascript|vbscript|data):/i.test(text)) {
    failures.push(`${path}: script or data URL`);
  }
  if (/url\(\s*["']?\s*(?:https?:)?\/\//i.test(text) || /@import\b/i.test(text)) failures.push(`${path}: remote style`);
}

const strict = new TextDecoder("utf-8", { fatal: true });
const textOf = (content) => (typeof content === "string" ? content : strict.decode(content));

/** `files` maps a relative path to its bytes (or text). Returns every failure; an empty list is a pass. */
export function checkArtifact(input, { artifact, version }) {
  const failures = [];
  const files = new Map();
  for (const [path, content] of input) {
    try {
      files.set(path, textOf(content));
    } catch {
      failures.push(`${path}: not valid UTF-8`);
    }
  }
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
  const host = ARTIFACTS[artifact];
  // The whole token around every occurrence, so a prefix or a suffix cannot pass as the exact name.
  const hosts = new Set();
  for (const [path, text] of files) {
    for (const [token] of text.matchAll(/[A-Za-z0-9_.-]*org\.signport\.[A-Za-z0-9_.-]*/g)) hosts.add(token);
    if (path.endsWith(".js")) checkScript(path, text, failures, host);
    if (path.endsWith(".html")) checkPage(path, text, failures);
  }
  if (hosts.size !== 1 || !hosts.has(host)) failures.push(`native host: expected only ${host}, found ${[...hosts]}`);
  return [...new Set(failures)];
}

const manifestControl = (change) => (files) => {
  const manifest = JSON.parse(files.get("manifest.json"));
  change(manifest);
  files.set("manifest.json", JSON.stringify(manifest));
};
const append = (path, text) => (files) => files.set(path, `${Buffer.from(files.get(path)).toString("utf8")}\n${text}`);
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
  [
    "remote script",
    /remote or relative script/,
    append("popup.html", '<script src="https://example.invalid/a.js"></script>'),
  ],
  [
    "protocol-relative script",
    /remote or relative script/,
    append("popup.html", '<script src="//example.invalid/a.js"></script>'),
  ],
  ["remote image", /remote resource/, append("popup.html", '<p src="https://example.invalid/a.png"></p>')],
  ["image element", /unexpected element/, append("popup.html", "<img>")],
  [
    "meta refresh",
    /meta http-equiv/,
    append("popup.html", '<meta http-equiv="refresh" content="0;url=https://example.invalid">'),
  ],
  ["remote srcset", /remote resource/, append("popup.html", '<p srcset="//example.invalid/a.png 1x"></p>')],
  ["javascript URL", /script or data URL/, append("popup.html", '<p href="javascript:alert(1)"></p>')],
  [
    "remote style",
    /remote style/,
    append("popup.html", "<p>x</p>\n<!-- -->@import url(https://example.invalid/a.css);"),
  ],
  ["remote style url", /remote style/, append("popup.html", "<p>url(//example.invalid/a.png)</p>")],
  ["protocol-relative import", /imports \/\/example/, append("background.js", 'import "//example.invalid/a.js";')],
  ["inline script", /inline script/, append("popup.html", "<script>1</script>")],
  ["remote import", /imports https/, append("background.js", 'import "https://example.invalid/a.js";')],
  ["dynamic import", /dynamic import/, append("background.js", 'import("https://example.invalid/a.js");')],
  ["node built-in", /imports node:fs/, append("background.js", 'import "node:fs";')],
  ["residual require", /residual require/, append("background.js", 'require("fs");')],
  ["eval", /uses eval/, append("background.js", '(0, eval)("1");')],
  ["computed eval", /uses eval/, append("background.js", 'globalThis["eval"]("1");')],
  ["Function constructor", /uses Function/, append("background.js", 'new Function("return 1");')],
  ["string timer", /timer evaluates/, append("background.js", 'setTimeout("x()", 1);')],
  ["string interval", /timer evaluates/, append("background.js", 'setInterval("x()", 1);')],
  ["template literal timer", /timer evaluates/, append("background.js", "setTimeout(`x()`, 1);")],
  ["member timer", /timer evaluates/, append("background.js", 'globalThis.setTimeout("x()", 1);')],
  ["computed member timer", /timer evaluates/, append("background.js", 'self["setTimeout"]("x()", 1);')],
  ["concatenated timer", /timer evaluates/, append("background.js", 'setTimeout("x" + "()", 1);')],
  ["template timer with a value", /timer evaluates/, append("background.js", "setTimeout(`x$" + "{1}`, 1);")],
  ["template computed eval", /uses eval/, append("background.js", "globalThis[`eval`]('1');")],
  ["concatenated computed eval", /uses eval/, append("background.js", 'globalThis["ev" + "al"]("1");')],
  ["WebAssembly", /uses WebAssembly/, append("background.js", "WebAssembly.compile(new Uint8Array());")],
  ["WebAssembly by key", /uses WebAssembly/, append("background.js", 'globalThis["WebAssembly"];')],
  ["worker", /uses Worker/, append("background.js", 'new Worker("x.js");')],
  ["network", /uses fetch/, append("background.js", 'fetch("/a");')],
  ["external listener", /uses onMessageExternal/, append("background.js", "chrome.runtime.onMessageExternal;")],
  [
    "other host name",
    /native host: expected only/,
    append("background.js", 'const other = "org.signport.hardwareacceptance";'),
  ],
  ["host suffix", /native host/, (files) => files.set("background.js", suffixed(files, "background.js", ".dev"))],
  ["host prefix", /native host/, (files) => files.set("background.js", suffixed(files, "background.js", "", "x"))],
  [
    "host with a longer last label",
    /native host/,
    (files) => files.set("background.js", suffixed(files, "background.js", "_x")),
  ],
  ["host prefix in a comment", /native host: expected only/, append("background.js", "// xorg.signport.nativehost")],
  [
    "host suffix in the page",
    /native host: expected only/,
    append("popup.html", "<!-- org.signport.nativehost.dev -->"),
  ],
  [
    "native call to another host",
    /native host: connectNative is called with com\.evil\.host/,
    append("background.js", 'chrome.runtime.connectNative("com.evil.host");'),
  ],
  [
    "native message to another host",
    /native host: sendNativeMessage is called with com\.evil\.host/,
    append("background.js", 'chrome.runtime.sendNativeMessage("com.evil.host", {});'),
  ],
  [
    "native call with the other mode's host",
    /native host: connectNative is called with/,
    (files, artifact) => append("background.js", `chrome.runtime.connectNative("${otherHost(artifact)}");`)(files),
  ],
  [
    "native call with a computed host",
    /connectNative is called with a computed or missing host/,
    append("background.js", "chrome.runtime.connectNative(location.hash);"),
  ],
  [
    "native call with a concatenated host",
    /sendNativeMessage is called with a computed or missing host/,
    append("background.js", 'chrome.runtime.sendNativeMessage("org.signport." + suffix, {});'),
  ],
  [
    "native call without a host",
    /connectNative is called with a computed or missing host/,
    append("background.js", "chrome.runtime.connectNative();"),
  ],
  [
    "native API aliased",
    /native API referenced without a direct call/,
    append("background.js", 'const alias = chrome.runtime.connectNative; alias("x");'),
  ],
  [
    "host option from another value",
    /the host option must be the single constant/,
    (files) => {
      const before = Buffer.from(files.get("background.js")).toString("utf8");
      const name = /(?:var|let|const)\s+([\w$]+)\s*=\s*[`"']org\.signport\./.exec(before)?.[1];
      const after = name
        ? before.replace(new RegExp(`host:\\s*${name.replace("$", "\\$")}(\\s*[,}])`), "host:`org.other`$1")
        : before;
      if (after === before) throw new Error("control: the host option was not found");
      files.set("background.js", after);
    },
  ],
  [
    "second host constant",
    /the host option must be the single constant/,
    (files, artifact) => append("background.js", `const spare = "${ARTIFACTS[artifact]}";`)(files),
  ],
  ["sendBeacon", /uses sendBeacon/, append("background.js", 'navigator.sendBeacon("x", "");')],
  ["EventSource", /uses EventSource/, append("background.js", 'new EventSource("x");')],
  ["WebTransport", /uses WebTransport/, append("background.js", 'new WebTransport("x");')],
  ["RTCPeerConnection", /uses RTCPeerConnection/, append("background.js", "new RTCPeerConnection();")],
  ["Image request", /uses Image/, append("background.js", 'new Image().src = "x";')],
  [
    "network element by createElement",
    /creates a network-capable element/,
    append("background.js", 'document.createElement("img");'),
  ],
  ["window.open", /opens a window/, append("background.js", 'window.open("x");')],
  ["location assignment", /assigns the location/, append("background.js", 'location.href = "x";')],
  [
    "Function constructor from a function",
    /Function constructor through constructor/,
    append("background.js", '(function () {}).constructor("return 1")();'),
  ],
  [
    "Function constructor from constructor.constructor",
    /Function constructor through constructor/,
    append("background.js", '[].constructor.constructor("return 1")();'),
  ],
  [
    "timer string through call",
    /timer evaluates a string \(call\)/,
    append("background.js", 'setTimeout.call(null, "x()");'),
  ],
  [
    "timer string through apply",
    /timer evaluates a string \(apply\)/,
    append("background.js", 'globalThis.setTimeout.apply(null, ["x()"]);'),
  ],
  [
    "timer string through Reflect.apply",
    /timer evaluates a string \(Reflect\.apply\)/,
    append("background.js", 'Reflect.apply(setInterval, null, ["x()"]);'),
  ],
  [
    "second host identity",
    /native host: expected only/,
    append("background.js", 'const second = "org.signport.second";'),
  ],
  [
    "other mode's host identity",
    /native host/,
    (files, artifact) =>
      files.set("background.js", `${files.get("background.js")}\nconst o = "${otherHost(artifact)}";`),
  ],
  [
    "invalid UTF-8",
    /not valid UTF-8/,
    (files) =>
      files.set("background.js", Buffer.concat([Buffer.from(files.get("background.js")), Buffer.from([0xff, 0xfe])])),
  ],
];

const otherHost = (artifact) => Object.values(ARTIFACTS).find((name) => name !== ARTIFACTS[artifact]);
/** The artifact's own host name with extra text before or after it, wherever it occurs. */
function suffixed(files, path, after = "", before = "") {
  const text = Buffer.from(files.get(path)).toString("utf8");
  const host = [...text.matchAll(/org\.signport\.[a-z]+/g)][0]?.[0];
  return text.replaceAll(host, `${before}${host}${after}`);
}

/** The bytes of every file of an artifact directory (not decoded). */
export const readArtifact = readFiles;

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
        change(copy, artifact);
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

if (isMain(import.meta.url)) {
  await main(resolve(process.argv[2] ?? fileURLToPath(new URL(".output", root))));
}
