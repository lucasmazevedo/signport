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
import { PENDING, publish, withdraw } from "./evidence.mjs";
import { readFiles } from "./inventory.mjs";

const root = new URL("../", import.meta.url);

/** The whole manifest, the same for both browsers and both modes: anything more or less fails. */
export function expectedManifest(version) {
  return {
    manifest_version: 3,
    name: "SignPort",
    description: "SignPort browser extension (development build).",
    version,
    // P3-D3 (plan P3 §4): storage for the approvals, scripting for the bridge registrations, and an optional host
    // permission that is only a declaration of what may be requested, one origin at a time, from a click.
    permissions: ["nativeMessaging", "scripting", "storage"],
    optional_host_permissions: ["https://*/*"],
    minimum_chrome_version: "111",
    background: { service_worker: "background.js" },
    action: { default_title: "SignPort diagnostics", default_popup: "popup.html" },
    options_ui: { open_in_tab: true, page: "options.html" },
  };
}

const NATIVE_CALLS = new Set(["connectNative", "sendNativeMessage"]);
const WINDOW_OBJECTS = new Set(["window", "self", "globalThis", "top", "parent", "opener"]);
const NETWORK_ELEMENTS = /^(img|script|iframe|link|object|embed|video|audio|source|track|image|frame)$/i;

const ALLOWED_FILES = [
  /^manifest\.json$/,
  /^background\.js$/,
  /^popup\.html$/,
  /^options\.html$/,
  /^bridge\.js$/,
  /^chunks\/(?:popup|options|browser)-[\w-]{8}\.js$/,
];

/**
 * The script registered into approved pages is the page bridge, a carrier only (plan P3 §4, §5): it names nothing that
 * reads the document, keeps data, reaches the network or the host, or posts to any origin but the page's own.
 */
const BRIDGE_FORBIDDEN =
  /\b(?:sendMessage|sendNativeMessage|connectNative|onMessageExternal|onConnectExternal|storage|document|cookie|localStorage|sessionStorage|indexedDB|parent|frames|opener|innerHTML|querySelector|fetch|XMLHttpRequest|WebSocket|WebAssembly|eval|Function|constructor|Reflect|Proxy|import)\b|(["'`])\*\1/;

/** `allowLocalhost:` as the bundler leaves it: a literal that is the build's P3-Q13 policy. */
const LOCALHOST_FLAG = /allowLocalhost\s*:\s*([^,}\s;)]+)/g;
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
  const parsed = parseAst(text);
  walk(parsed, (node) => {
    // A forbidden name anywhere, as a reference, a member, or a computed key known at build time.
    if (node.type === "Identifier" && FORBIDDEN_NAMES.has(node.name)) failures.push(`${path}: uses ${node.name}`);
    if (node.type === "MemberExpression" && node.computed) {
      const key = staticString(node.property);
      if (key !== undefined && FORBIDDEN_NAMES.has(key)) failures.push(`${path}: uses ${key}`);
    }
    // The port listener of the page bridge: the worker's alone (plan P3 §5).
    if (path !== "background.js" && node.type === "MemberExpression" && node.property?.name === "onConnect") {
      failures.push(`${path}: uses onConnect`);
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
  scopedChecks(parsed, host, failures);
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

// ---- Scoped binding checks -------------------------------------------------------------------------------------
// A small, bounded resolver (not a data-flow analyzer). It answers one question for the call sites that matter:
// where does this identifier come from? Declarations are registered in their enclosing function scope (a
// deliberate over-approximation of block scoping) and lookups walk outward, so a minified name reused in another
// function is not confused with this one. Kinds:
//   hostConst     `const x = "<the approved host>"`
//   hostOption    `{ host: x } = options` (the transport's host option)
//   adapterParam  the first parameter of the function given as `connectNative` / `sendNativeMessage` in an object
//                 (the thin adapter over the browser API, whose callers are checked at their own call sites)
//   param         any other parameter
//   string        a variable initialised with a different string
//   other         everything else
const FUNCTIONS = new Set(["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"]);
const propertyName = (property) =>
  property?.type === "Property" && !property.computed ? (property.key?.name ?? property.key?.value) : undefined;

function declare(scope, name, kind) {
  if (!scope.has(name)) scope.set(name, new Set());
  scope.get(name).add(kind);
}

function bindPattern(scope, pattern, kind, host) {
  if (!pattern) return;
  if (pattern.type === "Identifier") return declare(scope, pattern.name, kind);
  if (pattern.type === "ObjectPattern") {
    for (const property of pattern.properties) {
      if (property.type === "RestElement") bindPattern(scope, property.argument, "other", host);
      else if (propertyName(property) === "host" && property.value?.type === "Identifier") {
        declare(scope, property.value.name, "hostOption");
      } else bindPattern(scope, property.value, "other", host);
    }
  } else if (pattern.type === "ArrayPattern") {
    for (const element of pattern.elements) bindPattern(scope, element, "other", host);
  } else if (pattern.type === "AssignmentPattern") bindPattern(scope, pattern.left, "other", host);
  else if (pattern.type === "RestElement") bindPattern(scope, pattern.argument, "other", host);
}

function declareDeclarator(scope, node, host) {
  const init = staticString(node.init);
  const kind =
    node.id.type === "Identifier" ? (init === undefined ? "other" : init === host ? "hostConst" : "string") : "other";
  bindPattern(scope, node.id, kind, host);
}

/** `var` declarations of one function (hoisted through blocks), not descending into nested functions. */
function hoistVars(node, scope, host) {
  if (Array.isArray(node)) {
    for (const item of node) hoistVars(item, scope, host);
    return;
  }
  if (!node || typeof node !== "object") return;
  if (FUNCTIONS.has(node.type)) return;
  if (node.type === "VariableDeclaration" && node.kind === "var") {
    for (const declarator of node.declarations) declareDeclarator(scope, declarator, host);
  }
  for (const value of Object.values(node)) hoistVars(value, scope, host);
}

/** The block-scoped names declared directly by a list of statements. */
function declareBlock(statements, scope, host) {
  for (const statement of statements ?? []) {
    if (statement.type === "VariableDeclaration" && statement.kind !== "var") {
      for (const declarator of statement.declarations) declareDeclarator(scope, declarator, host);
    } else if ((statement.type === "FunctionDeclaration" || statement.type === "ClassDeclaration") && statement.id) {
      declare(scope, statement.id.name, "other");
    }
  }
}

function lookup(chain, name) {
  for (let index = chain.length - 1; index >= 0; index--) if (chain[index].has(name)) return chain[index].get(name);
  return undefined; // a global or an unresolved name
}

function scopedChecks(ast, host, failures) {
  const adapters = new WeakSet();
  const accepted = new Set(["hostConst", "hostOption", "adapterParam"]);
  const visit = (node, chain) => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item, chain);
      return;
    }
    if (!node || typeof node !== "object") return;
    let here = chain;
    if (typeof node.type === "string") {
      if (node.type === "Program") {
        here = [...chain, new Map()];
        hoistVars(node.body, here.at(-1), host);
        declareBlock(node.body, here.at(-1), host);
      }
      if (node.type === "BlockStatement" || node.type === "StaticBlock") {
        here = [...chain, new Map()];
        declareBlock(node.body, here.at(-1), host);
      }
      if (/^For(In|Of)?Statement$/.test(node.type)) {
        here = [...chain, new Map()];
        declareBlock(
          [node.init ?? node.left].filter((item) => item?.type === "VariableDeclaration"),
          here.at(-1),
          host,
        );
      }
      if (node.type === "SwitchStatement") {
        here = [...chain, new Map()];
        declareBlock(
          node.cases.flatMap((entry) => entry.consequent),
          here.at(-1),
          host,
        );
      }
      if (node.type === "CatchClause") {
        here = [...chain, new Map()];
        bindPattern(here.at(-1), node.param, "other", host);
      }
      if (node.type === "Property" && FUNCTIONS.has(node.value?.type) && NATIVE_CALLS.has(propertyName(node) ?? "")) {
        adapters.add(node.value);
      }
      if (FUNCTIONS.has(node.type)) {
        const scope = new Map();
        here = [...chain, scope];
        node.params.forEach((param, index) => {
          bindPattern(
            scope,
            param,
            param.type === "Identifier" ? (adapters.has(node) && index === 0 ? "adapterParam" : "param") : "other",
            host,
          );
        });
        if (node.type === "FunctionExpression" && node.id) declare(scope, node.id.name, "other");
        hoistVars(node.body, scope, host);
      }
      if (node.type === "CallExpression" && NATIVE_CALLS.has(calleeName(node.callee) ?? "")) {
        const first = node.arguments[0];
        if (first?.type === "Identifier") {
          const kinds = lookup(here, first.name);
          if (!kinds || ![...kinds].every((kind) => accepted.has(kind))) {
            failures.push(
              `native host: ${calleeName(node.callee)} is called with ${first.name}, which is not the approved host constant, the host option or the adapter parameter`,
            );
          }
        }
      }
      if (node.type === "ObjectExpression") {
        const hosts = node.properties.filter((property) => propertyName(property) === "host");
        if (hosts.length > 0 && node.properties.some((property) => property.type === "SpreadElement")) {
          failures.push(`native host: a host property next to a spread element could override the approved host`);
        }
        for (const property of hosts) {
          if (staticString(property.value) !== undefined || isTextual(property.value)) {
            failures.push(
              `native host: a host property is the text ${(staticString(property.value) ?? "").slice(0, 60)}`,
            );
          } else if (property.value?.type === "Identifier") {
            const kinds = lookup(here, property.value.name);
            if (kinds?.has("string")) failures.push(`native host: the host property is a variable holding other text`);
          }
        }
      }
    }
    for (const value of Object.values(node)) visit(value, here);
  };
  visit(ast, []);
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
  // Only inert meta elements: the character set, the viewport, and the marker with which the build tool turns the
  // options page into a tab. A meta that sets a policy or a refresh is refused.
  for (const [meta] of text.matchAll(/<meta\b[^>]*>/gi)) {
    if (
      !/^<meta (?:charset="utf-8"|name="viewport" content="[\w=,. -]*"|name="manifest\.open_in_tab" content="true")\s*\/?>$/i.test(
        meta,
      )
    ) {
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
  for (const required of ["manifest.json", "background.js", "popup.html", "options.html", "bridge.js"]) {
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
  const bridge = files.get("bridge.js") ?? "";
  const named = BRIDGE_FORBIDDEN.exec(bridge);
  if (named) failures.push(`bridge.js: more than a carrier, it names ${named[0]}`);
  // P3-Q13: no built artifact accepts `localhost`, the synthetic one included (it differs from the candidate in the host
  // name only). The flag is read from the output, where the worker and the options page each carry the policy.
  const flags = [
    ...[...files].filter(([path]) => path.endsWith(".js")).flatMap(([, text]) => [...text.matchAll(LOCALHOST_FLAG)]),
  ];
  if (flags.length === 0) failures.push("localhost policy: not found in the worker");
  if (flags.some(([, value]) => value !== "!1" && value !== "false")) {
    failures.push(`localhost policy: the ${artifact} artifact accepts localhost`);
  }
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
  ["wider optional host permission", /unexpected optional_host_perm/, key("optional_host_permissions", ["<all_urls>"])],
  [
    "added optional host permission",
    /unexpected optional_host_perm/,
    key("optional_host_permissions", ["https://*/*", "http://*/*"]),
  ],
  ["host permission granted at install", /unexpected host_permissions/, key("host_permissions", ["https://*/*"])],
  [
    "tabs permission",
    /unexpected permissions/,
    key("permissions", ["nativeMessaging", "scripting", "storage", "tabs"]),
  ],
  [
    "options page removed",
    /unexpected options_ui/,
    manifestControl((manifest) => {
      delete manifest.options_ui;
    }),
  ],
  ["options page not in a tab", /unexpected options_ui/, key("options_ui", { page: "options.html" })],
  [
    "static content script of the bridge file",
    /unexpected content_scripts/,
    key("content_scripts", [{ matches: ["https://*/*"], js: ["bridge.js"] }]),
  ],
  [
    "port listener outside the worker",
    /bridge\.js: uses onConnect/,
    append("bridge.js", "chrome.runtime.onConnect.addListener(() => {});"),
  ],
  ["bridge reads the document", /bridge\.js: more than/, append("bridge.js", "const t = document.title;")],
  ["bridge keeps data", /bridge\.js: more than/, append("bridge.js", "localStorage.setItem('a','b');")],
  ["bridge reaches the host", /bridge\.js: more than/, append("bridge.js", "chrome.runtime.connectNative('x');")],
  ["bridge posts to any origin", /bridge\.js: more than/, append("bridge.js", 'window.postMessage({}, "*");')],
  ["bridge script missing", /bridge\.js: missing/, (files) => files.delete("bridge.js")],
  ["options page missing", /options\.html: missing/, (files) => files.delete("options.html")],
  ["options page inline script", /options\.html: inline script/, append("options.html", "<script>1</script>")],
  ["options page form", /options\.html: unexpected element/, append("options.html", "<form></form>")],
  [
    "options page meta refresh",
    /options\.html: meta http-equiv/,
    append("options.html", '<meta http-equiv="refresh" content="0;url=https://example.invalid">'),
  ],
  [
    "options page remote script",
    /options\.html: remote or relative script/,
    append("options.html", '<script src="https://example.invalid/a.js"></script>'),
  ],
  [
    "unexpected chunk",
    /chunks\/extra-AAAAAAAA\.js: unexpected file/,
    (files) => files.set("chunks/extra-AAAAAAAA.js", "1;"),
  ],
  [
    "localhost accepted by a built artifact",
    /localhost policy: the \w+ artifact accepts localhost/,
    append("background.js", "const policy = { allowLocalhost: !0 };"),
  ],
  [
    "localhost policy computed at run time",
    /localhost policy: the \w+ artifact accepts localhost/,
    append("background.js", "const policy = { allowLocalhost: location.hash };"),
  ],
  [
    "localhost policy absent",
    /localhost policy: not found/,
    (files) => {
      for (const [path, content] of files) {
        if (path.endsWith(".js"))
          files.set(path, Buffer.from(content).toString("utf8").replaceAll("allowLocalhost", "allowXocalhost"));
      }
    },
  ],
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
  [
    "native call with an unrelated string binding",
    /connectNative is called with hh, which is not/,
    append("background.js", 'const hh = "com.evil"; chrome.runtime.connectNative(hh);'),
  ],
  [
    "native message with an unrelated parameter",
    /sendNativeMessage is called with hh, which is not/,
    append("background.js", "function spare(hh) { chrome.runtime.sendNativeMessage(hh, {}); }"),
  ],
  [
    "native call with an unresolved global",
    /connectNative is called with hostGlobal, which is not/,
    append("background.js", "chrome.runtime.connectNative(hostGlobal);"),
  ],
  [
    "host overridden next to a spread",
    /a host property next to a spread element/,
    append("background.js", 'configure({ ...options, host: "com.evil" });'),
  ],
  [
    "host given as text outside the transport configuration",
    /a host property is the text/,
    append("background.js", 'configure({ host: "com.evil" });'),
  ],
  [
    "host property holding other text through a variable",
    /the host property is a variable holding other text/,
    append("background.js", 'const other = "com.evil"; configure({ host: other });'),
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
  const checks = {};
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
      checks[name] = { controls: CONTROLS.length, rejected };
    }
  }
  // The evidence of the build campaign becomes eligible only when this verification passed as well.
  if (failed) {
    await withdraw(base);
    process.exit(1);
  }
  try {
    const pending = JSON.parse(await readFile(join(base, PENDING), "utf8"));
    await publish(base, pending, checks);
    console.log("build evidence published after a successful campaign and artifact verification");
  } catch (error) {
    await withdraw(base);
    console.error(`no build evidence published: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}

if (isMain(import.meta.url)) {
  const base = resolve(process.argv[2] ?? fileURLToPath(new URL(".output", root)));
  try {
    await main(base);
  } catch (error) {
    // A verification that could not complete is a failed verification: no build evidence stays eligible.
    await withdraw(base);
    console.error(`artifact verification did not complete: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
