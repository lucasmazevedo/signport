// SPDX-License-Identifier: GPL-3.0-or-later
// Targeted mutations of the material checks of P3-D3 (plan P3 §7, D3): origin equality including the port, the
// permission and trust that an approval needs, the order of a revocation, reconciliation, the sender rule and the
// negotiation of the trust actions. Each mutant must make the tests that name it fail; the sources are restored after
// each one. Standard library only. Run from apps/extension:
//   node scripts/mutate.mjs [--check]     (--check only verifies that every anchor occurs exactly once)
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { isMain } from "./entry.mjs";

const ORIGIN = "src/lib/origin.ts";
const APPROVALS = "src/lib/approvals.ts";
const MANAGER = "src/lib/manager.ts";
const REGISTRATIONS = "src/lib/registrations.ts";
const INTERNAL = "src/lib/internal.ts";
const TRANSPORT = "src/lib/transport.ts";
const PROTOCOL = "src/lib/protocol.ts";
const CONFIG = "src/lib/config.ts";
const VIEW = "src/lib/options-view.ts";
const BACKGROUND = "src/entrypoints/background.ts";

const T = (name) => `tests/unit/${name}.test.ts`;
const CAMPAIGN_BOUNDS = "tests/unit/campaign-bounds.test.mjs";
const JOURNAL = "tests/unit/windows-journal.test.mjs";
const CLOSE_STORAGE = "tests/unit/campaign-close-and-storage.test.mjs";
const BC = "tests/browser/windows/browser-control.mjs";
const JR = "tests/browser/windows/journal.mjs";
const SV = "tests/browser/windows/supervisor.mjs";
const HUMAN = "tests/unit/windows-human-observation.test.mjs";
const LIB = "tests/browser/windows/lib.mjs";
const MX = "tests/browser/windows/matrix.mjs";
const GR = "tests/browser/windows/groups.mjs";

/** [name, file, original (exactly once), mutant, test files]. */
export const MUTANTS = [
  [
    "build: the acceptance host switch follows the mode, which a build can have",
    "wxt.config.ts",
    'command === "serve" &&',
    "true &&",
    ["tests/unit/acceptance-host.test.mjs"],
  ],
  [
    "build: a production-mode development server may name the acceptance host",
    "wxt.config.ts",
    ' && mode === "development";',
    ";",
    ["tests/unit/acceptance-host.test.mjs"],
  ],
  [
    "build: asking for both test hosts still selects one",
    "wxt.config.ts",
    "acceptance === pilot",
    "!(acceptance || pilot)",
    ["tests/unit/pilot-host.test.mjs"],
  ],
  [
    "sign: a refusal elsewhere cuts off a signature already asked",
    "src/lib/bridge.ts",
    'if (reason === "RATE_LIMITED" && entry.signing) continue;',
    "",
    [T("bridge")],
  ],
  [
    "sign: the deadline is that of a diagnostic",
    TRANSPORT,
    "SIGN_TIMEOUT_MS, signal",
    "10_000, signal",
    [T("signing")],
  ],
  // signHash on the page bridge (P3-D5, ADR-0023)
  [
    "sign: an answer about another attempt is delivered",
    "src/lib/bridge.ts",
    "return signed.attemptId === payload.attemptId &&",
    "return true ||",
    [T("bridge")],
  ],
  [
    "sign: the certificate of the answer is not compared",
    "src/lib/bridge.ts",
    "signed.certificateSha256 === payload.certificateSha256 &&",
    "",
    [T("bridge")],
  ],
  ["sign: a cancelled PIN starts no cooldown", "src/lib/bridge.ts", '"PIN_CANCELLED", ', "", [T("bridge")]],
  [
    "sign: the origin is not the browser's",
    TRANSPORT,
    '"signHash", { ...inputs, origin }',
    '"signHash", { ...inputs, origin: "https://other.example" }',
    [T("signing")],
  ],
  [
    "sign: the result is read as a selection",
    PROTOCOL,
    "signHash: validateSignHashResult2,",
    "signHash: validateSelectCertificateResult2,",
    [T("signing")],
  ],
  // Origin entry (EXT-06, P3-Q13)
  [
    "origin: the port is dropped from the pattern",
    ORIGIN,
    'const port = url.port === "" ? "443" : url.port;',
    'const port = "443";',
    [T("origin")],
  ],
  [
    "origin: a non-canonical form is accepted",
    ORIGIN,
    'if (text !== url.origin) return refuse("not-canonical", url.origin);',
    "",
    [T("origin")],
  ],
  [
    "origin: a path is accepted",
    ORIGIN,
    'if (url.pathname !== "/") return refuse("path", url.origin);',
    "",
    [T("origin")],
  ],
  [
    "origin: plain http is accepted",
    ORIGIN,
    'if (url.protocol !== "https:") return refuse("not-https");',
    "",
    [T("origin")],
  ],
  [
    "origin: credentials are accepted",
    ORIGIN,
    'if (url.username !== "" || url.password !== "" || text.includes("@")) return refuse("credentials");',
    "",
    [T("origin")],
  ],
  ["origin: a wildcard is accepted", ORIGIN, 'if (text.includes("*")) return refuse("wildcard");', "", [T("origin")]],
  [
    "origin: an address is accepted",
    ORIGIN,
    'if (isIpAddress(url.hostname)) return refuse("ip-address");',
    "",
    [T("origin")],
  ],
  [
    "origin: localhost is always accepted",
    ORIGIN,
    'if (!policy.allowLocalhost) return refuse("loopback");',
    "",
    [T("origin")],
  ],
  [
    "origin: other loopback names are accepted",
    ORIGIN,
    'url.hostname.endsWith(".localhost") || url.hostname === "localhost."',
    "false",
    [T("origin")],
  ],
  ["origin: a trailing dot is accepted", ORIGIN, 'if (url.hostname.endsWith(".")) {', "if (false) {", [T("origin")]],
  [
    "origin: an international name is accepted",
    ORIGIN,
    'if (!ascii) return refuse("non-ascii", url.origin);',
    "",
    [T("origin")],
  ],
  [
    "origin: a too long text is accepted",
    ORIGIN,
    'if (text.length > MAX_LENGTH) return refuse("too-long");',
    "",
    [T("origin")],
  ],
  // Storage
  [
    "approvals: the issuer need not be the origin",
    APPROVALS,
    "entry.issuer === entry.origin",
    "true",
    [T("approvals")],
  ],
  [
    "approvals: a stored origin is not rechecked",
    APPROVALS,
    "parsed.ok && parsed.origin === entry.origin &&",
    "parsed.ok &&",
    [T("approvals")],
  ],
  [
    "approvals: a stored instance need not be a uuid",
    APPROVALS,
    "!UUID.test(entry.instanceId)",
    "false",
    [T("approvals")],
  ],
  [
    "approvals: more than the host holds are kept",
    APPROVALS,
    "approvals.length < MAX_APPROVALS",
    "true",
    [T("approvals")],
  ],
  ["approvals: an origin may repeat", APPROVALS, "!seen.has(entry.origin) &&", "", [T("approvals")]],
  [
    "approvals: extra members are accepted",
    APPROVALS,
    "if (Object.keys(value).sort().join() !== KEYS.join()) return false;",
    "",
    [T("approvals")],
  ],
  // Approval
  [
    "manager: approval without the permission (first look)",
    MANAGER,
    'if ((await this.granted(pattern)) !== true) return refusal("PERMISSION_MISSING");\n      const status',
    "const status",
    [T("manager")],
  ],
  [
    "manager: the permission is not looked at again before the write",
    MANAGER,
    'if ((await this.granted(pattern)) !== true) return refusal("PERMISSION_MISSING");\n        let before',
    "let before",
    [T("manager")],
  ],
  [
    "manager: an origin the host does not trust is approved",
    MANAGER,
    'if (!status.value.trusted) return refusal("INSTANCE_UNTRUSTED", "host");',
    "",
    [T("manager")],
  ],
  [
    "manager: a failed registration is not undone",
    MANAGER,
    "await writeApprovals(this.deps.storage, before);",
    "void before;",
    [T("manager")],
  ],
  [
    "manager: the approval limit is not enforced",
    MANAGER,
    'if (others.length >= MAX_APPROVALS) return refusal("LIMIT");',
    "",
    [T("manager")],
  ],
  [
    "manager: a second operation on an origin is not refused",
    MANAGER,
    'if (this.busy.has(origin)) return refusal("BUSY");',
    "",
    [T("manager")],
  ],
  [
    "manager: native calls are not limited",
    MANAGER,
    'if (this.nativeRunning >= (this.deps.maxNative ?? 2)) return refusal("RATE_LIMITED");',
    "",
    [T("manager")],
  ],
  // Revocation order and honesty
  ["manager: pending ports are not closed", MANAGER, "this.deps.closeOperations?.(origin); //", "//", [T("manager")]],
  [
    "manager: the approval is removed after the script",
    MANAGER,
    "const removed = await this.removeApproval(origin);",
    "const removed = true;",
    [T("manager")],
  ],
  [
    "manager: the script is not removed",
    MANAGER,
    "const unregistered = await this.unregister(origin);",
    "const unregistered = true;",
    [T("manager")],
  ],
  [
    "manager: the permission is not removed",
    MANAGER,
    "(await this.deps.permissions.remove({ origins: [pattern] })) && (await this.granted(pattern)) === false;",
    "true;",
    [T("manager")],
  ],
  [
    "manager: a removal refused because the record changed is reported absent",
    MANAGER,
    'if (code === "INSTANCE_UNTRUSTED") return { native: "changed", nativeCode: code };',
    'if (code === "INSTANCE_UNTRUSTED") return { native: "absent", nativeCode: code };',
    [T("manager")],
  ],
  [
    "manager: the permission removal is trusted without asking again",
    MANAGER,
    "(await this.deps.permissions.remove({ origins: [pattern] })) && (await this.granted(pattern)) === false;",
    "await this.deps.permissions.remove({ origins: [pattern] });",
    [T("manager")],
  ],
  [
    "manager: a failed registration removes every script",
    MANAGER,
    "if (!(await this.unregister(origin))) await this.unregisterAll();",
    "await this.unregisterAll();",
    [T("manager")],
  ],
  [
    "origin: a name the canonical profile refuses is accepted",
    ORIGIN,
    'if (!HTTPS_ORIGIN.test(url.origin)) return refuse("invalid-host");',
    "",
    [T("origin")],
  ],
  [
    "registration: another run time is accepted",
    REGISTRATIONS,
    "found.runAt === expected.runAt &&",
    "",
    [T("manager")],
  ],
  [
    "manager: a declined removal is reported as removed",
    MANAGER,
    'if (code === "CONSENT_DECLINED") return { native: "declined", nativeCode: code };',
    'if (code === "CONSENT_DECLINED") return { native: "absent", nativeCode: code };',
    [T("manager")],
  ],
  [
    "manager: an unreachable host is reported as removed",
    MANAGER,
    '["HOST_MISSING", "NATIVE_DISCONNECTED", "TIMEOUT", "ORIGIN_DENIED", "RATE_LIMITED"].includes(code)',
    "false",
    [T("manager")],
  ],
  [
    "manager: a partial local revocation is reported whole",
    MANAGER,
    'return removed && unregistered && gone ? ("revoked" as const) : ("partial" as const);',
    'return "revoked" as const;',
    [T("manager")],
  ],
  [
    "manager: the host is not asked after a local revocation",
    MANAGER,
    "const removed = await this.native(() => this.deps.trust.remove(origin, instanceId));",
    "const removed = { ok: true as const, value: { removed: true as const } };",
    [T("manager")],
  ],
  // Reconciliation
  [
    "reconcile: an approval whose permission is gone is kept",
    MANAGER,
    "if (granted === false || pattern === null) {",
    "if (pattern === null) {",
    [T("manager")],
  ],
  [
    "reconcile: a missing registration is not made again",
    MANAGER,
    "if (!present.has(id) || stale.includes(id)) {",
    "if (stale.includes(id)) {",
    [T("manager")],
  ],
  [
    "reconcile: an orphaned registration is kept",
    MANAGER,
    "return pattern === undefined || found === undefined || !isExpected(found, expected(id, pattern));",
    "return false;",
    [T("manager")],
  ],
  [
    "reconcile: unreadable storage keeps the registrations",
    MANAGER,
    "read = await readApprovals(this.deps.storage, this.deps.policy);\n    } catch {\n      await this.unregisterAll();",
    "read = await readApprovals(this.deps.storage, this.deps.policy);\n    } catch {",
    [T("manager")],
  ],
  [
    "reconcile: a permission that cannot be read deletes the approval",
    MANAGER,
    "return await this.deps.permissions.contains({ origins: [pattern] });\n    } catch {\n      return null;",
    "return await this.deps.permissions.contains({ origins: [pattern] });\n    } catch {\n      return false;",
    [T("manager")],
  ],
  [
    "reconcile: a suspended approval gets its script",
    MANAGER,
    "if (granted === true) wanted.set(",
    "wanted.set(",
    [T("manager")],
  ],
  [
    "reconcile: a registration for another pattern is kept",
    REGISTRATIONS,
    "JSON.stringify(found.matches) === JSON.stringify(expected.matches) &&",
    "",
    [T("manager")],
  ],
  [
    "check: an approval survives the host no longer trusting the origin",
    MANAGER,
    "const changed = !answer.trusted || (held !== null && held.instanceId !== answer.instanceId);",
    "const changed = false;",
    [T("manager")],
  ],
  [
    "check: another instance does not end the approval",
    MANAGER,
    "const changed = !answer.trusted || (held !== null && held.instanceId !== answer.instanceId);",
    "const changed = !answer.trusted;",
    [T("manager")],
  ],
  // Page bridge (P3-D4)
  ["bridge: another extension accepted", "src/lib/bridge.ts", "sender.id !== extensionId || ", "", [T("bridge")]],
  [
    "bridge: a frame accepted",
    "src/lib/bridge.ts",
    " || sender.frameId !== 0) return null;",
    ") return null;",
    [T("bridge")],
  ],
  [
    "bridge: a document that is not active accepted",
    "src/lib/bridge.ts",
    'sender.documentLifecycle !== "active"',
    'sender.documentLifecycle === "x"',
    [T("bridge")],
  ],
  [
    "bridge: origin not compared with the url",
    "src/lib/bridge.ts",
    "new URL(url).origin === origin && ",
    "",
    [T("bridge")],
  ],
  [
    "bridge: no size bound",
    "src/lib/bridge.ts",
    "if (tooLarge(message)) return",
    "if (!message) return",
    [T("bridge")],
  ],
  ["bridge: schema not enforced", "src/lib/bridge.ts", "!validateBridgeRequest(message) || ", "", [T("bridge")]],
  [
    "bridge: unapproved origin served",
    "src/lib/bridge.ts",
    'if (!(await this.deps.approved(page.origin))) return refusalFor(requestId, "ORIGIN_DENIED", named);',
    "",
    [T("bridge")],
  ],
  [
    "bridge: removed site still delivered",
    "src/lib/bridge.ts",
    'if (!(await this.deps.approved(page.origin))) return refusalFor(requestId, "ORIGIN_DENIED", operation);',
    "",
    [T("bridge")],
  ],
  ["bridge: two selections in one tab", "src/lib/bridge.ts", "this.asking.has(key) || ", "", [T("bridge")]],
  [
    "bridge: no cooldown",
    "src/lib/bridge.ts",
    "this.deps.now() < (this.quietUntil.get(page.origin) ?? 0)",
    "false",
    [T("bridge")],
  ],
  ["bridge: no cooldown after a timeout", "src/lib/bridge.ts", ', "TIMEOUT"', "", [T("bridge")]],
  ["bridge: tab never freed", "src/lib/bridge.ts", "this.asking.delete(key);", "", [T("bridge")]],
  [
    "bridge: no bound of requests",
    "src/lib/bridge.ts",
    "this.running.size >= MAX_BRIDGE_REQUESTS",
    "false",
    [T("bridge")],
  ],
  [
    "bridge: host text reaches the page",
    "src/lib/bridge.ts",
    "message: PAGE_MESSAGES[code],",
    "message: code,",
    [T("bridge")],
  ],
  [
    "bridge: delivered to a page that left",
    "src/lib/bridge.ts",
    "if (gone.aborted) return null;\n      if (!outcome.ok)",
    "if (!outcome.ok)",
    [T("bridge")],
  ],
  [
    "carrier: another window accepted",
    "src/lib/carrier.ts",
    "(event.source as unknown) !== page || ",
    "",
    [T("carrier")],
  ],
  [
    "carrier: another origin accepted",
    "src/lib/carrier.ts",
    " || event.origin !== page.location.origin) return;",
    ") return;",
    [T("carrier")],
  ],
  [
    "carrier: answer to any origin",
    "src/lib/carrier.ts",
    "page.postMessage(reply, page.location.origin);",
    'page.postMessage(reply, "*");',
    [T("carrier")],
  ],
  ["carrier: runs in frames", "src/lib/carrier.ts", "if (page.top !== page) return;", "", [T("carrier")]],
  ["carrier: no bound of ports", "src/lib/carrier.ts", "open.size >= MAX_PORTS", "false", [T("carrier")]],
  [
    "carrier: ports kept after pagehide",
    "src/lib/carrier.ts",
    "      port.disconnect();\n      lost();",
    "      lost();",
    [T("carrier")],
  ],
  [
    "selection: abort does not close the port",
    "src/lib/transport.ts",
    'signal?.addEventListener("abort", abort, { once: true });',
    "",
    [T("selection")],
  ],
  [
    "selection: an unlisted action is sent",
    "src/lib/transport.ts",
    'if (!capabilities.value.capabilities.includes(action)) return failure("DRIVER_UNAVAILABLE");',
    "",
    [T("selection")],
  ],
  [
    "selection: the result shape follows the answer",
    "src/lib/protocol.ts",
    'action === "selectCertificate" && purpose === "select-signing-certificate"',
    "false",
    [T("selection")],
  ],
  [
    "worker: a port of any name",
    "src/entrypoints/background.ts",
    "if (port.name !== BRIDGE_PORT) return;",
    "",
    [T("boundary")],
  ],
  ["worker: several requests on one port", "src/entrypoints/background.ts", "if (taken) return;", "", [T("boundary")]],
  [
    "approval: any origin is approved",
    "src/lib/manager.ts",
    "if (!approvals.some((approval) => approval.origin === origin)) return false;",
    "",
    [T("manager")],
  ],
  [
    "approval: permission not asked",
    "src/lib/manager.ts",
    "return pattern !== null && (await this.granted(pattern)) === true;",
    "return pattern !== null;",
    [T("manager")],
  ],
  ["bridge: no bound per origin", "src/lib/bridge.ts", " || sameOrigin >= MAX_ORIGIN_REQUESTS", "", [T("bridge")]],
  [
    "bridge: revocation does not abort",
    "src/lib/bridge.ts",
    "      entry.controller.abort();\n    }\n  }",
    "    }\n  }",
    [T("bridge")],
  ],
  [
    "bridge: a queued window survives a refusal",
    "src/lib/bridge.ts",
    'if (refused) this.end(page.origin, "RATE_LIMITED", entry);',
    "",
    [T("bridge")],
  ],
  [
    "carrier: a restored page is left waiting",
    "src/lib/carrier.ts",
    "      port.disconnect();\n      lost();",
    "      port.disconnect();",
    [T("carrier")],
  ],
  [
    "manager: a dropped approval ends nothing",
    "src/lib/manager.ts",
    "this.deps.closeOperations?.(approval.origin);",
    "",
    [T("manager")],
  ],
  // Registration
  ["registration: every frame", REGISTRATIONS, "allFrames: false,", "allFrames: true,", [T("manager")]],
  [
    "registration: another file",
    REGISTRATIONS,
    'export const SCRIPT_FILE = "bridge.js";',
    'export const SCRIPT_FILE = "inert.js";',
    [T("manager")],
  ],
  [
    "registration: a registration of another owner is touched",
    REGISTRATIONS,
    "if (script.id.startsWith(ID_PREFIX)) found.set(script.id, script);",
    "found.set(script.id, script);",
    [T("manager")],
  ],
  // Sender rule (plan P3 §5)
  [
    "sender: another extension is answered",
    INTERNAL,
    "if (sender.id !== own.id || sender.origin !== own.origin || sender.url !== own.optionsUrl) return null;",
    "if (sender.origin !== own.origin || sender.url !== own.optionsUrl) return null;",
    [T("management")],
  ],
  ["sender: any origin is answered", INTERNAL, "|| sender.origin !== own.origin", "", [T("management")]],
  ["sender: any page is answered", INTERNAL, "|| sender.url !== own.optionsUrl", "", [T("management")]],
  ["sender: a frame is answered", INTERNAL, "if (sender.frameId !== 0) return null;", "", [T("management")]],
  [
    "sender: extra members are accepted",
    INTERNAL,
    'if (type === "host" || type === "list") return keys === "type" ? { type } : null;',
    'if (type === "host" || type === "list") return { type };',
    [T("management")],
  ],
  [
    "sender: an origin of any length is accepted",
    INTERNAL,
    "origin.length > MAX_ORIGIN_TEXT",
    "false",
    [T("management")],
  ],
  // Negotiation and reading of the trust actions
  [
    "trust: protocol 2 is not required",
    TRANSPORT,
    'if (selected.value < 2) return failure("DRIVER_UNAVAILABLE");',
    "",
    [T("trust-transport")],
  ],
  [
    "trust: an action that the host does not list is sent",
    TRANSPORT,
    'if (!capabilities.value.capabilities.includes(action)) return failure("DRIVER_UNAVAILABLE");',
    "",
    [T("trust-transport")],
  ],
  [
    "trust: the removal waits as long as a diagnostic",
    TRANSPORT,
    "{ issuer, instanceId }, REMOVE_TRUST_TIMEOUT_MS)",
    "{ issuer, instanceId }, options(given).timeoutMs)",
    [T("trust-transport")],
  ],
  [
    "trust: a payload is not checked before a port opens",
    TRANSPORT,
    "buildRequest2(action, PROBE_ID, payload);",
    "void PROBE_ID;",
    [T("trust-transport")],
  ],
  [
    "trust: the answer of another request is accepted",
    PROTOCOL,
    'if (envelope.requestId !== requestId) return failure("INVALID_MESSAGE");\n    if (!envelope.success) return failure((envelope.error as { code: string }).code, undefined, "host");',
    'if (!envelope.success) return failure((envelope.error as { code: string }).code, undefined, "host");',
    [T("trust-transport")],
  ],
  [
    "trust: a result is not checked against its schema",
    PROTOCOL,
    'if (!validResult(envelope.result)) return failure("INVALID_MESSAGE");',
    "",
    [T("trust-transport")],
  ],
  [
    "trust: the protocol 1 refusal is not read",
    PROTOCOL,
    'refusal.error?.code === "VERSION_UNSUPPORTED"',
    "false",
    [T("trust-transport")],
  ],
  [
    "trust: protocol 2 is not negotiated",
    CONFIG,
    "TRUST_PROTOCOL_VERSIONS: readonly number[] = [1, 2];",
    "TRUST_PROTOCOL_VERSIONS: readonly number[] = [1];",
    [T("trust-transport")],
  ],
  [
    "trust: the diagnostics negotiate protocol 2",
    CONFIG,
    "CLIENT_PROTOCOL_VERSIONS: readonly number[] = [1];",
    "CLIENT_PROTOCOL_VERSIONS: readonly number[] = [1, 2];",
    [T("dual-host")],
  ],
  // What a person is told
  [
    "view: a removal is said to undo signatures",
    VIEW,
    "Assinaturas que já foram feitas ou entregues não são desfeitas.",
    "Assinaturas já feitas ou entregues são desfeitas.",
    [T("options-view")],
  ],
  [
    "view: the native confirmation is not mentioned",
    VIEW,
    "Nada é removido sem essa confirmação.",
    "",
    [T("options-view")],
  ],
  [
    "view: a failed approval says connected",
    VIEW,
    'title: "O site não foi conectado"',
    'title: "Site conectado"',
    [T("options-view")],
  ],
  [
    "view: a declined removal is not said to remain",
    VIEW,
    "O registro no SignPort Desktop continua: ele ainda reconhece o site neste computador.",
    "O site foi removido.",
    [T("options-view")],
  ],
  [
    "view: access removed outside does not refresh the list",
    VIEW,
    "permissions.onRemoved.addListener(() => refresh());",
    "",
    [T("options-view")],
  ],
  [
    "view: access granted outside does not refresh the list",
    VIEW,
    "permissions.onAdded.addListener(() => refresh());",
    "",
    [T("options-view")],
  ],
  // The worker
  [
    "worker: a permission change does not reconcile",
    BACKGROUND,
    "browser.permissions.onRemoved.addListener(reconcile);",
    "",
    [T("boundary")],
  ],
  [
    "worker: start-up does not reconcile",
    BACKGROUND,
    "browser.runtime.onStartup.addListener(reconcile);",
    "",
    [T("boundary")],
  ],
  [
    "worker: the options page is not required",
    BACKGROUND,
    "const request = managementOperation(message, sender, own);",
    "const request = managementOperation(message, { ...sender, id: own.id, url: own.optionsUrl, origin: own.origin, frameId: 0 }, own);",
    [T("boundary")],
  ],
  // The campaign infrastructure (P3-D3, Windows campaign): bounds, worker identity, lifecycle, journal, watchdog
  [
    "bounds: an operation past its deadline is never cut off",
    "tests/browser/bounded.mjs",
    "          reject(error);\n        }, clamped);",
    "          void error;\n        }, clamped);",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "bounds: a person's wait draws the automated budget",
    "tests/browser/bounded.mjs",
    "if (humanDepth === 0) spent += at - mark;",
    "spent += at - mark;",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "bounds: an operation is not clamped to what is left of the scenario",
    "tests/browser/bounded.mjs",
    "Math.min(limitMs, budget.remainingMs())",
    "limitMs",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "bounds: a closed scenario scope still accepts evidence",
    "tests/browser/bounded.mjs",
    "if (!scope.active) {",
    "if (false) {",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "worker: the manifest's worker script is not part of the identity",
    "tests/browser/d3-worker.mjs",
    "return !scriptPath ||",
    "return true ||",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "worker: the first listed worker is used",
    "tests/browser/d3-worker.mjs",
    "const found = matching().at(-1);",
    "const found = context.serviceWorkers().at(0);",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "worker: the runtime id of a handle is not checked",
    "tests/browser/d3-worker.mjs",
    "who?.id !== extensionId ||",
    "false ||",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "worker: the stop is taken as observed without the browser's report",
    "tests/browser/d3-worker.mjs",
    'history.slice(mark).some((entry) => entry.versionId === versionId && entry.status === "stopped"),',
    "true,",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "worker: an earlier execution context counts as restarted",
    "tests/browser/d3-worker.mjs",
    "if (after.epoch !== null) fail(",
    "if (false) fail(",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "run: a timed-out operation leaves its connection in use",
    "tests/browser/d3-run.mjs",
    "if (error instanceof InfrastructureTimeout) {",
    "if (false) {",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "scenarios: access already held satisfies a test that needs the real gesture",
    "tests/browser/d3-scenarios.mjs",
    'if (held === true && (fresh || expect === "DENY"))',
    "if (false)",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "scenarios: the person is asked although the browser already holds the access",
    "tests/browser/d3-scenarios.mjs",
    "if (!existingAccess) await k.operator?.beforePermission({ origin, expect });",
    "await k.operator?.beforePermission({ origin, expect });",
    [CAMPAIGN_BOUNDS],
  ],
  [
    "journal: a line is trusted without its checksum",
    "tests/browser/windows/journal.mjs",
    "if (at !== 12 || checksum(body) !== line.slice(0, 12)) {",
    "if (at !== 12) {",
    [JOURNAL],
  ],
  [
    "journal: an interrupted scenario is reconstructed as passed",
    "tests/browser/windows/journal.mjs",
    '        status: "failed",\n        failures: ["interrupted: the run ended before the scenario completed"],',
    '        status: "passed",\n        failures: [],',
    [JOURNAL],
  ],
  [
    "journal: a person's PASS replaces their FAIL",
    "tests/browser/windows/journal.mjs",
    "if (mayAnswer(data.answers[event.id], event.status))",
    "if (true)",
    [JOURNAL],
  ],
  [
    "watchdog: a silent campaign is not ended",
    "tests/browser/windows/supervisor.mjs",
    "if (silent > silenceMs)",
    "if (false)",
    [JOURNAL],
  ],
  [
    "resume: a failure about the product is run again to look for a pass",
    "tests/browser/windows/groups.mjs",
    'else if (result.status === "failed" && REDO.has(result.classification)) todo.push(id);',
    'else if (result.status === "failed") todo.push(id);',
    [JOURNAL],
  ],
  // Normal close, process ownership, durability of the evidence, official run after a stop, abrupt-end safety
  [
    "close: a browser that is not the campaign's is closed anyway",
    BC,
    "if (!ports.owns())",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "close: an unreadable process list counts as no process",
    BC,
    "if (remaining === 0 && !locked && mainGone) {",
    "if (!remaining && !locked && mainGone) {",
    [CLOSE_STORAGE],
  ],
  [
    "close: a profile still in use counts as released",
    BC,
    "if (remaining === 0 && !locked && mainGone) {",
    "if (remaining === 0 && mainGone) {",
    [CLOSE_STORAGE],
  ],
  [
    "close: the close is proven by the answer of the command, not by the processes",
    BC,
    "if (remaining === 0 && !locked && mainGone) {",
    'if (requested === "answered" || (remaining === 0 && !locked && mainGone)) {',
    [CLOSE_STORAGE],
  ],
  [
    "close: a browser that does not end in time is let through",
    BC,
    "if (elapsed >= exitMs) {",
    "if (false) {",
    [CLOSE_STORAGE],
  ],
  [
    "close: a prefix of another profile's folder is taken for this profile",
    BC,
    'if (next === undefined || next === " " || next === \'"\') {',
    "if (true) {",
    [CLOSE_STORAGE],
  ],
  [
    "close: a dangling lock link is followed and so not seen",
    BC,
    "lstatSync(join(dir, name));",
    "statSync(join(dir, name));",
    [CLOSE_STORAGE],
  ],
  [
    "official run: allowed after a stop condition",
    "tests/browser/windows/groups.mjs",
    "if (data.stopCondition || diagnostic?.stopCondition)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "official run: a second run without --resume is allowed",
    "tests/browser/windows/groups.mjs",
    "if (data.runs.length > 0 && !resume)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "journal: a partial write is accepted as a line",
    JR,
    "if (written !== bytes.length)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  ["journal: a broken journal keeps writing later lines", JR, "if (broken) return event;", "", [CLOSE_STORAGE]],
  [
    "journal: the campaign is not told that the journal broke",
    JR,
    "onBroken(broken);",
    "void broken;",
    [CLOSE_STORAGE],
  ],
  [
    "supervisor: a storage failure message is ignored",
    SV,
    'else if (message?.type === "storage-failure")',
    'else if (false && message?.type === "storage-failure")',
    [CLOSE_STORAGE],
  ],
  [
    "supervisor: the storage probe never fails the run",
    SV,
    "if (failedProbes >= probeFailures)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "abrupt: an extra approval after the crash is not a widening",
    "tests/browser/d3-abrupt.mjs",
    'verdict: widened.length > 0 ? "widened"',
    'verdict: false ? "widened"',
    [CLOSE_STORAGE],
  ],
  [
    "persistence: the reading of the page is not recorded under its name",
    "tests/browser/d3-scenarios.mjs",
    'seen.sites = await note("ui-connected-state"',
    'seen.sites = await note("ui-connected-state-moved"',
    [CLOSE_STORAGE],
  ],
  [
    "operations: a failed operation is not reported to the journal",
    "tests/browser/bounded.mjs",
    'settled("error", String(error?.message ?? error).slice(0, 160));',
    "",
    [CLOSE_STORAGE],
  ],
  [
    "close: processes that cannot be seen at the start are accepted",
    BC,
    "if (initial === null || initial === 0)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "close: the main process may still be alive",
    BC,
    "const mainGone = ports.mainGone ? ports.mainGone() : true;",
    "const mainGone = true;",
    [CLOSE_STORAGE],
  ],
  [
    "close: the endpoint is not checked to be the campaign's browser",
    BC,
    "if (ports.endpointIsOwn && !(await ports.endpointIsOwn()))",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "official run: a stop condition of a diagnostic run is ignored",
    "tests/browser/windows/groups.mjs",
    "if (data.stopCondition || diagnostic?.stopCondition)",
    "if (data.stopCondition)",
    [CLOSE_STORAGE],
  ],
  [
    "official run: a failed evidence storage is ignored",
    "tests/browser/windows/groups.mjs",
    "if (storageFailed)",
    "if (false)",
    [CLOSE_STORAGE],
  ],
  [
    "abrupt: an unreadable property is taken as safe",
    "tests/browser/d3-abrupt.mjs",
    "if (unreadable) return",
    "if (false) return",
    [CLOSE_STORAGE],
  ],
  // What a person saw of the native prompt (W05-W08), and the refusal before any grant
  [
    "human: no gesture is needed",
    JR,
    "item.gestureRequested === true && item.accessHeldBefore === false",
    "item.accessHeldBefore === false",
    [HUMAN],
  ],
  [
    "human: access already held is accepted",
    JR,
    "item.gestureRequested === true && item.accessHeldBefore === false",
    "item.gestureRequested === true",
    [HUMAN],
  ],
  ["human: conflicting accounts pass", JR, "accounts.size !== 1 ||", "", [HUMAN]],
  ["human: a step never given counts", JR, " || !seen.every((event) => instructed(event.step))", "", [HUMAN]],
  [
    "human: an account of another attempt counts",
    JR,
    `e.scenario === scenario && \`\${e.of?.runId}|\${e.of?.attempt}\` === bound`,
    "e.scenario === scenario",
    [HUMAN],
  ],
  [
    "human: the gesture of another attempt counts",
    JR,
    `filter((item) => \`\${item.runId}|\${item.attempt}\` === bound);`,
    "filter(() => true);",
    [HUMAN],
  ],
  ["human: a diagnostic instruction is taken", JR, 'event.mode === "official" &&', "", [HUMAN]],
  ["human: an instruction of another campaign is taken", JR, "event.nonce === nonce &&", "", [HUMAN]],
  ["human: an instruction of another candidate is taken", JR, "event.candidate === candidate &&", "", [HUMAN]],
  ["human: a step of two runs is guessed", JR, "if (runs.length > 1)", "if (false)", [HUMAN]],
  ["human: any prompt value is recorded", JR, "if (!PROMPT_SEEN.includes(prompt))", "if (false)", [HUMAN]],
  ["human: any action value is recorded", JR, "if (!PROMPT_ACTIONS.includes(action))", "if (false)", [HUMAN]],
  ["human: a prompt not seen passes", LIB, 'seen?.prompt === "yes" && ', "", [HUMAN]],
  ["human: any action passes", LIB, "row.human.actions.includes(seen.action)", "true", [HUMAN]],
  [
    "human: the result alone passes the row",
    LIB,
    "return humanSeen(row, confirmed) ? STATUS.PASS : STATUS.HUMAN_REQUIRED;",
    "return STATUS.PASS;",
    [HUMAN],
  ],
  ["matrix: W05 needs no account", MX, "[ID.probe], { human: allowed }),", "[ID.probe]),", [HUMAN]],
  ["matrix: W06 needs no account", MX, "    human: allowed,\n", "", [HUMAN]],
  [
    "matrix: W07 needs no account",
    MX,
    "[ID.probe, STEP.probeGranted], { human: allowed }),",
    "[ID.probe, STEP.probeGranted]),",
    [HUMAN],
  ],
  ["matrix: W08 needs no account", MX, "    human: refused,\n", "", [HUMAN]],
  ["refusal: an unreadable line is ignored", GR, "rejected > 0 || ", "", [HUMAN]],
  ["refusal: an earlier request is ignored", GR, "events.some((event) => ASKED.has(event.kind))", "false", [HUMAN]],
  [
    "refusal: it is not run before the grants",
    "tests/browser/d3-run.mjs",
    "auto.filter((s) => s.preGrant)) {",
    "[]) {",
    [HUMAN],
  ],
  ["refusal: it also runs in the shared profile", "tests/browser/d3-run.mjs", "!scenario.preGrant && ", "", [HUMAN]],
  ["refusal: the step is not marked", "tests/browser/windows/steps.mjs", "    preGrant: true,\n", "", [HUMAN]],
  [
    "campaign: the mode of a journal is not passed on to its reduction",
    JR,
    "reduceJournal(readJournal(file).events, { nonce, candidate, mode });",
    "reduceJournal(readJournal(file).events, { nonce, candidate });",
    [CLOSE_STORAGE],
  ],
];

/**
 * Mutants that were examined and are equivalent: no test can tell them from the original, because the code that they
 * change cannot matter. They are listed, not hidden, and they are not run.
 */
export const EQUIVALENT = [
  [
    "manager: the host is asked about an instance that storage names",
    "In revoke the approval is deleted (step 1) before the host is asked (step 4), so storage never has an instance to name: the host's own answer is the only one available. The behaviour is pinned by the test that makes storage and host disagree.",
  ],
];

function occurrences(text, needle) {
  let count = 0;
  for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + needle.length)) count += 1;
  return count;
}

/** Every anchor must occur exactly once, or a mutant would silently not be what it says. */
export function check() {
  const bad = MUTANTS.filter(([, file, original]) => occurrences(readFileSync(file, "utf8"), original) !== 1);
  for (const [name, file, original] of bad) {
    console.error(
      `mutant '${name}': anchor found ${occurrences(readFileSync(file, "utf8"), original)} times in ${file}`,
    );
  }
  return bad.length === 0;
}

function run(tests) {
  return spawnSync("pnpm", ["exec", "vitest", "run", ...tests], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export function main() {
  if (!check()) process.exit(1);
  if (process.argv.includes("--check")) {
    console.log(`${MUTANTS.length} anchors found`);
    return;
  }
  const baseline = run([...new Set(MUTANTS.flatMap(([, , , , tests]) => tests))]);
  if (baseline.status !== 0) {
    console.error(`the tests fail without any mutant:\n${baseline.stdout}\n${baseline.stderr}`);
    process.exit(1);
  }
  let killed = 0;
  const survivors = [];
  for (const [name, file, original, mutant, tests] of MUTANTS) {
    const source = readFileSync(file, "utf8");
    try {
      writeFileSync(
        file,
        source.replace(original, () => mutant),
      );
      const result = run(tests);
      if (result.status !== 0) {
        killed += 1;
        console.log(`mutant killed   ${name}`);
      } else {
        survivors.push(name);
        console.log(`mutant SURVIVED ${name}`);
      }
    } finally {
      writeFileSync(file, source);
    }
  }
  console.log(
    `${killed}/${MUTANTS.length} mutants killed; ${EQUIVALENT.length} examined and equivalent: ${EQUIVALENT.map(([name]) => name).join("; ")}`,
  );
  if (survivors.length > 0) process.exit(1);
}

if (isMain(import.meta.url)) main();
