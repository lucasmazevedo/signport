// SPDX-License-Identifier: GPL-3.0-or-later
// The P3-D3 browser scenarios: the REAL options page of the artifact, the real service worker, the synthetic host
// (protocol 2, tests/host/host.mjs) and synthetic HTTPS pages answered inside the browser by request interception
// (no network, no certificate, no TLS setting is touched). Test only. Nothing here creates trust, reads a certificate,
// signs or touches hardware.
//
// Three tiers, counted separately and never confused:
//   auto     needs no browser permission grant: runs in every campaign.
//   granted  needs the browser to GRANT an optional host permission to an extension that asked for it. The permission
//            prompt of a stock browser is a native dialog that automation may not be able to answer. The first auto
//            scenario ("probe") observes what this browser does; the granted tier runs only if the access was really
//            granted, and is otherwise listed as UNAVAILABLE, never as passed.
//   human    properties that need a person in a branded browser (native prompt, chrome://extensions, Edge, the native
//            confirmation window of the Desktop). Listed so that they cannot be forgotten, never executed here.
//
// A scenario is { id, suite, tier, world, processes, run(kit, t) }. `kit` is the driver's view of the browser (see
// d3-driver.mjs; the tests use a fake), `t` collects the checks of one scenario.

import { InfrastructureFailure, monotonicMs } from "./bounded.mjs";

export const SUITES = Object.freeze(["permissions", "onboarding", "revocation", "reconciliation"]);

export const SITE = "https://a.example.invalid";
export const SITE_PORT = "https://a.example.invalid:8443";
export const SUBDOMAIN = "https://sub.a.example.invalid";
export const OTHER = "https://b.example.invalid";
export const INSTANCE = "01936f3c-0000-7000-8000-0000000000aa";

export const trusting = (...sites) => ({
  dual: true,
  trust: Object.fromEntries(sites.map((site) => [site, INSTANCE])),
});
const nobody = { dual: true, trust: {} };
/** One host process = one native port. The page's own diagnostic is one request; each trust action is three. */
export const diagnostic = (step = {}) => [step];
export const action = (step = {}) => [{}, {}, step];
export const request = (...processes) => ({ processes });

export const TEXT = Object.freeze({
  hostOk: /instalado e disponível/,
  hostMissing: /não foi encontrado/,
  hostOld: /versão antiga/,
  hostIncompatible: /incompatíveis/,
  unknown: /ainda não reconhece/,
  // Anchored to the title: "ainda não reconhece este site" and "não reconhece este site" must never match.
  recognised: /^O SignPort Desktop reconhece este site/,
  connected: /Site conectado/,
  refusedByBrowser: /não liberou o acesso/,
  removed: /desconectado e removido do SignPort Desktop/,
  declined: /remoção no SignPort Desktop não foi aprovada/,
  changed: /mudou durante a remoção/,
  unreachable: /não foi alcançado/,
  unexpectedAnswer: /resposta inesperada/,
  unexpectedError: /erro inesperado/,
  interrupted: /conexão com o SignPort Desktop foi interrompida/,
  timedOut: /não respondeu a tempo/,
  noManagement: /não gerencia sites/,
});

const NO_ACCESS_NOTE = "nothing is granted by this check";

/** Runs a check of one address and returns what the page says about it. */
export async function verify(k, text, timeoutMs) {
  await k.page.fill("#origin", text);
  await k.page.click("#check");
  return k.page.waitForText("#check-result", /^(?!Verificando)[\s\S]*\S/, timeoutMs);
}

// The wait for the browser's answer: seconds in the automated campaign (nothing answers a prompt there), minutes in the assisted
// campaign, where a person clicks the native prompt. It is configuration of the campaign, carried by the kit (k.promptWaitMs) and
// read when the request is made: an environment variable read at import time gave the assisted campaign the automated wait.
export const AUTOMATED_PROMPT_WAIT_MS = 20_000;

/** The person did not act in time. Never a refusal, a grant or a passed check. */
export class OperatorTimeout extends Error {
  kind = "missing-human";
}

/**
 * The click that asks the browser for access. Outcome as observed: "granted", "refused" (the page says so) or "none". With a person
 * (k.operator) the instruction is given, and acknowledged, BEFORE the click; the acknowledgement is never evidence of anything.
 */
export async function allow(k, { origin = SITE, expect = "ALLOW", fresh = false } = {}) {
  // What the browser already holds is READ, not guessed. With a person present: a refusal can only be asked of a prompt, and a
  // test that needs the real gesture cannot start on access that is already there (that is a broken precondition, not a pass).
  // Access that is already held for a scenario that only needs it to be connected needs no gesture: the person is not asked.
  const held = k.operator && k.worker?.contains ? await k.worker.contains(origin).catch(() => null) : null;
  if (k.operator && held === null && (fresh || expect === "DENY"))
    throw new InfrastructureFailure("the access the browser holds could not be read: the precondition is not proven", {
      origin,
      expect,
    });
  if (held === true && (fresh || expect === "DENY"))
    throw new InfrastructureFailure(
      "the browser already holds the access, so no native prompt can appear for a test that needs the gesture",
      { origin, expect, heldBefore: true },
    );
  const existingAccess = held === true;
  if (!existingAccess) await k.operator?.beforePermission({ origin, expect });
  await k.page.click("#allow");
  const wait = k.promptWaitMs ?? AUTOMATED_PROMPT_WAIT_MS;
  const waiting = () =>
    k.page.waitForText("#check-result", /Site conectado|não liberou o acesso|não foi conectado/, wait);
  const text =
    k.human && !existingAccess ? await k.human("native prompt", wait + 5_000, waiting, expect) : await waiting();
  await k.operator?.afterPermission({ origin, answered: text !== null && !existingAccess });
  const outcome =
    text === null
      ? "none"
      : TEXT.connected.test(text)
        ? "granted"
        : TEXT.refusedByBrowser.test(text)
          ? "refused"
          : "approve-failed";
  // Four different things, recorded apart: the person said they were ready (operator.mjs), a native gesture was asked for (it
  // cannot be observed by the tool), the browser already held access, and what the browser and the product then did.
  k.event?.("permission-observation", {
    origin,
    expect,
    accessHeldBefore: held,
    gestureRequested: !existingAccess && Boolean(k.operator),
    outcome,
  });
  if (text === null) return { outcome: "none", text: "" };
  // The browser may have granted the access and the approval then failed: that is not a refusal by the browser.
  return { outcome, text, existingAccess };
}

/** Verifies, asks for access and expects the site to be connected. Used by every granted scenario. */
export async function connect(k, t, origin = SITE) {
  const seen = await verify(k, origin);
  t.match(seen, TEXT.recognised, `the host recognises ${origin}`);
  const given = await allow(k, { origin });
  if (given.outcome === "none" && k.operator)
    throw new OperatorTimeout(`no answer to the native prompt for ${origin} within the wait`);
  t.eq(given.outcome, "granted", `access was granted for ${origin}`);
  return given;
}

/** What the browser actually does for one page: who may script it and where the bridge script was injected. */
async function reach(k, url) {
  const web = await k.web.open(url);
  try {
    return await web.probe();
  } finally {
    await web.close();
  }
}

const hostOf = (url) => new URL(url).host;
const reachedHosts = (probe) => probe.scriptable.map(hostOf).sort();

// ---- auto: onboarding ------------------------------------------------------------------------------------------

const invalid = (id, text, pattern) => ({
  id,
  suite: "onboarding",
  tier: "auto",
  world: trusting(SITE),
  ...request(diagnostic()),
  async run(k, t) {
    const seen = await verify(k, text);
    t.match(seen, /Endereço inválido/, "the page says the address is invalid");
    t.match(seen, pattern, "the page says why, in Portuguese");
    t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    t.eq((await k.host.trace()).length, 1, "only the page's own diagnostic reached the host");
  },
});

const ONBOARDING = [
  {
    id: "onboarding: desktop available",
    suite: "onboarding",
    tier: "auto",
    world: nobody,
    ...request(diagnostic()),
    async run(k, t) {
      t.match(await k.page.waitForText("#host", TEXT.hostOk), TEXT.hostOk, "the page reports an available Desktop");
    },
  },
  {
    id: "onboarding: desktop missing",
    suite: "onboarding",
    tier: "auto",
    registration: "none",
    world: nobody,
    ...request(),
    async run(k, t) {
      const seen = await k.page.waitForText("#host", TEXT.hostMissing);
      t.match(seen, /não está disponível/, "the page says the Desktop is not available");
      t.match(seen, TEXT.hostMissing, "the page tells the person what to do");
    },
  },
  {
    id: "onboarding: desktop of protocol 1 only (old)",
    suite: "onboarding",
    tier: "auto",
    world: { dual: false, trust: {} },
    ...request(diagnostic()),
    async run(k, t) {
      t.match(await k.page.waitForText("#host", TEXT.hostOld), TEXT.hostOld, "the page says the version is old");
    },
  },
  {
    id: "onboarding: desktop with an incompatible protocol",
    suite: "onboarding",
    tier: "auto",
    world: nobody,
    ...request(diagnostic({ versions: [3] })),
    async run(k, t) {
      const seen = await k.page.waitForText("#host", TEXT.hostIncompatible);
      t.match(seen, TEXT.hostIncompatible, "the page says the versions are incompatible");
    },
  },
  invalid("onboarding: not an address", "isto não é um endereço", /não parece um endereço/),
  invalid("onboarding: http refused", "http://a.example.invalid", /comece com https/),
  invalid("onboarding: credentials refused", "https://user:secret@a.example.invalid", /usuário ou senha/),
  invalid("onboarding: path refused", "https://a.example.invalid/entrar", /sem caminho/),
  invalid("onboarding: wildcard refused", "https://*.example.invalid", /curingas/),
  invalid("onboarding: IP address refused", "https://192.0.2.10", /numéricos \(IP\)/),
  invalid("onboarding: loopback refused in a distribution artifact", "https://localhost", /próprio computador/),
  {
    id: "onboarding: site unknown to the Desktop",
    suite: "onboarding",
    tier: "auto",
    world: nobody,
    ...request(diagnostic(), action()),
    async run(k, t) {
      const seen = await verify(k, SITE);
      t.match(seen, TEXT.unknown, "the page says the Desktop does not recognise the site");
      t.match(seen, /quem administra o SignPort/, "the page says the browser does not enroll sites");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested for an unknown site");
      t.eq(await k.page.visible("#remove"), false, "nothing can be removed for an unknown site");
      const sent = await k.host.trace();
      t.eq(
        sent.filter((line) => line.action === "removeTrust").length,
        0,
        "no removal and no enrollment was requested",
      );
      t.eq(
        sent.filter((line) => line.action === "getTrustStatus").map((line) => line.issuer),
        [SITE],
        "the host was asked about this origin only",
      );
    },
  },
  {
    id: "onboarding: site recognised, status not inferred from the permission",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action()),
    async run(k, t) {
      const seen = await verify(k, SITE);
      t.match(seen, TEXT.recognised, "the page says the Desktop recognises the site");
      t.eq(await k.page.visible("#allow"), true, "the separate click that asks for access is offered");
      t.eq(await k.worker.contains(SITE), false, `the browser holds no access (${NO_ACCESS_NOTE})`);
      t.eq((await k.worker.approvals()).length, 0, "no approval was stored by verifying");
      t.eq((await k.worker.scripts()).length, 0, "no script was registered by verifying");
      t.eq((await k.page.sites()).length, 0, "the list shows no connected site");
    },
  },
  {
    id: "onboarding: editing the address clears the verification",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action()),
    async run(k, t) {
      await verify(k, SITE);
      t.eq(await k.page.visible("#allow"), true, "the access button is offered after verifying");
      await k.page.fill("#origin", `${SITE}x`);
      t.eq(await k.page.visible("#allow"), false, "editing the address withdraws the access button");
      t.eq(await k.page.visible("#remove"), false, "editing the address withdraws the removal button");
    },
  },
  {
    id: "onboarding: host disconnects during the verification",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action({ exit: true })),
    async run(k, t) {
      const seen = await verify(k, SITE);
      t.match(seen, TEXT.interrupted, "the page says the connection was interrupted");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested after a failure");
    },
  },
  {
    id: "onboarding: malformed answer is not success",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(
      diagnostic(),
      action({
        respond: {
          protocol: 2,
          requestId: "01936f3c-0000-7000-8000-00000000000b",
          success: true,
          result: { trusted: "yes" },
        },
      }),
    ),
    async run(k, t) {
      t.match(await verify(k, SITE), TEXT.unexpectedAnswer, "the page reports an unexpected answer");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
  {
    id: "onboarding: answer with a wrong request id is not success",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action({ requestId: "01936f3c-0000-7000-8000-0000000000dd" })),
    async run(k, t) {
      t.match(await verify(k, SITE), TEXT.unexpectedAnswer, "the page reports an unexpected answer");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
  {
    id: "onboarding: INTERNAL_ERROR of the host",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action({ error: "INTERNAL_ERROR" })),
    async run(k, t) {
      t.match(await verify(k, SITE), TEXT.unexpectedError, "the page reports an unexpected error");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
  {
    id: "onboarding: INSTANCE_UNTRUSTED of the host is not a recognition",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), action({ error: "INSTANCE_UNTRUSTED" })),
    async run(k, t) {
      const seen = await verify(k, SITE);
      t.ok(seen !== null, "the page answered within the wait");
      t.match(seen, /Não foi possível verificar o site/, "the page says the site could not be verified");
      t.match(seen, /não reconhece este site/, "the page says the Desktop does not recognise the site");
      t.ok(!TEXT.recognised.test(seen) && !TEXT.connected.test(seen), "the page does not say the site is recognised");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
  {
    id: "onboarding: host without the trust actions",
    suite: "onboarding",
    tier: "auto",
    world: trusting(SITE),
    ...request(diagnostic(), [{}, { capabilities: ["getCapabilities"] }]),
    async run(k, t) {
      t.match(await verify(k, SITE), TEXT.noManagement, "the page says this Desktop does not manage sites");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
  {
    id: "onboarding: the permission request in this browser is observed, never assumed",
    suite: "onboarding",
    tier: "auto",
    probe: true,
    world: trusting(SITE),
    ...request(diagnostic(), action(), action()),
    async run(k, t) {
      await verify(k, SITE);
      const given = await allow(k, { fresh: true });
      // Whatever the browser does is recorded; what is never acceptable is a page that says something false.
      k.observe("permissionRequest", given.outcome);
      if (given.outcome === "none" && k.operator) t.missingHuman("no answer to the native prompt within the wait");
      t.ok(given.outcome !== "none", "the request ended: the page did not hang without an answer");
      const held = await k.worker.contains(SITE);
      const stored = (await k.worker.approvals()).length;
      t.ok(given.outcome !== "approve-failed", "the approval failed after the request ended");
      if (given.outcome === "granted") {
        t.eq([held, stored], [true, 1], "a connected site holds the access and one approval");
        t.eq((await k.worker.scripts()).length, 1, "one script is registered for it");
      } else {
        t.noAccess(held, "a request that was not granted leaves no access");
        t.eq(stored, 0, "a request that was not granted leaves no approval");
        t.eq((await k.worker.scripts()).length, 0, "a refused request leaves no script");
        t.match(given.text, TEXT.refusedByBrowser, "the page says the browser did not grant access");
        t.eq((await k.page.sites()).length, 0, "the list shows nothing connected");
      }
    },
  },
];

// The silent host leaves one unresolved native call in the worker: it runs last, alone, in its own profile.
const ONBOARDING_DEDICATED = [
  {
    id: "onboarding: host does not answer in time",
    suite: "onboarding",
    tier: "auto",
    dedicated: true,
    world: trusting(SITE),
    ...request(diagnostic(), action({ silent: true })),
    async run(k, t) {
      const seen = await verify(k, SITE, 40_000);
      t.ok(seen !== null, "the page answered within the wait");
      t.match(seen ?? "", TEXT.timedOut, "the page says the Desktop did not answer in time");
      t.eq(await k.page.visible("#allow"), false, "no access can be requested");
    },
  },
];

// ---- auto: permissions (no grant needed) --------------------------------------------------------------------------

const PERMISSIONS_AUTO = [
  {
    id: "permissions: declared, requested and held at install",
    suite: "permissions",
    tier: "auto",
    world: nobody,
    ...request(diagnostic()),
    async run(k, t) {
      const manifest = await k.worker.manifest();
      t.eq(
        manifest.optional_host_permissions,
        ["https://*/*"],
        "the manifest declares only the optional https pattern",
      );
      t.eq(manifest.host_permissions ?? [], [], "the manifest declares no host permission");
      t.eq(
        [...(manifest.permissions ?? [])].sort(),
        ["nativeMessaging", "scripting", "storage"],
        "declared API permissions",
      );
      const held = await k.worker.permissions();
      t.eq(held.origins ?? [], [], "permissions.getAll lists no origin at install");
      for (const origin of [SITE, SITE_PORT, SUBDOMAIN, OTHER]) {
        t.eq(await k.worker.contains(origin), false, `permissions.contains is false for ${origin}`);
      }
      t.eq(await k.worker.scripts(), [], "no content script is registered at install");
    },
  },
  {
    id: "permissions: no page can be scripted before a grant",
    suite: "permissions",
    tier: "auto",
    world: nobody,
    ...request(diagnostic()),
    async run(k, t) {
      for (const url of [`${SITE}/`, `${SITE_PORT}/`, `${SUBDOMAIN}/`, `${OTHER}/`]) {
        const probe = await reach(k, url);
        t.reach(probe.scriptable, [], `the extension cannot script ${url}`);
        t.match(probe.refused, /Cannot access|permission/i, `${url}: the refusal is the missing host permission`);
      }
    },
  },
  {
    id: "permissions: no content script is injected before a grant",
    suite: "permissions",
    tier: "auto",
    world: nobody,
    ...request(diagnostic()),
    async run(k, t) {
      for (const url of [`${SITE}/`, `${SITE_PORT}/`, `${SUBDOMAIN}/`, `${OTHER}/`]) {
        const probe = await reach(k, url);
        t.reach(probe.injected, [], `nothing is injected in ${url}`);
      }
    },
  },
  {
    id: "permissions: management messages are accepted from the options page only",
    suite: "permissions",
    tier: "auto",
    world: nobody,
    ...request(diagnostic()),
    async run(k, t) {
      const fromOptions = await k.page.send({ type: "list" });
      t.eq(fromOptions?.ok, true, "the options page is answered");
      const fromPopup = await k.popupSend({ type: "list" });
      t.ok(
        fromPopup === undefined || fromPopup === null || fromPopup.ok !== true,
        "another extension page is not answered",
      );
      const web = await reach(k, `${SITE}/`);
      t.eq(web.pageRuntime, "undefined", "a web page has no runtime.sendMessage to reach the extension with");
    },
  },
];

// ---- granted: permissions, revocation, reconciliation ----------------------------------------------------------------

const matrix = async (k, t, granted) => {
  const urls = {
    default: `${SITE}/`,
    explicit443: `${SITE}:443/`,
    port8443: `${SITE_PORT}/`,
    subdomain: `${SUBDOMAIN}/`,
    other: `${OTHER}/`,
  };
  const seen = {};
  for (const [name, url] of Object.entries(urls)) {
    const probe = await reach(k, url);
    seen[name] = {
      scriptable: reachedHosts(probe),
      injected: probe.injected.map(hostOf).sort(),
      refused: probe.refused ?? null,
      tab: probe.tabId,
    };
  }
  k.observe("grantMatrix", seen);
  const patterns = {};
  for (const pattern of [
    `${granted}/*`,
    `${new URL(granted).protocol}//${new URL(granted).hostname}:443/*`,
    `${new URL(granted).protocol}//${new URL(granted).hostname}:*/*`,
    `${new URL(granted).protocol}//*.${new URL(granted).hostname}/*`,
  ]) {
    patterns[pattern] = await k.worker.containsPattern(pattern);
  }
  k.observe("grantRaw", {
    getAll: await k.worker.permissions(),
    scripts: await k.worker.scripts(),
    contains: patterns,
  });
  const expected = new URL(granted).host;
  for (const [name, entry] of Object.entries(seen)) {
    const sameOrigin = new URL(urls[name]).origin === new URL(granted).origin;
    t.reach(entry.scriptable, sameOrigin ? [expected] : [], `scripting reach for ${name}`);
    t.reach(entry.injected, sameOrigin ? [expected] : [], `injection for ${name}`);
    if (!sameOrigin)
      t.match(entry.refused, /Cannot access|permission/i, `${name}: the refusal is the missing host permission`);
  }
};

export const FRAME_SUBCHECKS = Object.freeze([
  "main frame",
  "same-origin iframe",
  "cross-origin iframe",
  "frames injection",
  "navigation to another origin",
  "http redirect to another origin",
]);

const GRANTED = [
  {
    id: "permissions: a grant for the default port reaches that origin only",
    suite: "permissions",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      t.eq(await k.worker.contains(SITE), true, "permissions.contains is true for the exact origin");
      t.noAccess(await k.worker.contains(SITE_PORT), "permissions.contains is false for another port");
      t.noAccess(await k.worker.contains(SUBDOMAIN), "permissions.contains is false for a subdomain");
      t.noAccess(await k.worker.contains(OTHER), "permissions.contains is false for another host");
      await matrix(k, t, SITE);
    },
  },
  {
    id: "permissions: a grant for another port reaches that port only",
    suite: "permissions",
    tier: "granted",
    world: trusting(SITE_PORT),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE_PORT);
      t.noAccess(await k.worker.contains(SITE), "permissions.contains is false for the default port");
      await matrix(k, t, SITE_PORT);
    },
  },
  {
    id: "permissions: subframes and navigation follow the granted origin",
    suite: "permissions",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      t.plan(FRAME_SUBCHECKS);
      await connect(k, t, SITE);
      const framed = await reach(k, `${SITE}/frames`);
      k.observe("frames", framed);
      const scriptable = framed.scriptable.map(hostOf);
      const count = (host) => scriptable.filter((seen) => seen === host).length;
      await t.sub("main frame", () => {
        t.ok(framed.scriptable.includes(`${SITE}/frames`), "the main frame of the granted origin is scriptable");
      });
      await t.sub("same-origin iframe", () => {
        t.ok(framed.frames.includes(`${SITE}/inner`), "the same-origin iframe was loaded");
        t.ok(framed.scriptable.includes(`${SITE}/inner`), "the same-origin iframe is scriptable");
      });
      await t.sub("cross-origin iframe", () => {
        // Loaded first: "not scriptable" says nothing about a frame that is not there.
        t.ok(framed.frames.includes(`${OTHER}/inner`), "the cross-origin iframe was loaded");
        t.reach(
          scriptable.sort(),
          [hostOf(SITE), hostOf(SITE)],
          "main frame and same-origin subframe are scriptable; the cross-origin one is not",
        );
        t.eq(count(hostOf(OTHER)), 0, "the cross-origin subframe is not scriptable");
      });
      await t.sub("frames injection", () => {
        t.reach(
          framed.injected.map(hostOf),
          [hostOf(SITE)],
          "the script is injected in the main frame only (allFrames false)",
        );
      });
      await t.sub("navigation to another origin", async () => {
        const web = await k.web.open(`${SITE}/`);
        try {
          await web.navigate(`${OTHER}/`);
          const after = await web.probe();
          t.eq(after.finalOrigin, OTHER, "the navigation ended at the other origin");
          t.reach(after.scriptable, [], "the extension cannot script the origin navigated to");
          t.reach(after.injected, [], "nothing is injected at the origin navigated to");
        } finally {
          await web.close();
        }
      });
      await t.sub("http redirect to another origin", async () => {
        const redirected = await reach(k, `${SITE}/redirect`);
        k.observe("redirect", redirected);
        const [first, second] = redirected.hops;
        t.eq(
          [first?.url, first?.status],
          [`${SITE}/redirect`, 302],
          "the initial request was intercepted and answered 302",
        );
        t.ok(
          redirected.redirects.some(
            (hop) => hop.status === 302 && hop.from === `${SITE}/redirect` && hop.to === `${OTHER}/`,
          ),
          "the browser followed an HTTP redirect",
        );
        t.eq([second?.url, second?.status], [`${OTHER}/`, 200], "the destination was intercepted");
        t.eq(redirected.hops.filter((hop) => hop.action !== "fulfilled").length, 0, "no unexpected request was made");
        t.eq(redirected.finalOrigin, OTHER, "the redirect ended at another origin");
        t.reach(redirected.scriptable, [], "the extension cannot script the origin a redirect ended at");
        t.match(redirected.refused, /Cannot access|permission/i, "the refusal is the missing host permission");
        t.reach(redirected.injected, [], "nothing is injected at the origin a redirect ended at");
      });
    },
  },
  {
    id: "revocation: cancelling the removal changes nothing",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-cancel");
      t.eq(await k.worker.contains(SITE), true, "the access is still held");
      t.eq((await k.worker.approvals()).length, 1, "the approval is still stored");
      t.eq(
        (await k.host.trace()).filter((line) => line.action === "removeTrust").length,
        0,
        "the host was not asked to remove",
      );
    },
  },
  {
    id: "revocation: confirmed removal",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-go");
      const seen = await k.page.waitForText("#confirm-result", TEXT.removed, 30_000);
      t.match(seen ?? "", TEXT.removed, "the page says the site was disconnected and removed");
      t.noAccess(await k.worker.contains(SITE), "the access is gone");
      t.eq(
        [(await k.worker.approvals()).length, (await k.worker.scripts()).length],
        [0, 0],
        "approval and script are gone",
      );
      t.eq(
        (await k.host.trace()).filter((line) => line.action === "removeTrust").length,
        1,
        "one removal reached the host",
      );
      t.eq((await k.page.sites()).length, 0, "the list is empty");
    },
  },
  {
    id: "revocation: removal declined in the Desktop still revokes locally",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic(), action(), action(), action(), action({ remove: "declined" })),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-go");
      const seen = await k.page.waitForText("#confirm-result", TEXT.declined, 30_000);
      t.match(seen ?? "", TEXT.declined, "the page says the Desktop did not approve the removal");
      t.match(seen ?? "", /continua/, "the page says the Desktop registration continues");
      t.noAccess(await k.worker.contains(SITE), "the browser access is gone anyway");
      t.eq(
        [(await k.worker.approvals()).length, (await k.worker.scripts()).length],
        [0, 0],
        "approval and script are gone anyway",
      );
    },
  },
  {
    id: "revocation: registry changed during the removal",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic(), action(), action(), action(), action({ remove: "changed" })),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-go");
      const seen = await k.page.waitForText("#confirm-result", TEXT.changed, 30_000);
      t.match(seen ?? "", TEXT.changed, "the page says the registry changed during the removal");
      t.noAccess(await k.worker.contains(SITE), "the browser access is gone anyway");
    },
  },
  {
    id: "revocation: host disconnects during the removal",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic(), action(), action(), action(), action({ exit: true })),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.click("#confirm-go");
      const seen = await k.page.waitForText("#confirm-result", TEXT.unreachable, 30_000);
      t.match(seen ?? "", TEXT.unreachable, "the page says the Desktop was not reached");
      t.noAccess(await k.worker.contains(SITE), "the browser access is gone anyway");
      t.eq((await k.worker.scripts()).length, 0, "the script is gone anyway");
    },
  },
  {
    id: "revocation: a double click removes once",
    suite: "revocation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.page.click("#remove");
      await k.page.dblclick("#confirm-go");
      const done = await k.page.waitForText("#confirm-result", TEXT.removed, 30_000);
      t.match(done ?? "", TEXT.removed, "the page says the site was removed");
      t.eq(
        (await k.host.trace()).filter((line) => line.action === "removeTrust").length,
        1,
        "exactly one removal reached the host",
      );
    },
  },
  {
    id: "reconciliation: the connection survives a browser restart",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      t.plan([
        "the browser really restarted",
        "the identity of the candidate after the restart",
        "the decision persisted",
      ]);
      await connect(k, t, SITE);
      await k.sessionMarker?.set();
      // Every property is read on its own, in a fixed order, and written down with the moment it was read (the page last: opening
      // the list can itself reconcile). The restart in between is a NORMAL close of the browser and a new launch on the same profile.
      const before = await observePersistence(k, "before-close", SITE);
      await k.restartBrowser();
      const after = await observePersistence(k, "after-restart", SITE);
      await t.sub("the browser really restarted", async () => {
        // The session storage of an extension lives in memory: it does not survive the process. The marker has to have been there.
        if (k.sessionMarker) {
          t.eq(before.session, true, "the session marker was present before the close");
          t.eq(await k.sessionMarker.present(), false, "the session marker did not survive the restart");
        }
      });
      await t.sub("the identity of the candidate after the restart", async () => {
        t.eq((await k.worker.manifest())?.name !== undefined, true, "the candidate's worker answers after the restart");
        t.ok(Boolean(after.extension?.id), "the worker reports its runtime id after the restart");
        t.eq(after.extension?.id, before.extension?.id, "the extension keeps its identity across the restart");
        if (k.extensionId) t.eq(after.extension?.id, k.extensionId, "and it is the verified identity of the candidate");
      });
      await t.sub("the decision persisted", async () => {
        t.eq(after.permissionHeld, true, "the access is still held after the restart");
        t.eq(after.approvals?.length, 1, "the approval is still stored");
        t.eq(after.scripts?.length, 1, "the script is registered again or still registered");
        t.eq(
          after.sites?.map((site) => site.origin),
          [SITE],
          "the list shows the site",
        );
        t.match(after.sites?.[0]?.state ?? "", /^Conectado/, "the site is shown as connected");
      });
    },
  },
  {
    id: "reconciliation: the connection survives a service worker restart",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      t.plan([
        "the stop and the start of the candidate's worker were observed",
        "the worker answered again in a new execution context",
        "approval, registration and permission persisted",
        "the extension behaves correctly after the restart",
      ]);
      await connect(k, t, SITE);
      // Throws an infrastructure failure, with diagnostics, when the lifecycle cannot be established (d3-worker.mjs).
      const life = await k.restartWorker();
      await t.sub("the stop and the start of the candidate's worker were observed", async () => {
        t.eq(
          life.transitions.includes("stopped") && life.transitions.at(-1) === "running",
          true,
          "the browser reported stopped, then running",
        );
      });
      await t.sub("the worker answered again in a new execution context", async () => {
        t.eq(life.epochChanged, true, "the marker of the earlier execution context is gone");
      });
      await t.sub("approval, registration and permission persisted", async () => {
        t.eq(life.after, life.before, "the permissions, approvals and registered scripts are as before");
        t.eq(await k.worker.contains(SITE), true, "the access is still held");
        t.eq(
          [(await k.worker.approvals()).length, (await k.worker.scripts()).length],
          [1, 1],
          "approval and script remain",
        );
      });
      await t.sub("the extension behaves correctly after the restart", async () => {
        await k.page.close();
        k.page = await k.openOptions();
        const sites = await k.page.sites();
        t.eq(
          sites.map((site) => site.origin),
          [SITE],
          "the options page lists the site",
        );
        t.match(sites[0]?.state ?? "", /^Conectado/, "the site is shown as connected");
      });
    },
  },
  {
    id: "reconciliation: a permission removed outside the extension deletes the approval",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.removePermissionOutsideManager(SITE);
      await k.settle();
      t.noAccess(await k.worker.contains(SITE), "the access is gone");
      t.eq((await k.worker.approvals()).length, 0, "the approval was deleted");
      t.eq((await k.worker.scripts()).length, 0, "the script was unregistered");
    },
  },
  {
    id: "reconciliation: a new grant does not revive the earlier approval",
    suite: "reconciliation",
    tier: "granted",
    world: trusting(SITE),
    ...request(diagnostic(), action(), action(), action(), action()),
    async run(k, t) {
      await connect(k, t, SITE);
      await k.removePermissionOutsideManager(SITE);
      await k.settle();
      if ((await k.worker.contains(SITE)) !== false)
        throw new InfrastructureFailure(
          "the access was not removed: no native prompt can appear for the new grant",
          {},
        );
      await k.operator?.beforePermission({ origin: SITE, expect: "ALLOW" });
      const regranted = await k.grantOutsideManager(SITE, k.promptWaitMs);
      if (regranted === "no answer" && k.operator)
        throw new OperatorTimeout("no answer to the native prompt within the wait");
      k.observe("regrantOutsideManager", regranted);
      t.eq(regranted, true, "the browser granted the access again (otherwise nothing was exercised)");
      t.eq(await k.worker.contains(SITE), true, "the browser holds the access again");
      await k.settle();
      t.eq((await k.worker.approvals()).length, 0, "no approval came back with the access");
      t.eq((await k.worker.scripts()).length, 0, "no script came back with the access");
      t.eq((await k.page.sites()).length, 0, "the list does not show the site as connected");
      const seen = await verify(k, SITE);
      t.match(seen, TEXT.recognised, "the page says the site is recognised, not connected");
      t.ok(!/já está conectado/.test(seen ?? ""), "the page does not say the site is already connected");
    },
  },
];

// ---- what only a person in a branded browser can establish -------------------------------------------------------------

export const HUMAN = Object.freeze([
  "native permission prompt of the browser (the real gesture and the real dialog, Chrome and Edge)",
  "grant granularity in Microsoft Edge (default port, :443, other ports, subdomains)",
  "access removed and restored in chrome://extensions or edge://extensions (site access settings)",
  "browser restart and extension update on the physical Windows 11 machine",
  "native confirmation window of the SignPort Desktop on Windows 11 (the real removal prompt)",
  "appearance, keyboard use and screen reader behaviour of the options page in the branded browsers",
  "behaviour with the real Desktop host (this campaign uses the synthetic host only)",
]);

export const D3_AUTO = Object.freeze([...ONBOARDING, ...PERMISSIONS_AUTO, ...ONBOARDING_DEDICATED]);
/**
 * Reads, property by property and in this order, what an extension holds, and records each reading in the journal (when there is
 * one) with its order and its monotonic moment. A property that cannot be read is recorded as unreadable, never as "absent".
 * The page is read LAST: listing the sites can itself reconcile registrations and approvals.
 */
export async function observePersistence(k, phase, site) {
  const seen = {};
  let order = 0;
  const note = async (property, read) => {
    let value;
    try {
      value = await read();
    } catch (error) {
      value = { unreadable: String(error?.message ?? error).slice(0, 120) };
    }
    order += 1;
    k.event?.("persistence-observed", { phase, order, atMs: monotonicMs(), property, value });
    return value;
  };
  const manifest = await note("extension", async () => {
    const m = await k.worker.manifest();
    // The id the worker itself reports, not the kit's configuration.
    return { id: (await k.worker.id?.()) ?? null, name: m?.name, version: m?.version };
  });
  seen.extension = manifest;
  seen.approvals = await note("approvals-storage-local", async () =>
    (await k.worker.approvals()).map((a) => a.origin ?? "?"),
  );
  seen.permissionHeld = await note("permission-effective", () => k.worker.contains(site));
  seen.origins = await note("permission-origins", async () => (await k.worker.permissions()).origins ?? []);
  seen.scripts = await note("scripts-registered", async () =>
    (await k.worker.scripts()).map((script) => ({
      matches: script.matches,
      persistAcrossSessions: script.persistAcrossSessions,
    })),
  );
  seen.session = await note("storage-session-marker", async () =>
    k.sessionMarker ? await k.sessionMarker.present() : null,
  );
  seen.sites = await note("ui-connected-state", async () => k.page.sites());
  return seen;
}

export const D3_GRANTED = Object.freeze(GRANTED);

/** The counts of one target, by suite and tier. Planned numbers are checked against what ran. */
export function d3Counts() {
  const bySuite = {};
  for (const suite of SUITES) bySuite[suite] = { auto: 0, granted: 0 };
  for (const scenario of D3_AUTO) bySuite[scenario.suite].auto += 1;
  for (const scenario of D3_GRANTED) bySuite[scenario.suite].granted += 1;
  return { auto: D3_AUTO.length, granted: D3_GRANTED.length, human: HUMAN.length, bySuite };
}

/** Anything that would make the catalog ambiguous: duplicate ids, an unknown suite or tier. */
export function catalogProblems(list = [...D3_AUTO, ...D3_GRANTED]) {
  const problems = [];
  const ids = new Set();
  for (const scenario of list) {
    if (ids.has(scenario.id)) problems.push(`duplicate id ${scenario.id}`);
    ids.add(scenario.id);
    if (!SUITES.includes(scenario.suite)) problems.push(`${scenario.id}: unknown suite ${scenario.suite}`);
    if (scenario.tier !== "auto" && scenario.tier !== "granted") problems.push(`${scenario.id}: unknown tier`);
    if (typeof scenario.run !== "function") problems.push(`${scenario.id}: no run`);
  }
  return problems;
}
