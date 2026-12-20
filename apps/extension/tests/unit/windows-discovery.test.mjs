// SPDX-License-Identifier: GPL-3.0-or-later
// Regression tests of the candidate discovery of the assisted Windows campaign. The defect: start() took the first
// chrome-extension service worker (Chrome's built-in Hangouts on the first physical run), registered the synthetic host for it
// and recorded the installation as passed. Every test drives the real decisions through fake ports: no browser, no registry.
import { describe, expect, it } from "vitest";
import {
  artifactMatchesPrepared,
  discoverExtension,
  expectedArtifact,
  idFromPath,
  installExtension,
  pathVariants,
} from "../browser/windows/discovery.mjs";
import { buildReport, nativeManifest, REAL_REGISTRY, REGISTRY, removalPlan, STATUS } from "../browser/windows/lib.mjs";
import { MATRIX, STEP } from "../browser/windows/matrix.mjs";

const DIR = "C:\\Users\\ana\\signport\\apps\\extension\\.output\\synthetic\\chrome-mv3";
const FILES = {
  "manifest.json": JSON.stringify({
    manifest_version: 3,
    name: "SignPort",
    version: "0.0.1",
    background: { service_worker: "background.js" },
  }),
  "background.js": "// the synthetic worker",
};
const OWN = idFromPath(DIR);
const HANGOUTS = "nckgahadagoaajjgafhacjanaoiihapd";
const OTHER = "abcdefghijklmnopabcdefghijklmnop";
const THIRD = "ponmlkjihgfedcbaponmlkjihgfedcba";
const expected = () => expectedArtifact({ dir: DIR, readFile: (path) => Buffer.from(FILES[path.split("\\").pop()]) });
const worker = (id, path = "background.js") => ({ type: "service_worker", url: `chrome-extension://${id}/${path}` });

/** A browser in a bag: extensions appear at a poll number, may be asleep, serve files, and keep Preferences. */
function world(extensions, options = {}) {
  const w = {
    polls: 0,
    registry: new Map(),
    calls: [],
    writes: [],
    state: { registrations: {}, ids: {} },
    saved: [],
    attempts: [],
    installs: [],
  };
  const live = (extension) =>
    w.polls >= (extension.appearsAt ?? 0) && !(extension.goneAt !== undefined && w.polls >= extension.goneAt);
  const ports = {
    listTargets: async () => {
      w.polls += 1;
      return [...extensions]
        .filter(live)
        .filter((e) => e.running !== false)
        .map((e) => worker(e.id, e.workerPath));
    },
    readPreferences: async () => ({
      extensions: {
        settings: Object.fromEntries(
          extensions
            .filter((e) => live(e) && e.prefs)
            .map((e) => [e.id, { path: e.prefs.path, manifest: e.prefs.manifest }]),
        ),
      },
    }),
    readExtensionFile: async (id, relative) => {
      const e = extensions.find((item) => item.id === id && live(item));
      const body = e?.files?.[relative];
      return body === undefined ? null : Buffer.from(body);
    },
    registryDefault: async (key) => w.registry.get(key) ?? null,
    registryAdd: async (key, value) => {
      w.calls.push("registryAdd");
      if (options.registryFails) return false;
      w.registry.set(key, value);
      options.afterAdd?.(w);
      return true;
    },
    registryDelete: async (key) => {
      w.calls.push("registryDelete");
      return w.registry.delete(key);
    },
    writeNativeManifest: async (id) => {
      w.calls.push("writeNativeManifest");
      w.writes.push(nativeManifest({ extensionId: id, wrapper: "W\\host.cmd" }));
      return "W\\manifests\\chrome.json";
    },
    saveState: async (state) => {
      w.saved.push(structuredClone(state));
      options.onSave?.(w, state);
    },
    recordAttempt: async (attempt) => w.attempts.push(attempt),
    recordInstall: async (install) => w.installs.push(install),
  };
  return { w, ports };
}
const mine = (extra = {}) => ({
  id: OWN,
  files: FILES,
  prefs: { path: DIR, manifest: { name: "SignPort", version: "0.0.1" } },
  ...extra,
});
const hangouts = { id: HANGOUTS, files: { "manifest.json": '{"name":"Hangouts"}' }, workerPath: "background.js" };
const clock = () => {
  let t = 0;
  return {
    now: () => t,
    sleep: async (ms) => {
      t += ms;
    },
  };
};
const install = (ports, state, extra = {}) =>
  installExtension({
    ports,
    state,
    name: "chrome",
    expected: expected(),
    timeoutMs: 5000,
    clock: clock(),
    keys: { test: REGISTRY.chrome },
    ...extra,
  });
const discover = (ports, extra = {}) =>
  discoverExtension({ ports, expected: expected(), timeoutMs: 5000, pollMs: 1000, clock: clock(), ...extra });

describe("the original defect", () => {
  // The first-worker rule the tool had (kept here as the thing the tests must catch).
  const firstWorker = (targets) =>
    targets.find((t) => /^chrome-extension:\/\/[a-p]{32}\//.test(t.url) && t.type === "service_worker");
  it("is real: the old rule picks the built-in extension that was listed first", async () => {
    const { ports } = world([hangouts, mine({ appearsAt: 3 })]);
    expect(/^chrome-extension:\/\/([a-p]{32})\//.exec(firstWorker(await ports.listTargets()).url)[1]).toBe(HANGOUTS);
  });
  it("does not happen: with the built-in extension present first, the host is registered for the artifact only", async () => {
    const { w, ports } = world([hangouts, mine({ appearsAt: 3 })]);
    const result = await install(ports, w.state);
    expect(result.ok).toBe(true);
    expect(result.extensionId).toBe(OWN);
    expect(w.writes.map((m) => m.allowed_origins)).toEqual([[`chrome-extension://${OWN}/`]]);
    expect(JSON.stringify(w.writes)).not.toContain(HANGOUTS);
  });
});

describe("discovery of the candidate", () => {
  it("ignores several unrelated service workers and finds the artifact among them", async () => {
    const { ports } = world([
      hangouts,
      { id: OTHER, files: {} },
      { id: THIRD, files: { "manifest.json": '{"name":"SignPort"}' } },
      mine(),
    ]);
    expect((await discover(ports)).signals.id).toBe(OWN);
  });
  it("waits for a candidate that is installed late, and finds it", async () => {
    const { w, ports } = world([hangouts, mine({ appearsAt: 4 })]);
    const found = await discover(ports);
    expect(found.ok).toBe(true);
    expect(w.polls).toBeGreaterThan(3);
  });
  it("finds a candidate whose service worker is not running (no target), through the files and the browser's record", async () => {
    const { ports } = world([hangouts, mine({ running: false })]);
    const found = await discover(ports);
    expect(found.ok).toBe(true);
    expect(found.signals.identity).toContain("content");
    expect(found.signals.binding).toContain("preferences-path");
  });
  it("still finds a sleeping candidate before the browser has written its record, through the identifier of the folder", async () => {
    const { ports } = world([mine({ running: false, prefs: undefined })]);
    const found = await discover(ports);
    expect(found.ok).toBe(true);
    expect(found.signals.binding).toEqual(["derived-id"]);
  });
  it("refuses an extension with the right name and another version", async () => {
    const files = { ...FILES, "manifest.json": FILES["manifest.json"].replace("0.0.1", "0.0.2") };
    const { ports } = world([mine({ files, prefs: { path: DIR, manifest: { name: "SignPort", version: "0.0.2" } } })]);
    const result = await discover(ports);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.join("\n")).toMatch(/manifest served by the browser is not the built one/);
  });
  it("refuses another artifact with the same name and version (a different script, or another folder)", async () => {
    const script = world([mine({ files: { ...FILES, "background.js": "// tampered" } })]);
    expect((await discover(script.ports)).ok).toBe(false);
    const folder = world([
      mine({ id: OTHER, prefs: { path: "D:\\copy", manifest: { name: "SignPort", version: "0.0.1" } } }),
    ]);
    const result = await discover(folder.ports);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.join("\n")).toMatch(/another folder/);
  });
  it("a contradiction wins over every other signal: the right id and bytes, but the browser loaded another folder or script", async () => {
    const moved = world([mine({ prefs: { path: "D:\\elsewhere", manifest: { name: "SignPort", version: "0.0.1" } } })]);
    expect((await discover(moved.ports, { confirmId: OWN })).ok).toBe(false);
    const script = world([mine({ workerPath: "other.js" })]);
    const refused = await discover(script.ports, { confirmId: OWN });
    expect(refused.ok).toBe(false);
    expect(refused.diagnostics.join("\n")).toMatch(/another script/);
  });
  it("never accepts a name and a version alone: without the files nor the record there is no identity", async () => {
    const { ports } = world([
      { id: OTHER, files: {}, prefs: { path: "E:\\x", manifest: { name: "SignPort", version: "0.0.1" } } },
    ]);
    expect((await discover(ports)).ok).toBe(false);
  });
  it("refuses two candidates that both look like the artifact, even if one is confirmed", async () => {
    const twin = { ...mine({ id: OTHER }), prefs: { path: DIR, manifest: { name: "SignPort", version: "0.0.1" } } };
    const { ports } = world([mine(), twin]);
    const result = await discover(ports, { confirmId: OWN });
    expect(result.ok).toBe(false);
    expect(result.ambiguous).toBe(true);
    expect(result.diagnostics.join("\n")).toMatch(/ambiguous/);
  });
  it("times out with actionable diagnostics: what was seen, why each was set aside, what to check", async () => {
    const { ports } = world([hangouts]);
    const result = await discover(ports);
    expect(result.ok).toBe(false);
    const text = result.diagnostics.join("\n");
    expect(text).toContain(HANGOUTS);
    expect(text).toMatch(/not the SignPort synthetic build/);
    expect(text).toMatch(/Developer mode/);
    expect(text).toMatch(/expected: name "SignPort", version 0\.0\.1/);
  });
  it("says the debugging port is unreachable when the browser does not answer", async () => {
    const ports = {
      listTargets: async () => null,
      readPreferences: async () => null,
      readExtensionFile: async () => null,
    };
    expect((await discover(ports)).diagnostics.join("\n")).toMatch(/debugging port did not answer/);
  });
  it("asks for the maintainer's confirmation when the folder cannot be observed, and keeps the artifact checks", async () => {
    // A browser that derives ids another way and keeps no record: the content matches, the folder is not provable.
    const alien = mine({ id: OTHER, prefs: undefined });
    const { ports } = world([alien]);
    const asked = await discover(ports);
    expect(asked.ok).toBe(false);
    expect(asked.diagnostics.join("\n")).toContain(`--confirm-extension-id ${OTHER}`);
    expect((await discover(ports, { confirmId: OTHER })).ok).toBe(true);
    // The confirmation of another id never accepts this one, and never overrides bytes that differ.
    expect((await discover(ports, { confirmId: THIRD })).ok).toBe(false);
    const wrong = world([mine({ id: OTHER, prefs: undefined, files: { ...FILES, "background.js": "// x" } })]);
    expect((await discover(wrong.ports, { confirmId: OTHER })).ok).toBe(false);
  });
  it("finds the same artifact for Chrome and for Edge (their folders differ, the rules do not)", async () => {
    for (const browser of ["chrome", "edge"]) {
      const dir = DIR.replace("chrome-mv3", `${browser}-mv3`);
      const id = idFromPath(dir);
      const exp = expectedArtifact({ dir, readFile: (path) => Buffer.from(FILES[path.split("\\").pop()]) });
      const { ports } = world([
        hangouts,
        { id, files: FILES, prefs: { path: dir, manifest: { name: "SignPort", version: "0.0.1" } } },
      ]);
      const found = await discoverExtension({ ports, expected: exp, timeoutMs: 3000, clock: clock() });
      expect(found.signals.id, browser).toBe(id);
    }
    expect(idFromPath(DIR.replace("chrome", "edge"))).not.toBe(OWN);
  });
  it("derives the identifier from the folder in 32 letters a to p, and tolerates the drive letter's case", () => {
    expect(OWN).toMatch(/^[a-p]{32}$/);
    expect(pathVariants("c:/x/y/")).toContain("C:\\x\\y");
  });
});

describe("registration and evidence", () => {
  it("writes nothing before the identity is verified: no manifest, no key, no pass", async () => {
    const { w, ports } = world([hangouts]);
    const result = await install(ports, w.state);
    expect(result.ok).toBe(false);
    expect(w.calls).toEqual([]);
    expect(w.registry.size).toBe(0);
    expect(w.installs).toEqual([]);
    expect(w.attempts[0].outcome).toBe("not-verified");
    expect(w.state.installs).toBeUndefined();
  });
  it("records the intent before the key and the pass only after the same id is verified again", async () => {
    const { w, ports } = world([mine()]);
    await install(ports, w.state);
    expect(w.calls).toEqual(["writeNativeManifest", "registryAdd"]);
    expect(w.saved[0].registrations.chrome).toMatchObject({ pending: true, extensionId: OWN });
    expect(w.saved.at(-1).registrations.chrome).toMatchObject({ created: true, extensionId: OWN });
    expect(w.saved.at(-1).installs.chrome.verified).toBe(true);
    expect(w.installs).toHaveLength(1);
  });
  it("permits exactly the verified extension in the manifest of the native host", async () => {
    const { w, ports } = world([hangouts, mine()]);
    await install(ports, w.state);
    expect(w.writes[0].allowed_origins).toEqual([`chrome-extension://${OWN}/`]);
    for (const bad of ["", "*", "chrome-extension://x/", HANGOUTS.toUpperCase()])
      expect(() => nativeManifest({ extensionId: bad, wrapper: "w" })).toThrow();
  });
  it("rolls the key back and passes nothing when the candidate disappears during the registration", async () => {
    const extension = mine({ goneAt: 2 });
    const { w, ports } = world([extension]);
    const result = await install(ports, w.state);
    expect(result.ok).toBe(false);
    expect(result.stage).toBe("registration");
    expect(w.registry.size).toBe(0);
    expect(w.calls).toContain("registryDelete");
    expect(w.installs).toEqual([]);
    expect(w.state.installs).toBeUndefined();
    expect(w.state.ids.chrome).toBeUndefined();
    expect(w.attempts.at(-1).outcome).toBe("registration-failed");
  });
  it("passes nothing when the registry write fails", async () => {
    const { w, ports } = world([mine()]);
    const result = await install(ports, w.state);
    const failing = world([mine()], { registryFails: true });
    const failed = await install(failing.ports, failing.w.state);
    expect(result.ok).toBe(true);
    expect(failed.ok).toBe(false);
    expect(failing.w.installs).toEqual([]);
    expect(failing.w.registry.size).toBe(0);
    expect(failing.w.state.registrations.chrome).toBeUndefined();
  });
  it("refuses a registration that already exists and never replaces it", async () => {
    const { w, ports } = world([mine()]);
    w.registry.set(REGISTRY.chrome, "someone-else.json");
    const result = await install(ports, w.state);
    expect(result.ok).toBe(false);
    expect(w.registry.get(REGISTRY.chrome)).toBe("someone-else.json");
    expect(w.calls).not.toContain("registryAdd");
  });
  it("leaves a recoverable record when interrupted between the key and its persistence", async () => {
    let snapshot = null;
    let registryAtCrash = null;
    const { w, ports } = world([mine()], {
      afterAdd: (world) => {
        // The process dies right here: what was persisted and what the registry holds at this instant is all cleanup has.
        snapshot = structuredClone(world.saved.at(-1));
        registryAtCrash = world.registry.get(REGISTRY.chrome);
      },
    });
    await install(ports, w.state);
    const recorded = snapshot.registrations.chrome;
    expect(recorded.pending).toBe(true);
    expect(removalPlan(recorded, registryAtCrash)).toMatchObject({ remove: true });
    expect(snapshot.installs).toBeUndefined();
  });
  it("removes only what is its own: the value, the key and the real host are all checked", () => {
    const recorded = { pending: true, key: REGISTRY.chrome, manifest: "M" };
    expect(removalPlan(recorded, "other").remove).toBe(false);
    expect(removalPlan({ ...recorded, key: REAL_REGISTRY.chrome }, "M").remove).toBe(false);
    expect(removalPlan({ ...recorded, key: "HKCU\\Software\\Other" }, "M").remove).toBe(false);
    expect(removalPlan({ created: true, key: REGISTRY.edge, manifest: "M" }, "M").remove).toBe(true);
    expect(removalPlan({ key: REGISTRY.chrome, manifest: "M" }, "M").remove).toBe(false);
  });
  it("never writes the real Desktop host's key", async () => {
    const { w, ports } = world([mine()]);
    await install(ports, w.state);
    for (const key of w.registry.keys()) expect(key).not.toContain("org.signport.nativehost");
  });
});

describe("review findings", () => {
  it("keeps the ownership record when the rollback cannot remove the key (and cleanup may still remove it)", async () => {
    const { w, ports } = world([mine({ goneAt: 2 })]);
    ports.registryDelete = async () => false;
    const result = await install(ports, w.state);
    expect(result.ok).toBe(false);
    expect(w.state.registrations.chrome.pending).toBe(true);
    expect(removalPlan(w.state.registrations.chrome, w.registry.get(REGISTRY.chrome)).remove).toBe(true);
    expect(w.attempts.at(-1).outcome).toBe("rollback-failed");
  });
  it("reports the real failure with synchronous ports, as the tool's own ports are", async () => {
    const { w, ports } = world([mine({ goneAt: 2 })]);
    ports.saveState = (state) => void w.saved.push(structuredClone(state));
    ports.recordAttempt = (attempt) => void w.attempts.push(attempt);
    const result = await install(ports, w.state);
    expect(result).toMatchObject({ ok: false, stage: "registration" });
    expect(w.attempts.at(-1).outcome).toBe("registration-failed");
  });
  it("refuses an artifact that is not the one prepare recorded", () => {
    const recorded = { manifestSha256: expected().manifestSha256, workerSha256: expected().workerSha256 };
    expect(artifactMatchesPrepared(expected(), recorded)).toBe(true);
    expect(artifactMatchesPrepared(expected(), { ...recorded, workerSha256: "0" })).toBe(false);
    expect(artifactMatchesPrepared(expected(), { manifestSha256: recorded.manifestSha256 })).toBe(false);
    expect(artifactMatchesPrepared(expected(), undefined)).toBe(false);
  });
  it("fails closed when more candidates exist than were examined", async () => {
    const many = Array.from({ length: 45 }, (_, i) => ({ id: idFromPath(`C:\\x${i}`), files: {} }));
    const { ports } = world([mine(), ...many]);
    const result = await discover(ports);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.join("\n")).toMatch(/only the first 40/);
  });
  it("marks an installation accepted by confirmation alone", async () => {
    const { w, ports } = world([mine({ id: OTHER, prefs: undefined })]);
    const result = await install(ports, w.state, { confirmId: OTHER });
    expect(result.ok).toBe(true);
    expect(w.installs[0].confirmed).toBe(true);
    expect(w.state.installs.chrome.confirmed).toBe(true);
  });
});

describe("W01 in the report", () => {
  const ids = Object.fromEntries(MATRIX.flatMap((row) => row.ids.map((id) => [id, { status: "passed" }])));
  const row = (report) => report.browsers.chrome.rows.find((item) => item.row === "W01").status;
  const build = (data) => buildReport({ candidate: "c", browsers: { chrome: data } });
  it("is not PASS on a 'passed' result without the verified record (the evidence of the first draft)", () => {
    expect(row(build({ extensionId: HANGOUTS, results: ids }))).toBe(STATUS.NOT_RUN);
    expect(row(build({ extensionId: OWN, install: { verified: true, extensionId: HANGOUTS }, results: ids }))).toBe(
      STATUS.NOT_RUN,
    );
    expect(row(build({ extensionId: OWN, install: { verified: false, extensionId: OWN }, results: ids }))).toBe(
      STATUS.NOT_RUN,
    );
  });
  it("is PASS with the verified record, and only for that id", () => {
    expect(
      row(
        build({
          extensionId: OWN,
          install: { verified: true, extensionId: OWN },
          results: { [STEP.install]: { status: "passed" } },
        }),
      ),
    ).toBe(STATUS.PASS);
  });
});
