// SPDX-License-Identifier: GPL-3.0-or-later
// Approval, revocation and reconciliation of connected sites (plan P3 §4, §6; SPEC §27.1; EXT-05, EXT-06, EXT-07).
// Every ordering that matters is asserted on one shared log of the calls, never on timing.
import { describe, expect, it } from "vitest";
import { type Approval, STORAGE_KEY } from "../../src/lib/approvals";
import { SiteManager } from "../../src/lib/manager";
import { scriptId } from "../../src/lib/registrations";
import { FakeHost, INSTANCE_A, INSTANCE_B, patternFor, SITE_A, SITE_B, type World, world } from "./site-fakes";

const stored = (w: World): Approval[] => (w.storage.data[STORAGE_KEY] as Approval[] | undefined) ?? [];

/** A site that the person has just allowed in the browser and that the host trusts. */
function ready(w: World, origin = SITE_A, instanceId = INSTANCE_A): void {
  w.permissions.granted.add(patternFor(origin));
  w.host.trusted.set(origin, instanceId);
}

describe("approving a site", () => {
  it("records it, registers the bridge script for exactly that pattern, and tells the truth about the order", async () => {
    const w = world();
    ready(w);

    const result = await new SiteManager(w.deps).approve(SITE_A);

    expect(result).toEqual({ ok: true });
    expect(stored(w)).toEqual([
      { origin: SITE_A, issuer: SITE_A, instanceId: INSTANCE_A, approvedAt: "2026-12-19T12:00:00.000Z" },
    ]);
    const script = [...w.scripting.scripts.values()].at(0);
    expect(w.scripting.scripts.size).toBe(1);
    expect(script).toMatchObject({
      matches: [patternFor(SITE_A)],
      js: ["bridge.js"],
      allFrames: false,
      world: "ISOLATED",
      runAt: "document_idle",
    });
    expect(w.log.entries.indexOf(`host:status ${SITE_A}`)).toBeLessThan(
      w.log.entries.findIndex((e) => e.startsWith("storage:set")),
    );
    expect(w.log.entries.findIndex((e) => e.startsWith("storage:set"))).toBeLessThan(
      w.log.entries.findIndex((e) => e.startsWith("scripting:register")),
    );
  });

  it("keeps two installations apart on two origins, with their own instances and their own scripts (EXT-05)", async () => {
    const w = world();
    ready(w, SITE_A, INSTANCE_A);
    ready(w, SITE_B, INSTANCE_B);
    const manager = new SiteManager(w.deps);

    const [a, b] = await Promise.all([manager.approve(SITE_A), manager.approve(SITE_B)]);

    expect([a, b]).toEqual([{ ok: true }, { ok: true }]);
    expect(
      stored(w)
        .map((s) => [s.origin, s.instanceId])
        .sort(),
    ).toEqual([
      [SITE_A, INSTANCE_A],
      [SITE_B, INSTANCE_B],
    ]);
    expect([...w.scripting.scripts.values()].map((s) => s.matches[0]).sort()).toEqual(
      [patternFor(SITE_A), patternFor(SITE_B)].sort(),
    );
  });

  it("does nothing without the browser permission, whatever the host says", async () => {
    const w = world();
    w.host.trusted.set(SITE_A, INSTANCE_A);

    expect(await new SiteManager(w.deps).approve(SITE_A)).toMatchObject({ ok: false, code: "PERMISSION_MISSING" });

    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.host.statusCalls).toBe(0);
  });

  it("does nothing when the host does not trust the origin: enrollment is not done from the browser", async () => {
    const w = world();
    w.permissions.granted.add(patternFor(SITE_A));

    expect(await new SiteManager(w.deps).approve(SITE_A)).toMatchObject({
      ok: false,
      code: "INSTANCE_UNTRUSTED",
      source: "host",
    });

    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.host.removeCalls).toEqual([]);
  });

  it.each([
    "HOST_MISSING",
    "ORIGIN_DENIED",
    "VERSION_UNSUPPORTED",
    "DRIVER_UNAVAILABLE",
    "TIMEOUT",
    "NATIVE_DISCONNECTED",
    "INVALID_MESSAGE",
  ])("a host failure %s approves nothing and keeps the source of the failure", async (code) => {
    const w = world();
    ready(w);
    w.host.statusFailure = code;

    const result = await new SiteManager(w.deps).approve(SITE_A);

    expect(result).toMatchObject({ ok: false, code, source: "host" });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it.each([
    ["an origin with a path", `${SITE_A}/x`],
    ["a wildcard", "https://*.example.invalid"],
    ["plain http", "http://a.example.invalid"],
    ["an address", "https://10.0.0.1"],
    ["localhost, which a distributed build refuses", "https://localhost"],
  ])("refuses %s before anything else happens", async (_name, origin) => {
    const w = world();
    ready(w);

    expect(await new SiteManager(w.deps).approve(origin)).toMatchObject({ ok: false, code: "ORIGIN_INVALID" });

    expect(w.host.statusCalls).toBe(0);
    expect(w.log.entries).toEqual([]);
  });

  it("approves localhost only where the build allows it", async () => {
    const w = world({ policy: { allowLocalhost: true } });
    ready(w, "https://localhost:8443");

    expect(await new SiteManager(w.deps).approve("https://localhost:8443")).toEqual({ ok: true });
  });

  it("does not approve if the permission is removed while the host is answering", async () => {
    const w = world();
    ready(w);
    let reads = 0;
    w.permissions.onContains = () => {
      reads += 1;
      if (reads === 2) w.permissions.granted.clear();
    };

    expect(await new SiteManager(w.deps).approve(SITE_A)).toMatchObject({ ok: false, code: "PERMISSION_MISSING" });

    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("puts everything back when the registration is refused, so that a failed connection leaves nothing", async () => {
    const w = world();
    ready(w);
    w.scripting.failRegister = true;

    expect(await new SiteManager(w.deps).approve(SITE_A)).toMatchObject({ ok: false, code: "SCRIPT" });

    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("keeps the scripts of the other sites when one registration fails", async () => {
    const w = world();
    ready(w, SITE_A, INSTANCE_A);
    ready(w, SITE_B, INSTANCE_B);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    const failing = w.scripting.registerContentScripts.bind(w.scripting);
    w.scripting.registerContentScripts = async (scripts) => {
      await failing(scripts);
      throw new Error("refused after registering");
    };

    expect(await manager.approve(SITE_B)).toMatchObject({ ok: false, code: "SCRIPT" });

    expect([...w.scripting.scripts.values()].map((s) => s.matches[0])).toEqual([patternFor(SITE_A)]);
  });

  it("keeps the previous approval of other sites when a later one fails", async () => {
    const w = world();
    ready(w, SITE_A, INSTANCE_A);
    ready(w, SITE_B, INSTANCE_B);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    w.scripting.failRegister = true;

    expect(await manager.approve(SITE_B)).toMatchObject({ ok: false, code: "SCRIPT" });

    expect(stored(w).map((s) => s.origin)).toEqual([SITE_A]);
  });

  it("refuses when storage cannot be written, and when it cannot be read", async () => {
    const w = world();
    ready(w);
    w.storage.failSet = true;
    expect(await new SiteManager(w.deps).approve(SITE_A)).toMatchObject({ ok: false, code: "STORAGE" });
    expect(w.scripting.scripts.size).toBe(0);

    const r = world();
    ready(r);
    r.storage.failGet = true;
    expect(await new SiteManager(r.deps).approve(SITE_A)).toMatchObject({ ok: false, code: "STORAGE" });
    expect(r.scripting.scripts.size).toBe(0);
  });

  it("approves again the same origin without a second script, with the host's current instance", async () => {
    const w = world();
    ready(w);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    w.host.trusted.set(SITE_A, INSTANCE_B);

    expect(await manager.approve(SITE_A)).toEqual({ ok: true });

    expect(stored(w)).toHaveLength(1);
    expect(stored(w)[0]?.instanceId).toBe(INSTANCE_B);
    expect(w.scripting.scripts.size).toBe(1);
  });

  it("refuses more origins than the host can hold", async () => {
    const w = world();
    const origins = Array.from({ length: 33 }, (_v, i) => `https://s${i}.example.invalid`);
    const manager = new SiteManager(w.deps);
    for (const origin of origins.slice(0, 32)) {
      ready(w, origin, INSTANCE_A);
      expect(await manager.approve(origin)).toEqual({ ok: true });
    }
    ready(w, origins[32] as string, INSTANCE_B);

    expect(await manager.approve(origins[32] as string)).toMatchObject({ ok: false, code: "LIMIT" });
    expect(stored(w)).toHaveLength(32);
  });

  it("refuses a second operation on the same origin while one is running, and never queues it", async () => {
    const w = world();
    ready(w);
    let release: () => void = () => undefined;
    w.host.holdStatus = new Promise<void>((resolve) => {
      release = resolve;
    });
    const manager = new SiteManager(w.deps);
    const first = manager.approve(SITE_A);

    expect(await manager.approve(SITE_A)).toMatchObject({ ok: false, code: "BUSY" });
    expect(await manager.revoke(SITE_A)).toMatchObject({ ok: false, code: "BUSY" });
    expect(await manager.check(SITE_A)).toMatchObject({ ok: false, code: "BUSY" });
    release();

    expect(await first).toEqual({ ok: true });
    expect(w.host.statusCalls).toBe(1);
  });

  it("refuses native calls beyond a small fixed number instead of queueing them", async () => {
    const w = world({ maxNative: 2 });
    let release: () => void = () => undefined;
    w.host.holdStatus = new Promise<void>((resolve) => {
      release = resolve;
    });
    const origins = ["https://s1.example.invalid", "https://s2.example.invalid", "https://s3.example.invalid"];
    for (const origin of origins) ready(w, origin);
    const manager = new SiteManager(w.deps);
    const running = [manager.approve(origins[0] as string), manager.approve(origins[1] as string)];

    const third = await manager.approve(origins[2] as string);
    release();
    await Promise.all(running);

    expect(third).toMatchObject({ ok: false, code: "RATE_LIMITED" });
    expect(w.host.statusCalls).toBe(2);
  });
});

describe("revoking a site", () => {
  async function connected(w: World, origin = SITE_A): Promise<SiteManager> {
    ready(w, origin);
    const manager = new SiteManager(w.deps);
    expect(await manager.approve(origin)).toEqual({ ok: true });
    w.log.entries.length = 0;
    return manager;
  }

  it("follows the order of the plan: stop new requests, disconnect pending ports, unregister and remove the permission, then the host", async () => {
    const w = world();
    const manager = await connected(w);

    const result = await manager.revoke(SITE_A);

    expect(result).toEqual({ ok: true, local: "revoked", native: "removed" });
    expect(w.log.entries).toEqual([
      'storage:set ["approvals"]', // 1. the approval is gone: the worker no longer serves the origin
      `close ${SITE_A}`, //             2. pending ports
      `scripting:unregister ${patternFor(SITE_A)}`, // 3. the script ...
      `permissions:remove ${patternFor(SITE_A)}`, //     ... and the permission
      `host:status ${SITE_A}`, //       4. the host
      `host:remove ${SITE_A}`,
    ]);
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.permissions.granted.size).toBe(0);
    expect(w.host.trusted.size).toBe(0);
  });

  it("asks the host to remove the instance the HOST reports, never one that storage names", async () => {
    const w = world();
    const manager = await connected(w);
    (w.storage.data[STORAGE_KEY] as Approval[])[0] = { ...(stored(w)[0] as Approval), instanceId: INSTANCE_B };
    w.host.trusted.set(SITE_A, INSTANCE_A);

    await manager.revoke(SITE_A);

    expect(w.host.removeCalls).toEqual([{ issuer: SITE_A, instanceId: INSTANCE_A }]);
  });

  it("leaves the extension side revoked and says the native record remains when the person declines", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.removeFailure = "CONSENT_DECLINED";

    const result = await manager.revoke(SITE_A);

    expect(result).toEqual({ ok: true, local: "revoked", native: "declined", nativeCode: "CONSENT_DECLINED" });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.permissions.granted.size).toBe(0);
    expect(w.host.trusted.get(SITE_A)).toBe(INSTANCE_A);
  });

  it.each([
    ["HOST_MISSING", "unreachable"],
    ["NATIVE_DISCONNECTED", "unreachable"],
    ["TIMEOUT", "unreachable"],
    ["ORIGIN_DENIED", "unreachable"],
    ["DRIVER_UNAVAILABLE", "unsupported"],
    ["VERSION_UNSUPPORTED", "unsupported"],
    ["INTERNAL_ERROR", "failed"],
    ["INVALID_MESSAGE", "failed"],
  ])("with the host answering %s on the status the extension is revoked and the answer is %s", async (code, native) => {
    const w = world();
    const manager = await connected(w);
    w.host.statusFailure = code;

    const result = await manager.revoke(SITE_A);

    expect(result).toMatchObject({ ok: true, local: "revoked", native, nativeCode: code });
    expect(stored(w)).toEqual([]);
    expect(w.host.removeCalls).toEqual([]);
    expect(w.host.trusted.get(SITE_A)).toBe(INSTANCE_A);
  });

  it("is revoked in the extension even when the host fails on the removal itself", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.removeFailure = "TIMEOUT";

    expect(await manager.revoke(SITE_A)).toMatchObject({ ok: true, local: "revoked", native: "unreachable" });
    expect(stored(w)).toEqual([]);
  });

  it("does not call the removal absent when the host refuses it because the record changed meanwhile", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.removeFailure = "INSTANCE_UNTRUSTED";

    const result = await manager.revoke(SITE_A);

    expect(result).toEqual({ ok: true, local: "revoked", native: "changed", nativeCode: "INSTANCE_UNTRUSTED" });
    expect(w.host.trusted.get(SITE_A)).toBe(INSTANCE_A);
  });

  it("reports a partial revocation when the browser says the permission is gone and it is not", async () => {
    const w = world();
    const manager = await connected(w);
    w.permissions.lieOnRemove = true;

    expect(await manager.revoke(SITE_A)).toMatchObject({ ok: true, local: "partial", native: "removed" });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("says absent, and removes nothing, when the host no longer trusts the origin", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.trusted.clear();

    expect(await manager.revoke(SITE_A)).toEqual({ ok: true, local: "revoked", native: "absent" });
    expect(w.host.removeCalls).toEqual([]);
  });

  it("reports a partial local revocation when the browser does not confirm the permission removal", async () => {
    const w = world();
    const manager = await connected(w);
    w.permissions.failRemove = true;

    const result = await manager.revoke(SITE_A);

    expect(result).toMatchObject({ ok: true, local: "partial", native: "removed" });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("removes the approval first even when storage then fails to confirm, and still removes the script", async () => {
    const w = world();
    const manager = await connected(w);
    w.storage.failSet = true;

    const result = await manager.revoke(SITE_A);

    expect(result).toMatchObject({ ok: true, local: "partial" });
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("removes the trust of a site that was disconnected earlier and is still trusted by the host", async () => {
    const w = world();
    w.host.trusted.set(SITE_A, INSTANCE_A);

    expect(await new SiteManager(w.deps).revoke(SITE_A)).toMatchObject({ ok: true, native: "removed" });
    expect(w.host.removeCalls).toEqual([{ issuer: SITE_A, instanceId: INSTANCE_A }]);
  });

  it("revokes one site and leaves another connected", async () => {
    const w = world();
    const manager = await connected(w, SITE_A);
    ready(w, SITE_B, INSTANCE_B);
    await manager.approve(SITE_B);

    await manager.revoke(SITE_A);

    expect(stored(w).map((s) => s.origin)).toEqual([SITE_B]);
    expect([...w.scripting.scripts.values()].map((s) => s.matches[0])).toEqual([patternFor(SITE_B)]);
    expect(w.permissions.granted.has(patternFor(SITE_B))).toBe(true);
    expect(w.host.trusted.get(SITE_B)).toBe(INSTANCE_B);
  });

  it("never touches a registration that is not its own", async () => {
    const w = world();
    const manager = await connected(w);
    w.scripting.foreign.add("someone-elses-script");

    await manager.revoke(SITE_A);
    await manager.reconcile();

    expect(w.scripting.foreign.has("someone-elses-script")).toBe(true);
  });
});

describe("reconciliation", () => {
  async function connected(w: World, origin = SITE_A): Promise<SiteManager> {
    ready(w, origin);
    const manager = new SiteManager(w.deps);
    expect(await manager.approve(origin)).toEqual({ ok: true });
    return manager;
  }

  it("keeps a whole approval and does nothing", async () => {
    const w = world();
    const manager = await connected(w);
    w.log.entries.length = 0;

    expect(await manager.reconcile()).toEqual({ ok: true, dropped: 0 });
    expect(w.log.entries).toEqual([]);
    expect(stored(w)).toHaveLength(1);
  });

  it("deletes the approval and the script when the permission was removed outside the extension, and a new grant does not revive it (EXT-07)", async () => {
    const w = world();
    const manager = await connected(w);
    w.permissions.granted.clear(); // the person removed the site access in the browser

    expect(await manager.reconcile()).toEqual({ ok: true, dropped: 1 });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);

    w.permissions.granted.add(patternFor(SITE_A)); // and granted it again in the browser
    expect(await manager.reconcile()).toEqual({ ok: true, dropped: 0 });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("start-up triggers that arrive together (started, installed, permission added) leave a whole approval exactly as it was", async () => {
    const w = world();
    const manager = await connected(w);
    w.log.entries.length = 0;

    const settled = await Promise.all([manager.reconcile(), manager.reconcile(), manager.reconcile()]);

    expect(settled).toEqual([
      { ok: true, dropped: 0 },
      { ok: true, dropped: 0 },
      { ok: true, dropped: 0 },
    ]);
    expect(w.log.entries).toEqual([]); // nothing written, nothing registered again, nothing asked of the host or the person
    expect(stored(w)).toHaveLength(1);
    expect(w.scripting.scripts.size).toBe(1);
  });

  it("a permission that is gone when the browser starts removes the approval for good, and nothing recreates it or asks again", async () => {
    // What a browser that did not keep the grant looks like to the extension: storage intact, permission absent. The
    // extension cannot tell it from a removal by the person, and it must not: an approval never outlives its permission.
    const w = world();
    const manager = await connected(w);
    w.permissions.granted.clear();
    w.log.entries.length = 0;

    await Promise.all([manager.reconcile(), manager.reconcile()]);

    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.log.entries.filter((entry) => entry.startsWith("host:"))).toEqual([]); // the host is not consulted to decide
    w.permissions.granted.add(patternFor(SITE_A));
    await manager.reconcile();
    expect(stored(w)).toEqual([]); // a permission that comes back never brings the approval back
  });

  it("a permission removed while the start-up reconciliation reads it never leaves a script registered", async () => {
    const w = world();
    const manager = await connected(w);
    let reads = 0;
    w.permissions.onContains = () => {
      reads += 1;
      if (reads === 1) w.permissions.granted.clear();
    };

    await Promise.all([manager.reconcile(), manager.reconcile(), manager.reconcile()]);

    expect(w.scripting.scripts.size).toBe(0);
    expect(stored(w)).toEqual([]);
  });

  it("removes a registration that has no approval", async () => {
    const w = world();
    const manager = await connected(w);
    w.storage.data[STORAGE_KEY] = [];

    await manager.reconcile();

    expect(w.scripting.scripts.size).toBe(0);
  });

  it("makes again a registration that is missing for a whole approval", async () => {
    const w = world();
    const manager = await connected(w);
    w.scripting.scripts.clear();

    await manager.reconcile();

    expect(w.scripting.scripts.size).toBe(1);
    expect([...w.scripting.scripts.values()][0]?.matches).toEqual([patternFor(SITE_A)]);
  });

  it("removes a registration for a pattern that is not the approved one", async () => {
    const w = world();
    const manager = await connected(w);
    const id = await scriptId(SITE_A);
    const wrong = w.scripting.scripts.get(id);
    if (wrong) w.scripting.scripts.set(id, { ...wrong, matches: ["https://evil.example.invalid:443/*"] });

    await manager.reconcile();

    expect([...w.scripting.scripts.values()].map((s) => s.matches[0])).toEqual([patternFor(SITE_A)]);
  });

  it.each([
    ["another run time", { runAt: "document_start" }],
    ["a script that does not persist", { persistAcrossSessions: false }],
    ["another file", { js: ["other.js"] }],
    ["another frame rule", { allFrames: true }],
    ["another world", { world: "MAIN" }],
  ])("makes again a registration that differs in %s", async (_name, change) => {
    const w = world();
    const manager = await connected(w);
    const id = await scriptId(SITE_A);
    const found = w.scripting.scripts.get(id);
    if (found) w.scripting.scripts.set(id, { ...found, ...change } as typeof found);

    await manager.reconcile();

    expect(w.scripting.scripts.get(id)).toMatchObject({
      runAt: "document_idle",
      persistAcrossSessions: true,
      js: ["bridge.js"],
      allFrames: false,
      world: "ISOLATED",
    });
  });

  it("drops entries of storage that are not approvals, and writes the rest back", async () => {
    const w = world();
    const manager = await connected(w);
    (w.storage.data[STORAGE_KEY] as unknown[]).push({ origin: "https://x.example.invalid" });

    expect(await manager.reconcile()).toEqual({ ok: true, dropped: 1 });
    expect(stored(w)).toHaveLength(1);
  });

  it("fails closed when storage cannot be read: every registration of the extension goes", async () => {
    const w = world();
    const manager = await connected(w);
    w.scripting.foreign.add("someone-elses-script");
    w.storage.failGet = true;

    expect(await manager.reconcile()).toMatchObject({ ok: false, code: "STORAGE" });
    expect(w.scripting.scripts.size).toBe(0);
    expect(w.scripting.foreign.has("someone-elses-script")).toBe(true);
  });

  it("fails closed when the registrations cannot be listed", async () => {
    const w = world();
    const manager = await connected(w);
    w.scripting.failList = true;

    expect(await manager.reconcile()).toMatchObject({ ok: false, code: "SCRIPT" });
  });

  it("suspends, and does not delete, an approval whose permission cannot be read, and keeps its script out", async () => {
    const w = world();
    const manager = await connected(w);
    w.permissions.failContains = true;

    expect(await manager.reconcile()).toEqual({ ok: true, dropped: 0 });
    expect(stored(w)).toHaveLength(1);
    expect(w.scripting.scripts.size).toBe(0);

    w.permissions.failContains = false;
    await manager.reconcile();
    expect(w.scripting.scripts.size).toBe(1);
  });

  it("drops an approval of an origin that this build does not accept", async () => {
    const w = world({ policy: { allowLocalhost: false } });
    w.storage.data[STORAGE_KEY] = [
      {
        origin: "https://localhost",
        issuer: "https://localhost",
        instanceId: INSTANCE_A,
        approvedAt: "2026-12-19T12:00:00.000Z",
      },
    ];

    expect(await new SiteManager(w.deps).reconcile()).toEqual({ ok: true, dropped: 1 });
    expect(stored(w)).toEqual([]);
  });

  it("serializes with an approval that is writing, so that neither undoes the other", async () => {
    const w = world();
    ready(w);
    const manager = new SiteManager(w.deps);

    const [approved, reconciled] = await Promise.all([manager.approve(SITE_A), manager.reconcile()]);

    expect(approved).toEqual({ ok: true });
    expect(reconciled).toMatchObject({ ok: true });
    expect(stored(w)).toHaveLength(1);
    expect(w.scripting.scripts.size).toBe(1);
  });
});

describe("checking an origin", () => {
  async function connected(w: World): Promise<SiteManager> {
    ready(w);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    return manager;
  }

  it("reports trusted, approved and permitted, and nothing that identifies the installation", async () => {
    const w = world();
    const manager = await connected(w);

    const result = await manager.check(SITE_A);

    expect(result).toEqual({ ok: true, trusted: true, approved: true, permission: true, approvalRemoved: false });
    expect(JSON.stringify(result)).not.toContain(INSTANCE_A);
  });

  it("reports an origin the host does not know as not trusted, without touching the browser", async () => {
    const w = world();

    expect(await new SiteManager(w.deps).check(SITE_A)).toEqual({
      ok: true,
      trusted: false,
      approved: false,
      permission: false,
      approvalRemoved: false,
    });
    expect(w.log.entries.filter((e) => !e.startsWith("host:"))).toEqual([]);
  });

  it("deletes the approval when the host no longer trusts the origin, and says so", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.trusted.clear();

    expect(await manager.check(SITE_A)).toMatchObject({
      ok: true,
      trusted: false,
      approved: false,
      approvalRemoved: true,
    });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("deletes the approval when the host now trusts another installation at the same origin", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.trusted.set(SITE_A, INSTANCE_B);

    expect(await manager.check(SITE_A)).toMatchObject({
      ok: true,
      trusted: true,
      approved: false,
      approvalRemoved: true,
    });
    expect(stored(w)).toEqual([]);
    expect(w.scripting.scripts.size).toBe(0);
  });

  it("keeps the approval when the host cannot be reached: an answer that is not an answer deletes nothing", async () => {
    const w = world();
    const manager = await connected(w);
    w.host.statusFailure = "HOST_MISSING";

    expect(await manager.check(SITE_A)).toMatchObject({ ok: false, code: "HOST_MISSING", source: "host" });
    expect(stored(w)).toHaveLength(1);
  });

  it("refuses an origin that is not valid and says why", async () => {
    const w = world();

    expect(await new SiteManager(w.deps).check("https://app.example.invalid/")).toMatchObject({
      ok: false,
      code: "ORIGIN_INVALID",
      problem: "not-canonical",
      suggestion: "https://app.example.invalid",
    });
  });
});

describe("listing sites", () => {
  it("reconciles first and then reports each site with its permission and registration", async () => {
    const w = world();
    ready(w);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);

    expect(await manager.list()).toEqual({
      ok: true,
      sites: [{ origin: SITE_A, approvedAt: "2026-12-19T12:00:00.000Z", permission: true, registered: true }],
      rejected: 0,
    });

    w.permissions.granted.clear();
    expect(await manager.list()).toEqual({ ok: true, sites: [], rejected: 0 });
  });

  it("fails closed with a refusal when storage cannot be read", async () => {
    const w = world();
    w.storage.failGet = true;

    expect(await new SiteManager(w.deps).list()).toMatchObject({ ok: false, code: "STORAGE" });
  });
});

describe("the host double", () => {
  it("does not answer for an origin it does not hold", async () => {
    const host = new FakeHost(world().log);
    expect(await host.status(SITE_A)).toEqual({ ok: true, value: { trusted: false } });
  });
});

describe("what the page bridge may serve", () => {
  async function connected(): Promise<{ w: World; manager: SiteManager }> {
    const w = world();
    ready(w);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    return { w, manager };
  }
  it("is an approved origin whose permission is still granted, and no other", async () => {
    const { w, manager } = await connected();
    w.permissions.granted.add(patternFor(SITE_B));
    expect(await manager.approved(SITE_A)).toBe(true);
    expect(await manager.approved(SITE_B)).toBe(false);
    w.permissions.granted.delete(patternFor(SITE_A));
    expect(await manager.approved(SITE_A)).toBe(false);
  });
  it("is nothing when the approvals cannot be read", async () => {
    const { w, manager } = await connected();
    w.deps.storage.get = async () => {
      throw new Error("broken");
    };
    expect(await manager.approved(SITE_A)).toBe(false);
  });
  it("asks the host nothing", async () => {
    const { w, manager } = await connected();
    w.host.status = async () => {
      throw new Error("must not be asked");
    };
    w.deps.trust.status = w.host.status;
    expect(await manager.approved(SITE_A)).toBe(true);
  });
});

describe("what ends with an approval", () => {
  async function connected(): Promise<{ w: World; manager: SiteManager; closed: string[] }> {
    const w = world();
    ready(w);
    const closed: string[] = [];
    w.deps.closeOperations = (origin) => void closed.push(origin);
    const manager = new SiteManager(w.deps);
    await manager.approve(SITE_A);
    return { w, manager, closed };
  }
  it("is ended when the permission is removed outside the extension", async () => {
    const { w, manager, closed } = await connected();
    await manager.reconcile();
    expect(closed).toEqual([]);
    w.permissions.granted.delete(patternFor(SITE_A));
    await manager.reconcile();
    expect(closed).toEqual([SITE_A]);
  });
  it("is ended when the check finds that the host no longer trusts the instance", async () => {
    const { w, manager, closed } = await connected();
    w.host.trusted.delete(SITE_A);
    await manager.check(SITE_A);
    expect(closed).toEqual([SITE_A]);
  });
});
