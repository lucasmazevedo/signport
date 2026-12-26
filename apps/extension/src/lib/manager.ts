// SPDX-License-Identifier: GPL-3.0-or-later
// Approval, revocation and reconciliation of the sites a person connects (plan P3 §4 and §6, SPEC §27.1). The service
// worker is the only owner of this state and of the native transport; the options page asks, and never writes.
//
//  - Approval needs three things at once and none implies another: the browser permission for exactly one origin, the
//    host's own trust for that origin (enrollment stays with the operator's command, never here), and this record.
//  - Revocation order (plan P3 §6): stop new requests, disconnect pending ports, unregister the script and remove the
//    permission, then ask the host to remove its record. The extension side stays revoked whatever the host answers.
//  - Reconciliation fails closed: a permission removed outside the extension deletes the approval, so that granting
//    it again in the browser does not revive it.

import { type Approval, MAX_APPROVALS, readApprovals, type StorageArea, writeApprovals } from "./approvals";
import type { FailureSource } from "./errors";
import { type OriginPolicy, type OriginProblem, parseOrigin, patternOf } from "./origin";
import type { Outcome, RemoveTrustResult, TrustStatusResult } from "./protocol";

/** What a native step gives back, as far as this module reads it: a value, or who refused and with which code. */
type Native<T> = { ok: true; value: T } | { ok: false; code: string; source: FailureSource };

import {
  isExpected,
  registeredIds,
  registeredScripts,
  registrationFor,
  type ScriptingApi,
  scriptId,
} from "./registrations";

export interface PermissionsApi {
  contains(request: { origins: string[] }): Promise<boolean>;
  remove(request: { origins: string[] }): Promise<boolean>;
}

/** What the worker asks of the host. Each call is one native port; nothing here is retried. */
export interface TrustTransport {
  status(issuer: string): Promise<Outcome<TrustStatusResult>>;
  remove(issuer: string, instanceId: string): Promise<Outcome<RemoveTrustResult>>;
}

export interface ManagerDeps {
  storage: StorageArea;
  permissions: PermissionsApi;
  scripting: ScriptingApi;
  trust: TrustTransport;
  policy: OriginPolicy;
  now: () => Date;
  /** Ends what is pending for an origin (plan P3 §6 step 2): the page bridge. */
  closeOperations?: (origin: string) => void;
  /** Native calls that may run at once (plan P3 §4: a small fixed number, the excess refused, not queued). */
  maxNative?: number;
}

/** A refusal. `code` is a registry code or one of the extension's own; `source` says who decided. */
export interface Refusal {
  ok: false;
  code:
    | "ORIGIN_INVALID"
    | "PERMISSION_MISSING"
    | "NOT_TRUSTED"
    | "BUSY"
    | "LIMIT"
    | "STORAGE"
    | "SCRIPT"
    | (string & {});
  source: FailureSource;
  problem?: OriginProblem;
  suggestion?: string;
}

export interface Site {
  origin: string;
  approvedAt: string;
  /** The browser permission is still granted. */
  permission: boolean;
  /** The inert script is registered for it. */
  registered: boolean;
}

export type ListResult = { ok: true; sites: Site[]; rejected: number } | Refusal;
export type CheckResult =
  | { ok: true; trusted: boolean; approved: boolean; permission: boolean; approvalRemoved: boolean }
  | Refusal;
export type ApproveResult = { ok: true } | Refusal;
export type NativeRemoval = "removed" | "declined" | "absent" | "changed" | "unreachable" | "unsupported" | "failed";
export type RevokeResult =
  | { ok: true; local: "revoked" | "partial"; native: NativeRemoval; nativeCode?: string }
  | Refusal;

const EXTENSION = "extension" as const;

function refusal(code: Refusal["code"], source: FailureSource = EXTENSION): Refusal {
  return { ok: false, code, source };
}

function refused(failed: { code: string; source: FailureSource }): Refusal {
  return { ok: false, code: failed.code, source: failed.source };
}

export class SiteManager {
  private readonly busy = new Set<string>();
  private nativeRunning = 0;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(private readonly deps: ManagerDeps) {}

  // ---- plumbing ----------------------------------------------------------------------------------------------

  /** Reads, changes and writes the approvals and the registrations one at a time. Short steps only: no native call. */
  private serialized<T>(step: () => Promise<T>): Promise<T> {
    const next = this.chain.then(step, step);
    this.chain = next.catch(() => undefined);
    return next;
  }

  /** One operation per origin at a time; a second one is refused at once, never queued. */
  private async exclusive<T>(origin: string, run: () => Promise<T>): Promise<T | Refusal> {
    if (this.busy.has(origin)) return refusal("BUSY");
    this.busy.add(origin);
    try {
      return await run();
    } finally {
      this.busy.delete(origin);
    }
  }

  private async native<T>(call: () => Promise<Outcome<T>>): Promise<Native<T>> {
    if (this.nativeRunning >= (this.deps.maxNative ?? 2)) return refusal("RATE_LIMITED");
    this.nativeRunning += 1;
    try {
      return await call();
    } finally {
      this.nativeRunning -= 1;
    }
  }

  private async granted(pattern: string): Promise<boolean | null> {
    try {
      return await this.deps.permissions.contains({ origins: [pattern] });
    } catch {
      return null;
    }
  }

  private checkOrigin(input: string): { origin: string; pattern: string } | Refusal {
    const parsed = parseOrigin(input, this.deps.policy);
    if (parsed.ok) return { origin: parsed.origin, pattern: parsed.pattern };
    const refused: Refusal = { ok: false, code: "ORIGIN_INVALID", source: EXTENSION, problem: parsed.problem };
    if (parsed.suggestion !== undefined) refused.suggestion = parsed.suggestion;
    return refused;
  }

  /** Whether this exact origin is approved and the browser still grants it. Reads only; anything unreadable is no. */
  async approved(origin: string): Promise<boolean> {
    return this.serialized(async () => {
      try {
        const { approvals } = await readApprovals(this.deps.storage, this.deps.policy);
        if (!approvals.some((approval) => approval.origin === origin)) return false;
        const pattern = patternOf(origin, this.deps.policy);
        return pattern !== null && (await this.granted(pattern)) === true;
      } catch {
        return false;
      }
    });
  }

  // ---- reconciliation ----------------------------------------------------------------------------------------

  /**
   * Makes registrations and approvals agree, failing closed (plan P3 §4). An approval whose permission is gone is
   * deleted; a registration without an approval, or without its permission, is removed; a missing registration of an
   * approval that is whole is made again. If the state cannot be read, every registration is removed.
   */
  reconcile(): Promise<{ ok: true; dropped: number } | Refusal> {
    return this.serialized(() => this.reconcileNow());
  }

  private async unregisterAll(): Promise<void> {
    try {
      const ids = await registeredIds(this.deps.scripting);
      if (ids.length > 0) await this.deps.scripting.unregisterContentScripts({ ids });
    } catch {
      // Nothing more can be done from here; the worker refuses an orphaned script on its own.
    }
  }

  private async reconcileNow(): Promise<{ ok: true; dropped: number } | Refusal> {
    let read: Awaited<ReturnType<typeof readApprovals>>;
    try {
      read = await readApprovals(this.deps.storage, this.deps.policy);
    } catch {
      await this.unregisterAll();
      return refusal("STORAGE");
    }
    const keep: Approval[] = [];
    const wanted = new Map<string, string>(); // id to pattern
    let dropped = read.rejected;
    for (const approval of read.approvals) {
      const pattern = patternOf(approval.origin, this.deps.policy);
      const granted = pattern === null ? false : await this.granted(pattern);
      if (granted === false || pattern === null) {
        dropped += 1;
        this.deps.closeOperations?.(approval.origin);
        continue;
      }
      keep.push(approval);
      // A permission that could not be read keeps the approval and withholds the script: suspended, not revived.
      if (granted === true) wanted.set(await scriptId(approval.origin), pattern);
    }
    if (dropped > 0) {
      try {
        await writeApprovals(this.deps.storage, keep);
      } catch {
        await this.unregisterAll();
        return refusal("STORAGE");
      }
    }
    try {
      const present = await registeredScripts(this.deps.scripting);
      const expected = (id: string, pattern: string) => registrationFor(id, pattern);
      // Gone: no approval, no permission, or not the registration that this extension would make.
      const stale = [...present.keys()].filter((id) => {
        const pattern = wanted.get(id);
        const found = present.get(id);
        return pattern === undefined || found === undefined || !isExpected(found, expected(id, pattern));
      });
      if (stale.length > 0) await this.deps.scripting.unregisterContentScripts({ ids: stale });
      for (const [id, pattern] of wanted) {
        if (!present.has(id) || stale.includes(id)) {
          await this.deps.scripting.registerContentScripts([expected(id, pattern)]);
        }
      }
    } catch {
      await this.unregisterAll();
      return refusal("SCRIPT");
    }
    return { ok: true, dropped };
  }

  // ---- list ---------------------------------------------------------------------------------------------------

  async list(): Promise<ListResult> {
    const settled = await this.reconcile();
    if (!settled.ok) return settled;
    return this.serialized(async () => {
      let read: Awaited<ReturnType<typeof readApprovals>>;
      let present: Set<string>;
      try {
        read = await readApprovals(this.deps.storage, this.deps.policy);
        present = new Set(await registeredIds(this.deps.scripting));
      } catch {
        return refusal("STORAGE");
      }
      const sites: Site[] = [];
      for (const approval of read.approvals) {
        const pattern = patternOf(approval.origin, this.deps.policy);
        sites.push({
          origin: approval.origin,
          approvedAt: approval.approvedAt,
          permission: pattern !== null && (await this.granted(pattern)) === true,
          registered: present.has(await scriptId(approval.origin)),
        });
      }
      return { ok: true, sites, rejected: read.rejected } as const;
    });
  }

  // ---- check --------------------------------------------------------------------------------------------------

  /**
   * What the host says about an origin, and what this extension holds for it. If the host no longer trusts the
   * origin, or trusts another installation than the one that was approved, the approval has lost its premise and is
   * deleted (the answer says so). The instance id never leaves the worker.
   */
  async check(input: string): Promise<CheckResult> {
    const target = this.checkOrigin(input);
    if ("ok" in target) return target;
    const { origin, pattern } = target;
    return this.exclusive(origin, async (): Promise<CheckResult> => {
      const status = await this.native(() => this.deps.trust.status(origin));
      if (!status.ok) return refused(status);
      const answer = status.value;
      const permission = (await this.granted(pattern)) === true;
      let approved = (await this.stored(origin)) !== null;
      let approvalRemoved = false;
      if (approved) {
        const held = await this.stored(origin);
        const changed = !answer.trusted || (held !== null && held.instanceId !== answer.instanceId);
        if (changed) {
          await this.serialized(async () => {
            await this.removeApproval(origin);
            this.deps.closeOperations?.(origin);
            await this.unregister(origin);
          });
          approved = false;
          approvalRemoved = true;
        }
      }
      return { ok: true, trusted: answer.trusted, approved, permission, approvalRemoved };
    });
  }

  private async stored(origin: string): Promise<Approval | null> {
    try {
      return (
        (await readApprovals(this.deps.storage, this.deps.policy)).approvals.find((a) => a.origin === origin) ?? null
      );
    } catch {
      return null;
    }
  }

  /** Deletes the approval. From then on the worker refuses the origin, whatever else is still in place. */
  private async removeApproval(origin: string): Promise<boolean> {
    try {
      const read = await readApprovals(this.deps.storage, this.deps.policy);
      await writeApprovals(
        this.deps.storage,
        read.approvals.filter((a) => a.origin !== origin),
      );
      return true;
    } catch {
      return false;
    }
  }

  private async unregister(origin: string): Promise<boolean> {
    try {
      await this.deps.scripting.unregisterContentScripts({ ids: [await scriptId(origin)] });
      return true;
    } catch {
      // Not registered, or the browser refused: the worker refuses the origin either way.
      return false;
    }
  }

  // ---- approve ------------------------------------------------------------------------------------------------

  /**
   * Records the approval of an origin whose browser permission the person has just granted, if the host trusts it.
   * Nothing here asks for the permission (only a user gesture can) and nothing enrolls the host.
   */
  async approve(input: string): Promise<ApproveResult> {
    const target = this.checkOrigin(input);
    if ("ok" in target) return target;
    const { origin, pattern } = target;
    return this.exclusive(origin, async (): Promise<ApproveResult> => {
      if ((await this.granted(pattern)) !== true) return refusal("PERMISSION_MISSING");
      const status = await this.native(() => this.deps.trust.status(origin));
      if (!status.ok) return refused(status);
      if (!status.value.trusted) return refusal("INSTANCE_UNTRUSTED", "host");
      const instanceId = status.value.instanceId;
      return this.serialized(async (): Promise<ApproveResult> => {
        // Again, under the same turn as the write: the permission may have been removed while the host answered.
        if ((await this.granted(pattern)) !== true) return refusal("PERMISSION_MISSING");
        let before: Approval[];
        try {
          before = (await readApprovals(this.deps.storage, this.deps.policy)).approvals;
        } catch {
          return refusal("STORAGE");
        }
        const others = before.filter((a) => a.origin !== origin);
        if (others.length >= MAX_APPROVALS) return refusal("LIMIT");
        const record: Approval = { origin, issuer: origin, instanceId, approvedAt: this.deps.now().toISOString() };
        try {
          await writeApprovals(this.deps.storage, [...others, record]);
        } catch {
          return refusal("STORAGE");
        }
        try {
          const id = await scriptId(origin);
          if ((await registeredIds(this.deps.scripting)).includes(id)) {
            await this.deps.scripting.unregisterContentScripts({ ids: [id] });
          }
          await this.deps.scripting.registerContentScripts([registrationFor(id, pattern)]);
        } catch {
          // Whatever failed, the origin is not connected: put the approvals back as they were and remove the script.
          try {
            await writeApprovals(this.deps.storage, before);
          } catch {
            // The next reconciliation drops an approval that has no script and no way to be used.
          }
          // Only this origin's registration is removed; every other one goes only if even that fails.
          if (!(await this.unregister(origin))) await this.unregisterAll();
          return refusal("SCRIPT");
        }
        return { ok: true };
      });
    });
  }

  // ---- revoke -------------------------------------------------------------------------------------------------

  /**
   * Disconnects an origin and asks the host to forget it. Whatever the host answers, this extension no longer
   * serves the origin: if the person declines the native window or the host cannot be reached, the answer says that
   * the native record remains. It never claims that a signature already made or handed over is undone.
   */
  async revoke(input: string): Promise<RevokeResult> {
    const target = this.checkOrigin(input);
    if ("ok" in target) return target;
    const { origin, pattern } = target;
    return this.exclusive(origin, async (): Promise<RevokeResult> => {
      // Steps 1 to 3 of the order, under the same turn as every other change of approvals.
      const local = await this.serialized(async () => {
        const removed = await this.removeApproval(origin); // 1. stop new requests (the worker refuses the origin)
        this.deps.closeOperations?.(origin); //                 2. disconnect pending ports
        const unregistered = await this.unregister(origin); //  3. unregister the script ...
        let gone = false;
        try {
          // ... and remove the permission; the browser's own answer is not enough, it is asked again (a broader grant
          // of the browser may keep the access although the narrower one was removed).
          gone =
            (await this.deps.permissions.remove({ origins: [pattern] })) && (await this.granted(pattern)) === false;
        } catch {
          gone = false;
        }
        return removed && unregistered && gone ? ("revoked" as const) : ("partial" as const);
      });
      // 4. The host. Its answer, and the person's, decide only what is said about it.
      const status = await this.native(() => this.deps.trust.status(origin));
      if (!status.ok) return { ok: true, local, ...nativeFailure(status.code) };
      if (!status.value.trusted) return { ok: true, local, native: "absent" };
      const instanceId = status.value.instanceId;
      const removed = await this.native(() => this.deps.trust.remove(origin, instanceId));
      if (removed.ok) return { ok: true, local, native: "removed" };
      return { ok: true, local, ...nativeFailure(removed.code) };
    });
  }
}

/** What a failed native step means for the person: the extension side is revoked either way. */
function nativeFailure(code: string): { native: NativeRemoval; nativeCode?: string } {
  if (code === "CONSENT_DECLINED") return { native: "declined", nativeCode: code };
  // The host refuses the removal when no record matches or the record it showed changed meanwhile: it may still trust the origin.
  if (code === "INSTANCE_UNTRUSTED") return { native: "changed", nativeCode: code };
  if (code === "DRIVER_UNAVAILABLE" || code === "VERSION_UNSUPPORTED")
    return { native: "unsupported", nativeCode: code };
  if (["HOST_MISSING", "NATIVE_DISCONNECTED", "TIMEOUT", "ORIGIN_DENIED", "RATE_LIMITED"].includes(code)) {
    return { native: "unreachable", nativeCode: code };
  }
  return { native: "failed", nativeCode: code };
}
