// SPDX-License-Identifier: GPL-3.0-or-later
// What the extension remembers (plan P3 §4, Storage): the approved origin, the issuer (equal to the origin in the
// current deployment model, plan P3 §6.1), the instance id the host reported and the approval time. Nothing else:
// no authorization, digest, signature or certificate. Tampered storage cannot create trust, because the host checks
// its own store; and what is read is checked again here, entry by entry, with the rules of the build, so that an
// entry that does not pass is not an approval.

import { type OriginPolicy, parseOrigin } from "./origin";

export interface Approval {
  origin: string;
  issuer: string;
  instanceId: string;
  approvedAt: string;
}

/** The host stores at most 32 installations (plan P2 §6.5); the extension never approves more origins than that. */
export const MAX_APPROVALS = 32;

export const STORAGE_KEY = "approvals";

/** The slice of `storage.local` that is used, so that tests run it without a browser. */
export interface StorageArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const KEYS = ["approvedAt", "instanceId", "issuer", "origin"];

function isApproval(value: unknown, policy: OriginPolicy): value is Approval {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  if (Object.keys(value).sort().join() !== KEYS.join()) return false;
  const entry = value as Record<string, unknown>;
  if (typeof entry.origin !== "string" || typeof entry.issuer !== "string") return false;
  if (typeof entry.instanceId !== "string" || !UUID.test(entry.instanceId)) return false;
  if (typeof entry.approvedAt !== "string" || Number.isNaN(Date.parse(entry.approvedAt))) return false;
  const parsed = parseOrigin(entry.origin, policy);
  return parsed.ok && parsed.origin === entry.origin && entry.issuer === entry.origin;
}

export interface ReadApprovals {
  approvals: Approval[];
  /** Entries that were present and are not approvals: dropped, and the next write removes them. */
  rejected: number;
}

/** Valid entries only, each once, at most MAX_APPROVALS. A value of another shape is no approvals at all. */
export async function readApprovals(area: StorageArea, policy: OriginPolicy): Promise<ReadApprovals> {
  const stored = (await area.get(STORAGE_KEY))[STORAGE_KEY];
  if (stored === undefined) return { approvals: [], rejected: 0 };
  if (!Array.isArray(stored)) return { approvals: [], rejected: 1 };
  const approvals: Approval[] = [];
  const seen = new Set<string>();
  let rejected = 0;
  for (const entry of stored) {
    if (isApproval(entry, policy) && !seen.has(entry.origin) && approvals.length < MAX_APPROVALS) {
      seen.add(entry.origin);
      approvals.push({
        origin: entry.origin,
        issuer: entry.issuer,
        instanceId: entry.instanceId,
        approvedAt: entry.approvedAt,
      });
    } else {
      rejected += 1;
    }
  }
  return { approvals, rejected };
}

export async function writeApprovals(area: StorageArea, approvals: readonly Approval[]): Promise<void> {
  await area.set({ [STORAGE_KEY]: approvals.map((a) => ({ ...a })) });
}
