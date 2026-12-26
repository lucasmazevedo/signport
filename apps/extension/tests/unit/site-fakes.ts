// SPDX-License-Identifier: GPL-3.0-or-later
// In-memory stand-ins for the browser APIs and the host that the site manager uses. Synthetic only: they record
// every call in one shared log so that a test can assert the ORDER of the steps, which is what revocation is about.
import type { StorageArea } from "../../src/lib/approvals";
import { failure } from "../../src/lib/errors";
import type { ManagerDeps, PermissionsApi, TrustTransport } from "../../src/lib/manager";
import type { Outcome, RemoveTrustResult, TrustStatusResult } from "../../src/lib/protocol";
import type { RegisteredScript, ScriptingApi, ScriptRegistration } from "../../src/lib/registrations";

export const INSTANCE_A = "01936f3c-0000-7000-8000-0000000000aa";
export const INSTANCE_B = "01936f3c-0000-7000-8000-0000000000bb";
export const SITE_A = "https://a.example.invalid";
export const SITE_B = "https://b.example.invalid:8443";

export class Log {
  readonly entries: string[] = [];
  push(entry: string): void {
    this.entries.push(entry);
  }
  /** The entries that start with a prefix, in order. */
  of(prefix: string): string[] {
    return this.entries.filter((entry) => entry.startsWith(prefix));
  }
}

export class FakeStorage implements StorageArea {
  data: Record<string, unknown> = {};
  failGet = false;
  failSet = false;
  /** Called before every read, to run a step "between" two operations of the code under test. */
  beforeGet: (() => void) | undefined;
  constructor(private readonly log: Log) {}
  async get(key: string): Promise<Record<string, unknown>> {
    this.beforeGet?.();
    if (this.failGet) throw new Error("storage unreadable");
    return key in this.data ? { [key]: structuredClone(this.data[key]) } : {};
  }
  async set(items: Record<string, unknown>): Promise<void> {
    if (this.failSet) throw new Error("storage not writable");
    this.log.push(`storage:set ${JSON.stringify(Object.keys(items))}`);
    for (const [key, value] of Object.entries(items)) this.data[key] = structuredClone(value);
  }
}

export class FakePermissions implements PermissionsApi {
  readonly granted = new Set<string>();
  failContains = false;
  failRemove = false;
  /** Answers that the permission was removed and keeps it (a broader grant of the browser, for instance). */
  lieOnRemove = false;
  /** Runs when the code under test asks whether a permission is held, to change the world in the meantime. */
  onContains: (() => void) | undefined;
  constructor(private readonly log: Log) {}
  async contains(request: { origins: string[] }): Promise<boolean> {
    this.onContains?.();
    if (this.failContains) throw new Error("permissions unavailable");
    return request.origins.every((origin) => this.granted.has(origin));
  }
  async remove(request: { origins: string[] }): Promise<boolean> {
    this.log.push(`permissions:remove ${request.origins.join(",")}`);
    if (this.failRemove) return false;
    if (this.lieOnRemove) return true;
    for (const origin of request.origins) this.granted.delete(origin);
    return true;
  }
}

export class FakeScripting implements ScriptingApi {
  readonly scripts = new Map<string, ScriptRegistration>();
  /** Registrations of something else that must never be touched. */
  readonly foreign = new Set<string>();
  failRegister = false;
  failList = false;
  failUnregister = false;
  constructor(private readonly log: Log) {}
  async registerContentScripts(scripts: ScriptRegistration[]): Promise<void> {
    if (this.failRegister) throw new Error("registration refused");
    for (const script of scripts) {
      if (this.scripts.has(script.id)) throw new Error("duplicate script id");
      this.log.push(`scripting:register ${script.matches.join(",")}`);
      this.scripts.set(script.id, script);
    }
  }
  async unregisterContentScripts(filter: { ids: string[] }): Promise<void> {
    if (this.failUnregister) throw new Error("unregister refused");
    for (const id of filter.ids) {
      this.log.push(`scripting:unregister ${this.scripts.get(id)?.matches.join(",") ?? "unknown"}`);
      this.scripts.delete(id);
      this.foreign.delete(id);
    }
  }
  async getRegisteredContentScripts(): Promise<RegisteredScript[]> {
    if (this.failList) throw new Error("cannot list");
    return [...this.scripts.values(), ...[...this.foreign].map((id) => ({ id }))];
  }
}

/** The host: a table of what it trusts, and a scripted answer for each of its two trust actions. */
export class FakeHost implements TrustTransport {
  /** issuer to instance id */
  readonly trusted = new Map<string, string>();
  statusFailure: string | undefined;
  removeFailure: string | undefined;
  statusCalls = 0;
  removeCalls: { issuer: string; instanceId: string }[] = [];
  /** Waits for the test before answering, to hold an operation open. */
  holdStatus: Promise<void> | undefined;
  holdRemove: Promise<void> | undefined;
  constructor(private readonly log: Log) {}
  async status(issuer: string): Promise<Outcome<TrustStatusResult>> {
    this.statusCalls += 1;
    this.log.push(`host:status ${issuer}`);
    await this.holdStatus;
    if (this.statusFailure) return failure(this.statusFailure, undefined, "host");
    const instanceId = this.trusted.get(issuer);
    return { ok: true, value: instanceId === undefined ? { trusted: false } : { trusted: true, instanceId } };
  }
  async remove(issuer: string, instanceId: string): Promise<Outcome<RemoveTrustResult>> {
    this.removeCalls.push({ issuer, instanceId });
    this.log.push(`host:remove ${issuer}`);
    await this.holdRemove;
    if (this.removeFailure) return failure(this.removeFailure, undefined, "host");
    if (this.trusted.get(issuer) !== instanceId) return failure("INSTANCE_UNTRUSTED", undefined, "host");
    this.trusted.delete(issuer);
    return { ok: true, value: { removed: true } };
  }
}

export interface World {
  log: Log;
  storage: FakeStorage;
  permissions: FakePermissions;
  scripting: FakeScripting;
  host: FakeHost;
  closed: string[];
  deps: ManagerDeps;
}

export function world(overrides: Partial<ManagerDeps> = {}): World {
  const log = new Log();
  const storage = new FakeStorage(log);
  const permissions = new FakePermissions(log);
  const scripting = new FakeScripting(log);
  const host = new FakeHost(log);
  const closed: string[] = [];
  const deps: ManagerDeps = {
    storage,
    permissions,
    scripting,
    trust: host,
    policy: { allowLocalhost: false },
    now: () => new Date("2026-12-19T12:00:00.000Z"),
    closeOperations: (origin) => {
      log.push(`close ${origin}`);
      closed.push(origin);
    },
    ...overrides,
  };
  return { log, storage, permissions, scripting, host, closed, deps };
}

/** The pattern the extension requests for an origin: the port is always explicit. */
export const patternFor = (origin: string): string => {
  const url = new URL(origin);
  return `https://${url.hostname}:${url.port === "" ? "443" : url.port}/*`;
};
