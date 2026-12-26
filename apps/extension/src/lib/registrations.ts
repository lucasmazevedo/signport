// SPDX-License-Identifier: GPL-3.0-or-later
// The content scripts that the extension registers at run time, one per approved origin (plan P3 §4). In this stage
// the script is inert: it does nothing, sends nothing and reads nothing, so the page learns nothing from its presence
// (page operations are P3-D4). It is registered for the main frame only. Unregistering does not remove a script that
// is already running in a page: revocation is enforced in the worker, which also refuses an orphaned script.

/** The file of the inert script, built from src/entrypoints/inert.ts. */
export const SCRIPT_FILE = "inert.js";

/** Every id this extension registers starts with this, so that anything else is never touched. */
export const ID_PREFIX = "signport-site-";

export interface ScriptRegistration {
  id: string;
  matches: string[];
  js: string[];
  runAt: "document_idle";
  allFrames: false;
  world: "ISOLATED";
  persistAcrossSessions: true;
}

/** The slice of `scripting` that is used, so that tests run it without a browser. */
export interface ScriptingApi {
  registerContentScripts(scripts: ScriptRegistration[]): Promise<void>;
  unregisterContentScripts(filter: { ids: string[] }): Promise<void>;
  getRegisteredContentScripts(): Promise<RegisteredScript[]>;
}

/** What the browser reports of a registration. Only what is compared is named; the rest is not read. */
export interface RegisteredScript {
  id: string;
  matches?: string[] | undefined;
  js?: string[] | undefined;
  allFrames?: boolean | undefined;
  world?: string | undefined;
  runAt?: string | undefined;
  persistAcrossSessions?: boolean | undefined;
}

/** A fixed-length id from the origin, so that the id is stable, short and never the origin itself. */
export async function scriptId(origin: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(origin));
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${ID_PREFIX}${hex}`;
}

export function registrationFor(id: string, pattern: string): ScriptRegistration {
  return {
    id,
    matches: [pattern],
    js: [SCRIPT_FILE],
    runAt: "document_idle",
    allFrames: false,
    world: "ISOLATED",
    persistAcrossSessions: true,
  };
}

/** This extension's registrations by id. Anything with another prefix belongs to nobody here and is ignored. */
export async function registeredScripts(scripting: ScriptingApi): Promise<Map<string, RegisteredScript>> {
  const found = new Map<string, RegisteredScript>();
  for (const script of await scripting.getRegisteredContentScripts()) {
    if (script.id.startsWith(ID_PREFIX)) found.set(script.id, script);
  }
  return found;
}

export async function registeredIds(scripting: ScriptingApi): Promise<string[]> {
  return [...(await registeredScripts(scripting)).keys()];
}

/**
 * Whether a registration is exactly the one that this extension would make for the pattern: the same page pattern, the
 * inert file only, the main frame, the isolated world. A registration that differs in any of them is not trusted to be
 * what the worker believes it is, and is made again.
 */
export function isExpected(found: RegisteredScript, expected: ScriptRegistration): boolean {
  return (
    found.id === expected.id &&
    JSON.stringify(found.matches) === JSON.stringify(expected.matches) &&
    JSON.stringify(found.js) === JSON.stringify(expected.js) &&
    found.allFrames === expected.allFrames &&
    found.world === expected.world &&
    found.runAt === expected.runAt &&
    found.persistAcrossSessions === expected.persistAcrossSessions
  );
}
