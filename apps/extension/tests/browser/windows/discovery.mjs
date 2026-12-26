// SPDX-License-Identifier: GPL-3.0-or-later
// Candidate discovery and installation of the assisted Windows campaign (level B of P3-D3). Everything that DECIDES is here and
// reaches the machine only through injected ports, so the order of the steps and every refusal are tested on any machine.
//
// The defect this replaces: start() took the first chrome-extension service worker the browser listed. On a physical Windows 11
// machine that was Chrome's built-in Hangouts extension, the synthetic host was registered for it, and the installation was
// recorded as passed. Nothing below accepts "the first extension", a name alone or a version alone.
//
// An extension is accepted only with an IDENTITY signal (what it is) and a BINDING signal (that it was loaded from this
// campaign's own unpacked artifact), and with no contradiction:
//   identity: the browser serves the very bytes of the built manifest.json and of the service worker script (content), or, when
//             the browser cannot serve them, its own Preferences record the same name and version for that id (declared).
//   binding:  the browser's Preferences record the artifact directory as the path of that id (a record the browser wrote), or the
//             id equals the identifier the browser derives from that directory (an unpacked extension without a "key").
//   contradiction: served bytes that differ, a recorded path that is another folder, a live worker at another script.
// When the binding cannot be observed (the Preferences are written lazily and the derivation is an assumption about the
// browser), the maintainer may confirm the id the tool printed; the identity checks and the contradictions still apply.
// Two candidates that pass are an ambiguity and are always refused.
import { createHash } from "node:crypto";

export const EXTENSION_ID = /^[a-p]{32}$/;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const MAX_PROBES = 40;

/** The identifier Chrome and Edge derive from the absolute path of an unpacked extension that has no "key" (UTF-16LE on Windows). */
export function idFromPath(path) {
  const digest = createHash("sha256").update(Buffer.from(path, "utf16le")).digest();
  return [...digest.subarray(0, 16)].map((byte) => String.fromCharCode(97 + (byte >> 4), 97 + (byte & 15))).join("");
}

/** The spellings of one directory the browser may have hashed: as given, the other drive-letter case, forward-slash free. */
export function pathVariants(dir) {
  const plain = String(dir).replaceAll("/", "\\").replace(/\\+$/, "");
  const letter = /^([A-Za-z]):/.exec(plain);
  const variants = new Set([plain]);
  if (letter) {
    variants.add(letter[1].toUpperCase() + plain.slice(1));
    variants.add(letter[1].toLowerCase() + plain.slice(1));
  }
  return [...variants];
}

const samePath = (a, b) =>
  typeof a === "string" &&
  typeof b === "string" &&
  a.replaceAll("/", "\\").replace(/\\+$/, "").toLowerCase() ===
    b.replaceAll("/", "\\").replace(/\\+$/, "").toLowerCase();

/** What the candidate artifact must look like, read from the directory the build wrote (never from the browser). */
export function expectedArtifact({ dir, readFile }) {
  const manifestBytes = readFile(`${dir}\\manifest.json`);
  const manifest = JSON.parse(Buffer.from(manifestBytes).toString("utf8"));
  const worker = manifest?.background?.service_worker;
  if (typeof worker !== "string" || worker === "") throw new Error("the built manifest declares no service worker");
  return {
    dir,
    name: manifest.name,
    version: manifest.version,
    manifestVersion: manifest.manifest_version,
    worker,
    manifestSha256: sha256(manifestBytes),
    workerSha256: sha256(readFile(`${dir}\\${worker.replaceAll("/", "\\")}`)),
  };
}

/** Ids the browser has listed, the Preferences know about, or the artifact path implies. Nothing here is trusted yet. */
export function candidateIds({ targets, preferences, expected }) {
  const ids = new Map(); // id -> where it came from
  const add = (id, source) => {
    if (EXTENSION_ID.test(id ?? "")) ids.set(id, [...(ids.get(id) ?? []), source]);
  };
  for (const target of targets ?? []) {
    const match = /^chrome-extension:\/\/([a-p]{32})\//.exec(target?.url ?? "");
    if (match) add(match[1], `target:${target.type}`);
  }
  for (const [id, record] of Object.entries(preferences?.extensions?.settings ?? {}))
    if (samePath(record?.path, expected.dir) || record?.manifest?.name === expected.name) add(id, "preferences");
  for (const variant of pathVariants(expected.dir)) add(idFromPath(variant), "derived-from-path");
  return ids;
}

/** Looks at one candidate and returns every signal, whatever the verdict: the diagnostics show why it was ignored or refused. */
export async function assess(id, sources, expected, ports, preferences, targets) {
  const signals = { id, sources, identity: [], binding: [], contradictions: [], notes: [] };
  const served = async (relative, wanted) => {
    let bytes = null;
    try {
      bytes = await ports.readExtensionFile(id, relative);
    } catch {
      bytes = null;
    }
    if (bytes === null || bytes === undefined) return "unreadable";
    return sha256(bytes) === wanted ? "match" : "differs";
  };
  const manifest = await served("manifest.json", expected.manifestSha256);
  const script = manifest === "match" ? await served(expected.worker, expected.workerSha256) : "unchecked";
  if (manifest === "match" && script === "match") signals.identity.push("content");
  if (manifest === "differs") signals.contradictions.push("the manifest served by the browser is not the built one");
  if (manifest === "match" && script === "differs")
    signals.contradictions.push("the service worker script served by the browser is not the built one");
  if (manifest === "unreadable") signals.notes.push("the browser did not serve manifest.json for this id");

  const record = preferences?.extensions?.settings?.[id];
  if (record) {
    const declared = record.manifest ?? {};
    if (declared.name === expected.name && declared.version === expected.version && manifest === "unreadable")
      signals.identity.push("declared");
    if (declared.name !== undefined && (declared.name !== expected.name || declared.version !== expected.version))
      signals.contradictions.push("the browser's record has another name or version");
    if (typeof record.path === "string") {
      if (samePath(record.path, expected.dir)) signals.binding.push("preferences-path");
      else signals.contradictions.push("the browser's record loads this id from another folder");
    }
  }
  if (pathVariants(expected.dir).some((variant) => idFromPath(variant) === id)) signals.binding.push("derived-id");

  for (const target of targets ?? []) {
    const match = /^chrome-extension:\/\/([a-p]{32})\/(.*)$/.exec(target?.url ?? "");
    if (match?.[1] === id && target.type === "service_worker" && match[2] !== expected.worker)
      signals.contradictions.push("the live service worker runs another script");
  }
  return signals;
}

const accepted = (signals, confirmId) =>
  signals.contradictions.length === 0 &&
  signals.identity.length > 0 &&
  (signals.binding.length > 0 || (confirmId !== undefined && signals.id === confirmId));

/** One look at the browser. Returns { found, ambiguous, rejected, seen } and decides nothing about time. */
export async function discoverOnce({ ports, expected, confirmId }) {
  const listed = await ports.listTargets();
  const targets = listed ?? [];
  const preferences = (await ports.readPreferences()) ?? null;
  const ids = candidateIds({ targets, preferences, expected });
  const order = [...ids.keys()].slice(0, MAX_PROBES);
  const seen = [];
  for (const id of order) seen.push(await assess(id, ids.get(id), expected, ports, preferences, targets));
  const passing = seen.filter((signals) => accepted(signals, confirmId));
  return {
    found: passing.length === 1 && ids.size <= MAX_PROBES ? passing[0] : null, // unexamined candidates could hide an ambiguity
    ambiguous: passing.length > 1 ? passing : null,
    seen,
    reachable: listed !== null,
    truncated: ids.size > MAX_PROBES,
  };
}

/** What the maintainer reads when nothing was accepted: what the browser showed, and why each candidate was set aside. */
export function diagnose({ seen, ambiguous, reachable, expected, confirmId, truncated }) {
  const lines = [];
  if (!reachable) lines.push("the browser's debugging port did not answer: the window may have closed");
  if (ambiguous)
    lines.push(
      `ambiguous: ${ambiguous.map((signals) => signals.id).join(", ")} all look like the artifact; remove the extras from the extensions page and run start again`,
    );
  for (const signals of seen) {
    const why = [
      ...signals.contradictions,
      ...(signals.identity.length === 0 ? ["not the SignPort synthetic build"] : []),
      ...(signals.identity.length > 0 && signals.binding.length === 0 && signals.contradictions.length === 0
        ? [
            "looks like the build but its folder could not be confirmed: rerun start with --confirm-extension-id " +
              signals.id +
              " if this is the one you loaded",
          ]
        : []),
      ...signals.notes,
    ];
    lines.push(`${signals.id} [${signals.sources.join(",")}]: ${why.join("; ") || "candidate"}`);
  }
  if (seen.length === 0) lines.push("the browser lists no extension at all yet");
  if (truncated) lines.push(`only the first ${MAX_PROBES} candidates were examined`);
  if (confirmId && !seen.some((signals) => signals.id === confirmId))
    lines.push(`the confirmed id ${confirmId} was not seen in this browser`);
  lines.push(
    `expected: name ${JSON.stringify(expected.name)}, version ${expected.version}, service worker ${expected.worker}, loaded from the artifact folder`,
  );
  lines.push(
    "check: Developer mode is on, 'Load unpacked' was used on exactly that folder, and the extension shows no error on the extensions page",
  );
  return lines;
}

/** Waits for the candidate: it may load late, and its worker may be asleep (then it has no target but is still readable). */
export async function discoverExtension({ ports, expected, confirmId, timeoutMs, pollMs = 1000, clock }) {
  const now = clock?.now ?? Date.now;
  const sleep = clock?.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms)));
  const deadline = now() + timeoutMs;
  let last = { seen: [], ambiguous: null, found: null, truncated: false };
  let reachable = false;
  for (;;) {
    last = await discoverOnce({ ports, expected, confirmId });
    reachable = reachable || last.reachable;
    if (last.ambiguous)
      return { ok: false, ambiguous: true, diagnostics: diagnose({ ...last, reachable, expected, confirmId }) };
    if (last.found) return { ok: true, signals: last.found };
    if (now() >= deadline) break;
    await sleep(pollMs);
  }
  return { ok: false, ambiguous: false, diagnostics: diagnose({ ...last, reachable, expected, confirmId }) };
}

/**
 * Installs the campaign's registration for ONE verified extension, in an order that cannot leave a false pass:
 *   1 discover and verify  2 write the manifest for exactly that id  3 record the intent  4 write the key
 *   5 verify the same id again  6 record the registration  7 record W01.
 * A failure anywhere after 4 removes the key this call wrote (only if it still holds this campaign's value) and records no pass.
 * The intent of step 3 is what lets cleanup remove a key whose creation was interrupted before step 6.
 */
export async function installExtension({ ports, state, name, expected, confirmId, timeoutMs, clock, keys }) {
  const found = await discoverExtension({ ports, expected, confirmId, timeoutMs, clock });
  if (!found.ok) {
    await ports.recordAttempt({ outcome: "not-verified", diagnostics: found.diagnostics });
    return { ok: false, stage: "discovery", diagnostics: found.diagnostics };
  }
  const id = found.signals.id;
  const existing = await ports.registryDefault(keys.test);
  if (existing !== null && existing !== undefined) {
    const reason = "a registration of the test host already exists under this user: refusing to replace it";
    await ports.recordAttempt({ outcome: "registry-conflict", extensionId: id, diagnostics: [reason] });
    return { ok: false, stage: "registry", diagnostics: [reason] };
  }
  const manifestPath = await ports.writeNativeManifest(id);
  state.registrations[name] = { pending: true, key: keys.test, manifest: manifestPath, extensionId: id };
  await ports.saveState(state); // before the key exists: an interruption after this line is recoverable by cleanup
  let written = false;
  try {
    written = await ports.registryAdd(keys.test, manifestPath);
    if (!written) throw new Error("the registration could not be written");
    const after = await discoverOnce({
      ports,
      expected,
      confirmId: found.signals.binding.length === 0 ? id : undefined,
    });
    if (!after.found || after.found.id !== id) throw new Error("the verified extension is no longer present");
    state.registrations[name] = { created: true, key: keys.test, manifest: manifestPath, extensionId: id };
    state.ids[name] = id;
    state.installs = {
      ...state.installs,
      [name]: {
        verified: true,
        extensionId: id,
        identity: found.signals.identity,
        binding: found.signals.binding,
        confirmed: found.signals.binding.length === 0,
      },
    };
    await ports.saveState(state);
  } catch (error) {
    // Roll back only what this call wrote, and only while the key still holds this campaign's own value.
    const diagnostics = [String(error?.message ?? error)];
    try {
      if ((await ports.registryDefault(keys.test)) === manifestPath) await ports.registryDelete(keys.test);
    } catch (rollbackError) {
      diagnostics.push(`rollback: ${String(rollbackError?.message ?? rollbackError)}`);
    }
    // The ownership record is dropped only once the key is observed gone: otherwise the intent stays for the cleanup.
    const stillThere = (await ports.registryDefault(keys.test).catch(() => manifestPath)) === manifestPath;
    if (stillThere) {
      state.registrations[name] = { pending: true, key: keys.test, manifest: manifestPath, extensionId: id };
      diagnostics.push("the registration could not be removed: it stays recorded for the cleanup");
    } else delete state.registrations[name];
    delete state.ids[name];
    if (state.installs) delete state.installs[name];
    await Promise.resolve()
      .then(() => ports.saveState(state))
      .catch(() => {});
    await Promise.resolve()
      .then(() =>
        ports.recordAttempt({
          outcome: stillThere ? "rollback-failed" : "registration-failed",
          extensionId: id,
          diagnostics,
        }),
      )
      .catch(() => {});
    return { ok: false, stage: "registration", diagnostics };
  }
  await ports.recordInstall({
    extensionId: id,
    identity: found.signals.identity,
    binding: found.signals.binding,
    confirmed: found.signals.binding.length === 0,
  });
  return { ok: true, extensionId: id, signals: found.signals };
}

/** The artifact that start verifies must be the one prepare built and recorded: a rebuilt or edited folder is refused. */
export function artifactMatchesPrepared(expected, recorded) {
  return (
    recorded?.manifestSha256 === expected.manifestSha256 &&
    typeof recorded?.workerSha256 === "string" &&
    recorded.workerSha256 === expected.workerSha256
  );
}
