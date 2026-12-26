// SPDX-License-Identifier: GPL-3.0-or-later
// Normal close of the browser a campaign started, and the proof that it is gone. Test only.
//
// Disconnecting a CDP session is NOT closing a browser: in Playwright 1.64.1 a browser reached with connectOverCDP has a
// `browser.close()` that only closes the WebSocket (coreBundle.js, WebSocketTransport.closeAndWait). The browser's own request to
// close is the DevTools protocol command `Browser.close` (what Playwright itself sends to a browser it launched). It is
// asynchronous: the command returns before the processes end, so what proves a close is the processes ending and the profile
// being released, never the reply and never the disconnection.
//
// A forced kill (taskkill /F) gives the browser no chance to write what it holds in memory (preferences, extension state are
// committed on a delay), so it is not a restart: it is used only to recover a browser that did not close, after the failure to
// close has been recorded and the scenario has been failed as an infrastructure failure.
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { InfrastructureFailure } from "../bounded.mjs";

export const CLOSE = Object.freeze({
  requestMs: 15_000, // the Browser.close command itself
  exitMs: 45_000, // from the request until every process of this profile has ended and the profile is released
  pollMs: 250,
});

/**
 * Closes the browser normally and waits until it is really gone.
 * ports: owns() -> bool (the process is the one this campaign started), requestClose() -> Promise,
 *        processes() -> number (how many processes still carry this campaign's profile), locked() -> bool (profile in use),
 *        now() (monotonic ms), sleep(ms) -> Promise, emit(kind, data).
 * Returns { mechanism, durationMs }. Throws InfrastructureFailure when the browser is not ours or does not end in time; it never
 * kills anything itself.
 */
export async function closeGracefully(
  ports,
  { requestMs = CLOSE.requestMs, exitMs = CLOSE.exitMs, pollMs = CLOSE.pollMs } = {},
) {
  const mechanism = "Browser.close";
  if (!ports.owns())
    throw new InfrastructureFailure("the browser process is not the one this campaign started: it is not closed", {
      mechanism,
      reason: "ownership",
    });
  // The endpoint that will be asked to close is the process this campaign started (not whoever listens on the port now).
  if (ports.endpointIsOwn && !(await ports.endpointIsOwn()))
    throw new InfrastructureFailure("the debugging endpoint does not belong to the browser this campaign started", {
      mechanism,
      reason: "endpoint",
    });
  // A proof by "no process left" is worth something only if the processes were visible to begin with.
  const initial = ports.processes();
  if (initial === null || initial === 0)
    throw new InfrastructureFailure("the processes of the profile cannot be seen: the close could not be proven", {
      mechanism,
      reason: "blind",
      processes: initial,
    });
  const began = ports.now();
  ports.emit("browser-close-requested", { mechanism, processes: initial });
  // The reply may never come (the connection ends with the browser): only a failure BEFORE any process ended is a failure here.
  let requested = "sent";
  await Promise.race([
    Promise.resolve()
      .then(() => ports.requestClose())
      .then(
        () => {
          requested = "answered";
        },
        (error) => {
          requested = `refused: ${String(error?.message ?? error).slice(0, 120)}`;
        },
      ),
    ports.sleep(requestMs).then(() => {
      requested = "no answer";
    }),
  ]);
  for (;;) {
    const remaining = ports.processes();
    const locked = ports.locked();
    const mainGone = ports.mainGone ? ports.mainGone() : true;
    if (remaining === 0 && !locked && mainGone) {
      const durationMs = ports.now() - began;
      ports.emit("browser-exited", { mechanism, durationMs, processes: 0, profileReleased: true, request: requested });
      return { mechanism, durationMs };
    }
    const elapsed = ports.now() - began;
    if (elapsed >= exitMs) {
      ports.emit("browser-close-failed", {
        mechanism,
        durationMs: elapsed,
        processes: remaining,
        profileReleased: !locked,
        mainProcessGone: mainGone,
        request: requested,
      });
      throw new InfrastructureFailure(
        `the browser did not close normally in ${exitMs} ms (${remaining} processes remain, profile ${locked ? "still in use" : "released"})`,
        { mechanism, processes: remaining, profileReleased: !locked, request: requested, elapsedMs: elapsed },
      );
    }
    await ports.sleep(pollMs);
  }
}

/** The host patterns the browser itself recorded as granted to an extension, read from its (closed) preference files. */
export function grantedHostsFrom(preferences, extensionId) {
  const entry = preferences?.extensions?.settings?.[extensionId];
  const hosts = (key) => [...(entry?.[key]?.explicit_host ?? [])].map(String).sort();
  return {
    known: entry !== undefined,
    granted: hosts("granted_permissions"),
    active: hosts("active_permissions"),
  };
}

/** Logical, non-identifying name of a profile: which browser and a short digest of its folder, never the path. */
export const profileLabel = (browser, dir, hash) => `${browser}:${hash(dir).slice(0, 8)}`;

/** Processes whose command line names this user-data-dir exactly (a prefix of another profile's folder does not match). */
export function matchProfileProcesses(lines, profile) {
  // Windows paths are not case sensitive, and a path with a space is quoted either around the whole argument or around the value.
  const windows = /^[A-Za-z]:[\\/]/.test(profile);
  const fold = (text) => (windows ? text.toLowerCase() : text);
  const head = fold("--user-data-dir=");
  const wanted = fold(profile);
  const found = [];
  for (const line of lines) {
    const command = fold(line.command);
    for (let at = command.indexOf(head); at >= 0; at = command.indexOf(head, at + 1)) {
      let start = at + head.length;
      if (command[start] === '"') start += 1; // --user-data-dir="C:\a b"
      if (!command.startsWith(wanted, start)) continue;
      const next = command[start + wanted.length];
      if (next === undefined || next === " " || next === '"') {
        found.push(line.pid);
        break;
      }
    }
  }
  return found;
}

/**
 * { pid, command } of every running process, read-only (Windows: CIM; elsewhere: ps). NULL when the list cannot be read: an
 * unreadable list is "unknown", never "no process", so it can never prove that a browser ended.
 */
export function listProcesses(spawn, platform = process.platform) {
  if (platform === "win32") {
    const script =
      'Get-CimInstance Win32_Process | Where-Object { $_.CommandLine } | ForEach-Object { "$($_.ProcessId)`t$($_.CommandLine)" }';
    const out = spawn("powershell", ["-NoProfile", "-Command", script]);
    if (out.status !== 0 || !String(out.stdout ?? "").trim()) return null;
    return String(out.stdout)
      .split(/\r?\n/)
      .map((line) => {
        const at = line.indexOf("\t");
        return at > 0 ? { pid: Number(line.slice(0, at)), command: line.slice(at + 1) } : null;
      })
      .filter(Boolean);
  }
  const out = spawn("ps", ["-axo", "pid=,command="]);
  if (out.status !== 0 || !String(out.stdout ?? "").trim()) return null;
  return String(out.stdout)
    .split("\n")
    .map((line) => /^\s*(\d+)\s+(.*)$/.exec(line))
    .filter(Boolean)
    .map((match) => ({ pid: Number(match[1]), command: match[2] }));
}

/**
 * Whether the browser still holds the profile: Chrome keeps `lockfile` open on Windows and a `SingletonLock` link elsewhere (the
 * link points at a host and a pid, so it can dangle: it is looked at, not followed).
 */
export function profileLocked(dir) {
  for (const name of ["lockfile", "SingletonLock"]) {
    try {
      lstatSync(join(dir, name));
      return true;
    } catch (error) {
      if (error?.code !== "ENOENT") return true; // not readable: unknown is not "released"
    }
  }
  return false;
}
