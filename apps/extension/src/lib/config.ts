// SPDX-License-Identifier: GPL-3.0-or-later
/** Injected at build time: the development host name, or the test-only one in synthetic artifacts. */
declare const __NATIVE_HOST__: string;

export const NATIVE_HOST = __NATIVE_HOST__;
/** Deadline of getVersion and getCapabilities (plan P3 §4). */
export const REQUEST_TIMEOUT_MS = 10_000;
/** Protocol limit per native message (SPEC §8.4); the browser's own limit is larger. */
export const MAX_MESSAGE_BYTES = 262_144;
/** The protocol of the diagnostics (popup): unchanged since P3-D1, whatever else the host speaks. */
export const CLIENT_PROTOCOL_VERSIONS: readonly number[] = [1];
/** What the trust actions of the options page may negotiate (plan P3 §6.5): protocol 2 is protocol 1 plus those two actions. */
export const TRUST_PROTOCOL_VERSIONS: readonly number[] = [1, 2];
/** Above the 120 s life of the native removal window and its 5 s margin: a timeout earlier would close the port and cancel it. */
export const REMOVE_TRUST_TIMEOUT_MS = 150_000;
/** Above the host's turn wait (5 s), enumeration, window (120 s) and gate lock (3 s), so the window is never cut short. */
export const SELECT_TIMEOUT_MS = 150_000;
/** Above the host's consent window (the authorization's life, 300 s and skew), consumption and signing start. */
export const SIGN_TIMEOUT_MS = 360_000;
/** After a cancel, a decline or a timeout, one origin waits this long before another window (ADR-0022, amendment). */
export const SELECT_COOLDOWN_MS = 5_000;
/** Page requests answered at once, over all tabs; more are refused, never queued. */
export const MAX_BRIDGE_REQUESTS = 8;
/** Of those, how many one origin may hold, so that one site cannot take them all. */
export const MAX_ORIGIN_REQUESTS = 4;
/** The name of the port that the registered content script opens. */
export const BRIDGE_PORT = "signport-bridge";

/**
 * Injected at build time (P3-Q13): true only in a development run of the tool, which then also accepts the host name
 * `localhost`. No built artifact, the synthetic one included, accepts it, and no build accepts an IP address.
 */
declare const __ALLOW_LOCALHOST__: boolean;
export const ALLOW_LOCALHOST: boolean = __ALLOW_LOCALHOST__;
