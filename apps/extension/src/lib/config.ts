// SPDX-License-Identifier: GPL-3.0-or-later
/** Injected at build time: the development host name, or the test-only one in synthetic artifacts. */
declare const __NATIVE_HOST__: string;

export const NATIVE_HOST = __NATIVE_HOST__;
/** Deadline of getVersion and getCapabilities (plan P3 §4). */
export const REQUEST_TIMEOUT_MS = 10_000;
/** Protocol limit per native message (SPEC §8.4); the browser's own limit is larger. */
export const MAX_MESSAGE_BYTES = 262_144;
/** The only protocol this client implements. */
export const CLIENT_PROTOCOL_VERSIONS: readonly number[] = [1];
