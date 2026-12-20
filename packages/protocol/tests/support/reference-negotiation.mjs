// SPDX-License-Identifier: Apache-2.0
// Executable specification of the CLIENT side of Native Messaging negotiation (SPEC §8.4, plan P3 §6.5), for
// tests only. It is not the extension implementation. A client implements a set of protocol versions; it
// sends the frozen protocol-1 getVersion, selects the highest common version, pins it for the connection and
// reads every later answer with the schemas of that version only.
import { validatorFor } from './schemas.mjs';

const S = 'https://signport.invalid/schemas/v1/native/';
const ENVELOPE = { 1: `${S}response.schema.json`, 2: `${S}protocol-2/response.schema.json` };
const RESULTS = {
  1: {
    getVersion: `${S}results.schema.json#/$defs/GetVersionResult`,
    getCapabilities: `${S}results.schema.json#/$defs/GetCapabilitiesResult`,
  },
  2: {
    getCapabilities: `${S}protocol-2/results.schema.json#/$defs/GetCapabilitiesResult`,
    getTrustStatus: `${S}protocol-2/results.schema.json#/$defs/GetTrustStatusResult`,
    removeTrust: `${S}protocol-2/results.schema.json#/$defs/RemoveTrustResult`,
    // The result shape follows the PURPOSE of the request that the client sent (a schema cannot see the request).
    selectCertificate: {
      identify: `${S}protocol-2/results.schema.json#/$defs/SelectCertificateResult`,
      'select-signing-certificate': `${S}protocol-2/results.schema.json#/$defs/SelectSigningCertificateResult`,
    },
  },
};
/** Actions each version defines. getVersion exists only in protocol 1. */
export const ACTIONS = {
  1: ['getVersion', 'getCapabilities', 'listCertificates', 'readCertificate', 'signHash'],
  2: ['getCapabilities', 'listCertificates', 'readCertificate', 'signHash', 'getTrustStatus', 'removeTrust', 'selectCertificate'],
};

const fail = (code, extra = {}) => ({ ok: false, code, close: true, retry: false, ...extra });

/**
 * Reads one answer on a connection pinned to `version`. The only answer in another protocol that is accepted
 * is the conforming protocol-1 VERSION_UNSUPPORTED failure for the pending request.
 */
export function read(client, version, requestId, action, response, options = {}) {
  if (response?.protocol !== version) {
    if (
      response?.protocol === 1 &&
      validatorFor(ENVELOPE[1])(response) &&
      response.requestId === requestId &&
      response.success === false &&
      response.error.code === 'VERSION_UNSUPPORTED'
    ) {
      return fail('VERSION_UNSUPPORTED', { client: client.versions, host: response.error.supportedProtocolVersions });
    }
    return fail('INVALID_MESSAGE');
  }
  if (!validatorFor(ENVELOPE[version])(response) || response.requestId !== requestId) return fail('INVALID_MESSAGE');
  if (!response.success) {
    if (response.error.code === 'VERSION_UNSUPPORTED') {
      // Only reachable in protocol 1, where it is the host's answer to the pending request.
      return fail('VERSION_UNSUPPORTED', { client: client.versions, host: response.error.supportedProtocolVersions });
    }
    return { ok: false, code: response.error.code, close: false, retry: false };
  }
  const entry = RESULTS[version][action];
  // A result whose shape depends on the request purpose cannot be read without it: that is refused, never guessed.
  const schema = typeof entry === 'object' ? entry[options.purpose] : entry;
  if (typeof entry === 'object' && !schema) return fail('INVALID_MESSAGE');
  if (schema && !validatorFor(schema)(response.result)) return fail('INVALID_MESSAGE');
  return { ok: true, value: response.result };
}

/** Selection after the protocol-1 getVersion answer. */
export function negotiate(client, requestId, response) {
  const answer = read(client, 1, requestId, 'getVersion', response);
  if (!answer.ok) return answer;
  const host = answer.value.supportedProtocolVersions;
  const common = host.filter((v) => client.versions.includes(v));
  if (common.length === 0) return fail('VERSION_UNSUPPORTED', { client: client.versions, host });
  return { ok: true, version: Math.max(...common), protocol1Capabilities: answer.value.capabilities };
}

/**
 * What the client may send on the pinned connection: an action the client implements in that version AND the
 * host lists. Unknown names enable nothing; a known action not listed is unavailable and never emulated.
 */
export function enabled(client, version, listed) {
  return ACTIONS[version].filter((action) => client.actions.includes(action) && listed.includes(action));
}

/** Whether a request may be sent at all on a connection pinned to `version` (never an action of another version). */
export function sendable(client, version, listed, action) {
  if (!ACTIONS[version].includes(action)) {
    // An action of another version is unavailable on this connection: never sent, never emulated (no downgrade).
    const known = Object.values(ACTIONS).some((list) => list.includes(action));
    return fail(known ? 'DRIVER_UNAVAILABLE' : 'INVALID_MESSAGE', { close: false });
  }
  if (!enabled(client, version, listed).includes(action)) return fail('DRIVER_UNAVAILABLE', { close: false });
  return { ok: true };
}
