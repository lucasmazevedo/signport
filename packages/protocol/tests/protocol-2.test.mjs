// SPDX-License-Identifier: Apache-2.0
// Protocol 2 compatibility (plan P3 §6.5): protocol 1 is unchanged, and the whole negotiation matrix holds for
// the reference client against protocol-1-only and dual-version hosts. Host behaviour is tested in apps/desktop
// (ProtocolTests, TrustActionTests) and its recorded answers are validated by validate-golden.mjs.
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ACTIONS, enabled, negotiate, read, sendable } from './support/reference-negotiation.mjs';
import { ROOT, readJson, validatorFor } from './support/schemas.mjs';

const S = 'https://signport.invalid/schemas/v1/native/';
const RID = '01936f3c-0000-7000-8000-00000000000b';
const OTHER = '01936f3c-0000-7000-8000-00000000000c';
const OLD = { versions: [1], actions: ACTIONS[1] };
const NEW = { versions: [1, 2], actions: [...new Set([...ACTIONS[1], ...ACTIONS[2]])] };
const V1_ACTIONS = ['getVersion', 'getCapabilities', 'listCertificates', 'readCertificate'];

const version = (supported, capabilities = V1_ACTIONS) => ({
  protocol: 1,
  requestId: RID,
  success: true,
  result: { applicationVersion: '0.2.0', supportedProtocolVersions: supported, capabilities, platform: 'windows-x64' },
});
const caps2 = (capabilities) => ({
  protocol: 2,
  requestId: RID,
  success: true,
  result: { digestAlgorithms: ['SHA-256'], signatureAlgorithms: ['RSA_PKCS1_V1_5'], keyProviders: [], maxMessageBytes: 262144, capabilities },
});
const unsupported = (supported = [1], requestId = RID) => ({
  protocol: 1,
  requestId,
  success: false,
  error: { code: 'VERSION_UNSUPPORTED', message: 'The protocol version is not supported.', retryable: false, supportedProtocolVersions: supported },
});
const failure = (protocol, code) => ({ protocol, requestId: RID, success: false, error: { code, message: 'Fixed text.', retryable: false } });

describe('protocol 1 is unchanged by protocol 2', () => {
  // SHA-256 of JSON.stringify(JSON.parse(file)) at the P3-D2 base c8eb6ee: any change to a protocol 1 schema,
  // the shared definitions it uses or a protocol 1 fixture fails here.
  const pinned = {
    'schemas/v1/common.schema.json': '1d8580f1c3d8533858852b61e0231e697a47738b77524579401d0aa099a28ee5',
    'schemas/v1/errors.schema.json': 'f91bf7792b551e1fe1621cdd3d2a097302d595a29d75c9a7153fd3cd65153e2f',
    'schemas/v1/native/request.schema.json': '6061eccd8c680214dd542b35fe333c795b06408b69e2d082ec35365de49720cc',
    'schemas/v1/native/response.schema.json': 'e6874a53872b87ef63fde1f4d74be19fa6f320c23df1cdb0720fb4644e5dc0e7',
    'schemas/v1/native/results.schema.json': '1135c0156a45efb8f1bca3c099b089aea6daa0caf66fc225924565203b0d374b',
    'fixtures/v1/native/request.cases.json': 'c9b112068bb669259991aa1e884ce0c20369f43bb7c9e0bd326d22813638ae9c',
    'fixtures/v1/native/response.cases.json': 'c225c3f33c039c09d51cc23eaa269eb201f778945485d9b6171fcb863790b00e',
    'fixtures/v1/native/result-get-capabilities.cases.json': '273bd9c952eee84830e127e160eaa744abdff76430fe211e4e6b32ed6a404957',
    'fixtures/v1/native/result-get-version.cases.json': 'e17e58287a86573d3b1803a86743ee4a74fa3ee1549667a516a5e1bcfec24986',
    'fixtures/v1/native/result-list-certificates.cases.json': '3f3667169fa875ce2d51992924a172c66f78ca62314dda274a57bf3ba4c10ad1',
    'fixtures/v1/native/result-read-certificate.cases.json': '0d6d007b6ee1bf02767a24090fceb3ab5280f7ce0faeff0025b553161d1c117a',
    'fixtures/v1/native/result-sign-hash.cases.json': 'c0243a12a95dff2e7fa969feaf1cb8ef4d3a01cccc1b96a713fbdcc8210f6874',
  };
  it.each(Object.entries(pinned))('%s', (file, digest) => {
    const normalized = JSON.stringify(readJson(join(ROOT, file)));
    expect(createHash('sha256').update(normalized).digest('hex')).toBe(digest);
  });

  it('keeps the protocol 1 action list closed: no trust action, no unknown capability', () => {
    const request = validatorFor(`${S}request.schema.json`);
    for (const action of ['getTrustStatus', 'removeTrust']) {
      expect(request({ protocol: 1, requestId: RID, action, payload: { issuer: 'https://hub.example.invalid' } })).toBe(false);
    }
    const result = validatorFor(`${S}results.schema.json#/$defs/GetVersionResult`);
    expect(result(version([1, 2]).result)).toBe(true);
    expect(result(version([1, 2], [...V1_ACTIONS, 'getTrustStatus']).result)).toBe(false);
  });
});

describe('negotiation matrix (plan P3 §6.5)', () => {
  it('existing client, dual-version host: picks 1 and nothing changes', () => {
    const chosen = negotiate(OLD, RID, version([1, 2]));
    expect(chosen).toEqual({ ok: true, version: 1, protocol1Capabilities: V1_ACTIONS });
    expect(enabled(OLD, 1, chosen.protocol1Capabilities)).toEqual(V1_ACTIONS);
  });

  it('new client, existing host: picks 1; trust actions are unavailable and never emulated', () => {
    const chosen = negotiate(NEW, RID, version([1]));
    expect(chosen.version).toBe(1);
    expect(enabled(NEW, 1, chosen.protocol1Capabilities)).not.toContain('getTrustStatus');
    for (const action of ['getTrustStatus', 'removeTrust']) {
      expect(sendable(NEW, 1, chosen.protocol1Capabilities, action)).toMatchObject({ ok: false, code: 'DRIVER_UNAVAILABLE' });
    }
  });

  it('new client, dual-version host: picks 2 and reads the protocol 2 capabilities with a protocol 2 request', () => {
    const chosen = negotiate(NEW, RID, version([1, 2]));
    expect(chosen.version).toBe(2);
    const listed = read(NEW, 2, RID, 'getCapabilities', caps2(['getCapabilities', 'getTrustStatus', 'removeTrust']));
    expect(listed.ok).toBe(true);
    expect(enabled(NEW, 2, listed.value.capabilities)).toEqual(['getCapabilities', 'getTrustStatus', 'removeTrust']);
    expect(validatorFor(`${S}protocol-2/request.schema.json`)({ protocol: 2, requestId: RID, action: 'getCapabilities', payload: {} })).toBe(true);
  });

  it('protocol 2 request to an existing host: the protocol-1 VERSION_UNSUPPORTED answer, both lists, close, no retry', () => {
    expect(read(NEW, 2, RID, 'getCapabilities', unsupported([1]))).toEqual({
      ok: false, code: 'VERSION_UNSUPPORTED', close: true, retry: false, client: [1, 2], host: [1],
    });
    // Only for the pending request, and only in its conforming shape.
    expect(read(NEW, 2, RID, 'getCapabilities', unsupported([1], OTHER))).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    const bare = unsupported([1]);
    delete bare.error.supportedProtocolVersions;
    expect(read(NEW, 2, RID, 'getCapabilities', bare)).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    expect(read(NEW, 2, RID, 'getCapabilities', { ...unsupported([1]), requestId: null })).toMatchObject({ code: 'INVALID_MESSAGE' });
  });

  it('version-specific validation: a protocol 2 action in a protocol 1 request is invalid', () => {
    const v1 = validatorFor(`${S}request.schema.json`);
    const v2 = validatorFor(`${S}protocol-2/request.schema.json`);
    const removal = { issuer: 'https://hub.example.invalid', instanceId: OTHER };
    expect(v1({ protocol: 1, requestId: RID, action: 'removeTrust', payload: removal })).toBe(false);
    expect(v2({ protocol: 2, requestId: RID, action: 'removeTrust', payload: removal })).toBe(true);
    // getVersion is negotiation and stays in protocol 1.
    expect(v2({ protocol: 2, requestId: RID, action: 'getVersion', payload: {} })).toBe(false);
  });

  it('cross-version confusion: the version is pinned per connection', () => {
    expect(read(NEW, 2, RID, 'getCapabilities', { ...caps2(['getCapabilities']), protocol: 1 })).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    expect(read(NEW, 1, RID, 'getCapabilities', caps2(['getCapabilities']))).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    expect(read(NEW, 2, RID, 'removeTrust', failure(1, 'CONSENT_DECLINED'))).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    const inV2 = { ...unsupported([1]), protocol: 2 };
    expect(read(NEW, 2, RID, 'getCapabilities', inV2)).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
  });

  it('known but unavailable action: DRIVER_UNAVAILABLE, from the client or from the host', () => {
    expect(sendable(NEW, 2, ['getCapabilities', 'getTrustStatus'], 'removeTrust')).toMatchObject({ code: 'DRIVER_UNAVAILABLE' });
    expect(read(NEW, 2, RID, 'removeTrust', failure(2, 'DRIVER_UNAVAILABLE'))).toEqual({ ok: false, code: 'DRIVER_UNAVAILABLE', close: false, retry: false });
  });

  it('unknown operation: refused', () => {
    expect(sendable(NEW, 2, ['getCapabilities'], 'addTrust')).toMatchObject({ code: 'INVALID_MESSAGE' });
    expect(validatorFor(`${S}protocol-2/request.schema.json`)({ protocol: 2, requestId: RID, action: 'addTrust', payload: {} })).toBe(false);
  });

  it('duplicate capability: rejected in both versions', () => {
    expect(negotiate(NEW, RID, version([1, 2], ['getVersion', 'getVersion']))).toMatchObject({ code: 'INVALID_MESSAGE' });
    expect(read(NEW, 2, RID, 'getCapabilities', caps2(['getTrustStatus', 'getTrustStatus']))).toMatchObject({ code: 'INVALID_MESSAGE' });
  });

  it('unknown capability: invalid in protocol 1; valid in protocol 2 and enables nothing', () => {
    expect(negotiate(NEW, RID, version([1, 2], [...V1_ACTIONS, 'futureAction']))).toMatchObject({ code: 'INVALID_MESSAGE' });
    const listed = read(NEW, 2, RID, 'getCapabilities', caps2(['getCapabilities', 'futureAction']));
    expect(listed.ok).toBe(true);
    expect(enabled(NEW, 2, listed.value.capabilities)).toEqual(['getCapabilities']);
    // A listed name a client does not implement is never sent.
    expect(sendable(OLD, 2, ['getTrustStatus'], 'getTrustStatus')).toMatchObject({ code: 'DRIVER_UNAVAILABLE' });
  });

  it('malformed response: INVALID_MESSAGE and the port closes', () => {
    for (const bad of [null, 'x', {}, { protocol: 2, requestId: RID }, { ...caps2(['getCapabilities']), extra: 1 }]) {
      expect(read(NEW, 2, RID, 'getCapabilities', bad)).toMatchObject({ code: 'INVALID_MESSAGE', close: true });
    }
    expect(read(NEW, 2, RID, 'getTrustStatus', { protocol: 2, requestId: RID, success: true, result: { trusted: true } })).toMatchObject({ code: 'INVALID_MESSAGE' });
  });

  it('unsupported version on both sides: VERSION_UNSUPPORTED and the client stops', () => {
    expect(negotiate(NEW, RID, version([3]))).toEqual({ ok: false, code: 'VERSION_UNSUPPORTED', close: true, retry: false, client: [1, 2], host: [3] });
    expect(negotiate({ versions: [2], actions: ACTIONS[2] }, RID, version([1]))).toMatchObject({ code: 'VERSION_UNSUPPORTED', host: [1] });
  });
});
