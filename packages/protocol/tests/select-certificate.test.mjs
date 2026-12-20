// SPDX-License-Identifier: Apache-2.0
// P3-D4 contracts (ADR-0021): selectCertificate in protocol 2 and on the page bridge. What these tests establish is what
// a SCHEMA can guarantee: shape, closed members, negotiation and compatibility. Properties that depend on state or
// context (consent shown, masking applied, trust at the moment of release, one window at a time, lifetime of a
// selection, who may be told what) are runtime behavior of the Desktop and the extension; the list is in
// docs/plans/P3-D4-contracts.md and no test here claims to enforce it.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ACTIONS, enabled, read, sendable } from './support/reference-negotiation.mjs';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { ROOT, applyPatch, readJson, schemaFiles, validatorFor } from './support/schemas.mjs';

const S = 'https://signport.invalid/schemas/v1/';
const N = `${S}native/`;
const RID = '01936f3c-0000-7000-8000-00000000000b';
const SELECTION = { selectionId: '01936f3c-0000-7000-8000-00000000000d', keyAlgorithm: 'RSA', expiresOn: '2027-06-30', label: 'e-CPF ***.***.789-**' };
const ok2 = (result) => ({ protocol: 2, requestId: RID, success: true, result });
const fail2 = (code) => ({ protocol: 2, requestId: RID, success: false, error: { code, message: 'Fixed text.', retryable: false } });
const NEW = { versions: [1, 2], actions: [...new Set([...ACTIONS[1], ...ACTIONS[2]])] };
// An extension of the P3-D2/D3 generation: knows protocol 2 and the trust actions, not selectCertificate.
const PREVIOUS = { versions: [1, 2], actions: NEW.actions.filter((a) => a !== 'selectCertificate') };
const OLD = { versions: [1], actions: ACTIONS[1] };
const BROWSER_HOST = ['getCapabilities', 'signHash', 'getTrustStatus', 'removeTrust', 'selectCertificate'];
const read2 = (result) => read(NEW, 2, RID, 'selectCertificate', ok2(result), { purpose: 'identify' });

describe('the closed answer (what the schema can guarantee)', () => {
  const members = readJson(join(ROOT, 'schemas/v1/native/protocol-2/results.schema.json')).$defs.SelectCertificateResult;
  it('has exactly the four minimal members, all required, and no other', () => {
    expect(Object.keys(members.properties).sort()).toEqual(['expiresOn', 'keyAlgorithm', 'label', 'selectionId']);
    expect([...members.required].sort()).toEqual(['expiresOn', 'keyAlgorithm', 'label', 'selectionId']);
    expect(members.additionalProperties).toBe(false);
  });
  it('accepts the minimal answer and refuses every disclosure member one by one', () => {
    expect(read2(SELECTION)).toEqual({ ok: true, value: SELECTION });
    for (const extra of ['certificateSha256', 'certificateDerB64', 'chainDerB64', 'serialNumberHex', 'issuer', 'subject', 'notBefore', 'notAfter', 'certificates', 'eligibility', 'hasPrivateKey', 'includeDer']) {
      expect(read2({ ...SELECTION, [extra]: 'x' }), extra).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
    }
  });
  it('is the same shape on the bridge, so the worker can add nothing', () => {
    const bridge = validatorFor(`${S}bridge/results.schema.json#/$defs/SelectCertificateResult`);
    expect(bridge(SELECTION)).toBe(true);
    expect(bridge({ ...SELECTION, certificateSha256: 'a'.repeat(64) })).toBe(false);
  });
});

describe('the request: no member lets the requester ask for more', () => {
  const v2 = validatorFor(`${N}protocol-2/request.schema.json`);
  const request = (payload) => ({ protocol: 2, requestId: RID, action: 'selectCertificate', payload });
  it('has two members, an origin and the only purpose defined', () => {
    expect(v2(request({ origin: 'https://app.example.invalid', purpose: 'identify' }))).toBe(true);
    const payload = readJson(join(ROOT, 'schemas/v1/native/protocol-2/request.schema.json')).$defs.SelectCertificatePayload.oneOf[0];
    expect(Object.keys(payload.properties).sort()).toEqual(['origin', 'purpose']);
    expect(payload.properties.purpose).toEqual({ const: 'identify' });
  });
  it('refuses includeDer, includeFingerprint, a named certificate and the signing purpose', () => {
    const base = { origin: 'https://app.example.invalid', purpose: 'identify' };
    for (const extra of [{ includeDer: true }, { includeFingerprint: true }, { certificateSha256: 'a'.repeat(64) }, { purpose: 'sign' }, { selectionId: RID }]) {
      expect(v2(request({ ...base, ...extra })), JSON.stringify(extra)).toBe(false);
    }
  });
  it('is not a protocol 1 action and the frozen v1 request schema still validates what it did', () => {
    expect(validatorFor(`${N}request.schema.json`)({ protocol: 1, requestId: RID, action: 'selectCertificate', payload: { origin: 'https://app.example.invalid', purpose: 'identify' } })).toBe(false);
    expect(validatorFor(`${N}request.schema.json`)({ protocol: 1, requestId: RID, action: 'listCertificates', payload: {} })).toBe(true);
  });
});

describe('negotiation and compatibility (the new action is additive)', () => {
  it('a new client and a host that lists it: enabled', () => {
    expect(enabled(NEW, 2, BROWSER_HOST)).toContain('selectCertificate');
    expect(sendable(NEW, 2, BROWSER_HOST, 'selectCertificate')).toEqual({ ok: true });
  });
  it('a new client and a host that does not list it (an earlier Desktop): unavailable and never emulated by a list', () => {
    const earlier = ['getCapabilities', 'listCertificates', 'readCertificate', 'signHash', 'getTrustStatus', 'removeTrust'];
    expect(sendable(NEW, 2, earlier, 'selectCertificate')).toMatchObject({ ok: false, code: 'DRIVER_UNAVAILABLE' });
  });
  it('an earlier extension and a new host: the unknown listed name enables nothing', () => {
    expect(enabled(PREVIOUS, 2, BROWSER_HOST)).not.toContain('selectCertificate');
    expect(sendable(PREVIOUS, 2, BROWSER_HOST, 'selectCertificate')).toMatchObject({ ok: false, code: 'DRIVER_UNAVAILABLE' });
  });
  it('a protocol 1 client never gets it: protocol 1 has no such action', () => {
    expect(sendable(OLD, 1, ACTIONS[1], 'selectCertificate')).toMatchObject({ ok: false });
  });
  it('a host launched by a browser does not list the enumeration actions, so no client enables them (client side only: the host refusal is runtime behavior)', () => {
    expect(enabled(NEW, 2, BROWSER_HOST)).not.toContain('listCertificates');
    expect(enabled(NEW, 2, BROWSER_HOST)).not.toContain('readCertificate');
    for (const action of ['listCertificates', 'readCertificate']) expect(sendable(NEW, 2, BROWSER_HOST, action)).toMatchObject({ ok: false, code: 'DRIVER_UNAVAILABLE' });
  });
  it('a capability list with the new name is a valid answer; a duplicate is not', () => {
    const caps = (capabilities) => ({ digestAlgorithms: ['SHA-256'], signatureAlgorithms: ['RSA_PKCS1_V1_5'], keyProviders: [], maxMessageBytes: 262144, capabilities });
    const v = validatorFor(`${N}protocol-2/results.schema.json#/$defs/GetCapabilitiesResult`);
    expect(v(caps(BROWSER_HOST))).toBe(true);
    expect(v(caps(['selectCertificate', 'selectCertificate']))).toBe(false);
  });
});

describe('refusals use existing codes only (protocol 2 adds no error code)', () => {
  const registry = readJson(join(ROOT, 'errors/registry.json'));
  const codes = (registry.errors ?? registry).map((e) => e.code);
  it.each(['CONSENT_DECLINED', 'NATIVE_DISCONNECTED', 'INSTANCE_UNTRUSTED', 'CERT_NOT_FOUND', 'INVALID_MESSAGE', 'ORIGIN_DENIED', 'INTERNAL_ERROR'])('%s is a known native code and a protocol 2 envelope carrying it is valid', (code) => {
    expect(codes).toContain(code);
    expect(validatorFor(`${N}protocol-2/response.schema.json`)(fail2(code))).toBe(true);
    expect(read(NEW, 2, RID, 'selectCertificate', fail2(code), { purpose: 'identify' })).toMatchObject({ ok: false, code });
  });
  it('the legacy enumeration refusal of a browser-launched host is ORIGIN_DENIED in a protocol 1 envelope too', () => {
    const refusal = { protocol: 1, requestId: RID, success: false, error: { code: 'ORIGIN_DENIED', message: 'Not available to this caller.', retryable: false } };
    expect(validatorFor(`${N}response.schema.json`)(refusal)).toBe(true);
  });
  it('a success carrying an error, or a failure carrying a result, is refused', () => {
    expect(read(NEW, 2, RID, 'selectCertificate', { ...ok2(SELECTION), error: fail2('INTERNAL_ERROR').error }, { purpose: 'identify' })).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
    expect(read(NEW, 2, RID, 'selectCertificate', { ...fail2('CONSENT_DECLINED'), result: SELECTION }, { purpose: 'identify' })).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
  });
  it('a wrong request id is refused', () => {
    expect(read(NEW, 2, RID, 'selectCertificate', { ...ok2(SELECTION), requestId: '01936f3c-0000-7000-8000-00000000000c' }, { purpose: 'identify' })).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
  });
});

describe('the page bridge', () => {
  const bridge = validatorFor(`${S}bridge/request.schema.json`);
  const call = (operation, payload = {}) => ({ channel: 'signport', version: 1, direction: 'request', requestId: RID, operation, payload });
  it('offers detect, selectCertificate and signHash and nothing that enumerates', () => {
    const enumValues = readJson(join(ROOT, 'schemas/v1/bridge/request.schema.json')).$defs.Operation.enum;
    expect(enumValues).toEqual(['detect', 'selectCertificate', 'signHash']);
    expect(bridge(call('selectCertificate'))).toBe(true);
    for (const operation of ['listCertificates', 'readCertificate']) expect(bridge(call(operation)), operation).toBe(false);
  });
  it('lets the page choose nothing: an empty payload, no origin, no purpose, no fingerprint', () => {
    for (const payload of [{ includeDer: true }, { origin: 'https://app.example.invalid' }, { purpose: 'sign' }, { certificateSha256: 'a'.repeat(64) }]) {
      expect(bridge(call('selectCertificate', payload)), JSON.stringify(payload)).toBe(false);
    }
  });
  it('keeps the envelope version: the removed operations were never exposed by a stage', () => {
    expect(bridge({ ...call('selectCertificate'), version: 2 })).toBe(false);
    expect(readJson(join(ROOT, 'schemas/v1/bridge/request.schema.json')).properties.version).toEqual({ const: 1 });
  });
  it('answers a selection with the minimal result on the response envelope', () => {
    const response = validatorFor(`${S}bridge/response.schema.json`);
    expect(response({ channel: 'signport', version: 1, direction: 'response', requestId: RID, operation: 'selectCertificate', success: true, result: SELECTION })).toBe(true);
  });
});

describe('the design record states what is runtime and not schema', () => {
  const doc = readFileSync(join(ROOT, '../../docs/plans/P3-D4-contracts.md'), 'utf8');
  it('lists the properties that only the runtime can enforce, and does not claim the schema does', () => {
    expect(doc).toMatch(/Runtime-only properties/);
    for (const property of ['consent window shown', 'masking applied', 'disclosure gate', 'one window at a time', 'selection lifetime']) expect(doc).toContain(property);
    expect(doc).toMatch(/Guaranteed by the schemas/);
  });
});

// Mutants of the contracts: each weakens one material property that a schema CAN hold. The fixtures and cases of this stage must
// notice every one of them (a mutant that survives means a property nobody tests).
describe('mutants of the contracts are detected by the fixtures', () => {
  const CASES = [
    'fixtures/v1/native/protocol-2/request.cases.json',
    'fixtures/v1/native/protocol-2/result-select-certificate.cases.json',
    'fixtures/v1/bridge/request.cases.json',
    'fixtures/v1/bridge/result-select-certificate.cases.json',
  ];
  const REQUEST2 = 'schemas/v1/native/protocol-2/request.schema.json';
  const RESULTS2 = 'schemas/v1/native/protocol-2/results.schema.json';
  const BRIDGE = 'schemas/v1/bridge/request.schema.json';

  /** True when some case of the fixtures no longer behaves as declared under the mutated schema set. */
  function detected(file, mutate) {
    const ajv = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false, allErrors: true });
    addFormats(ajv);
    for (const path of schemaFiles()) {
      const json = readJson(path);
      ajv.addSchema(path.endsWith(file) ? (mutate(json), json) : json);
    }
    for (const casesFile of CASES) {
      const suite = readJson(join(ROOT, casesFile));
      const validate = ajv.getSchema(suite.schema);
      if (suite.valid.some((c) => !validate(c.data))) return true;
      for (const c of suite.invalid) {
        const data = 'data' in c ? c.data : applyPatch(suite.valid[c.base].data, c.patch);
        if (validate(data)) return true;
      }
    }
    return false;
  }

  const mutants = {
    'the minimal result becomes open': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.additionalProperties = true; }],
    'a fingerprint member is added to the result': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.properties.certificateSha256 = { type: 'string' }; }],
    'a DER member is added to the result': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.properties.certificateDerB64 = { type: 'string' }; }],
    'the label no longer refuses a digit run': [RESULTS2, (j) => { delete j.$defs.SelectCertificateResult.properties.label.not; }],
    'the expiry accepts a time of day': [RESULTS2, (j) => { delete j.$defs.SelectCertificateResult.properties.expiresOn.pattern; }],
    // The formatted-CPF branch overlaps the split-groups branch (equivalent alone), so both go together.
    'the label no longer refuses a formatted CPF or split digit groups': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.properties.label.not.anyOf = j.$defs.SelectCertificateResult.properties.label.not.anyOf.filter((x) => !x.pattern.includes('[.][0-9]{3}[.][0-9]{3}-') && !x.pattern.includes('[ .-]')); }],
    'the label no longer refuses a formatted CNPJ': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.properties.label.not.anyOf = j.$defs.SelectCertificateResult.properties.label.not.anyOf.filter((x) => !x.pattern.includes('/')); }],
    'the label no longer refuses split digit groups (the formatted-CPF branch stays)': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.properties.label.not.anyOf = j.$defs.SelectCertificateResult.properties.label.not.anyOf.filter((x) => !x.pattern.includes('[ .-]')); }],
    'the label accepts control characters': [RESULTS2, (j) => { delete j.$defs.SelectCertificateResult.properties.label.pattern; }],
    'the purpose is no longer required': [REQUEST2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].required = ['origin']; }],
    'the bridge offers a read of a certificate again': [BRIDGE, (j) => { j.$defs.Operation.enum.push('readCertificate'); }],
    'the label length limit is removed': [RESULTS2, (j) => { delete j.$defs.SelectCertificateResult.properties.label.maxLength; }],
    'the selection id is no longer required': [RESULTS2, (j) => { j.$defs.SelectCertificateResult.required = j.$defs.SelectCertificateResult.required.filter((n) => n !== 'selectionId'); }],
    'the request payload becomes open': [REQUEST2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].additionalProperties = true; }],
    'the signing purpose becomes expressible': [REQUEST2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].properties.purpose = { enum: ['identify', 'sign'] }; }],
    'the origin is no longer required': [REQUEST2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].required = ['purpose']; }],
    'the origin accepts any string': [REQUEST2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].properties.origin = { type: 'string' }; }],
    'the action is not dispatched to its payload': [REQUEST2, (j) => { j.allOf = j.allOf.filter((c) => c.if.properties.action.const !== 'selectCertificate'); }],
    'the bridge offers the enumeration again': [BRIDGE, (j) => { j.$defs.Operation.enum.push('listCertificates'); }],
    'the bridge payload of a selection becomes open': [BRIDGE, (j) => {
      j.allOf = j.allOf.filter((c) => c.if.properties.operation.const !== 'selectCertificate');
    }],
  };
  it.each(Object.entries(mutants))('%s', (_name, [file, mutate]) => {
    expect(detected(file, mutate)).toBe(true);
  });
  it('and the unmutated contracts are not flagged (the detector itself is sound)', () => {
    expect(detected(REQUEST2, () => {})).toBe(false);
  });
});
