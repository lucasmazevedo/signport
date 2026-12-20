// SPDX-License-Identifier: Apache-2.0
// P3-D4 stage 1 (ADR-0022): contracts of the signing selection. What is established here is what a SCHEMA can guarantee:
// shape, closed members, separation of the selection authorization from the signing authorization by typ and by disjoint
// closed claims, the purposes of selectCertificate, and compatibility with what already exists. Whether an authorization is
// valid, accepted, unexpired, for this origin and instance, whether the user consented, which certificate was picked, that the
// holder is who is expected, and that the signer holds the key are runtime behavior of the Desktop, the extension and the Hub:
// no test here claims to enforce them (list: docs/plans/P3-D4-signing-selection-contracts.md).
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { describe, expect, it } from 'vitest';
import { ACTIONS, enabled, read, sendable } from './support/reference-negotiation.mjs';
import { applyPatch, readJson, ROOT, schemaFiles, validatorFor } from './support/schemas.mjs';

const S = 'https://signport.invalid/schemas/v1/';
const A = `${S}authorization/`;
const RID = '01936f3c-0000-7000-8000-00000000000b';
const JWS = 'eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ';
const DER = 'MIIBClNZTlRIRVRJQy1OT1QtQS1SRUFMLUNFUlRJRklDQVRFLVNDSEVNQS1GSVhUVVJFLU9OTFk=';
const CHAIN = ['MIIBClNZTlRIRVRJQy1JTlRFUk1FRElBVEUtQ0EtU0NIRU1BLUZJWFRVUkUtT05MWQ=='];
const SIGNING_RESULT = { selectionId: '01936f3c-0000-7000-8000-00000000000d', certificateDerB64: DER, chainDerB64: CHAIN };
const IDENTIFY_RESULT = { selectionId: '01936f3c-0000-7000-8000-00000000000d', keyAlgorithm: 'RSA', expiresOn: '2027-06-30', label: 'e-CPF ***.***.789-**' };
const ok2 = (result) => ({ protocol: 2, requestId: RID, success: true, result });
const NEW = { versions: [1, 2], actions: [...new Set([...ACTIONS[1], ...ACTIONS[2]])] };
const claimsCase = readJson(join(ROOT, 'fixtures/v1/authorization/selection-claims.cases.json')).valid[0].data;
const signingClaims = readJson(join(ROOT, 'fixtures/v1/authorization/claims.cases.json')).valid[0].data;

describe('the selection authorization is not a signing authorization (and the reverse)', () => {
  const selectionHeader = validatorFor(`${A}selection-jws-header.schema.json`);
  const signingHeader = validatorFor(`${A}jws-header.schema.json`);
  const selectionClaims = validatorFor(`${A}selection-claims.schema.json`);
  const signingClaimsSchema = validatorFor(`${A}claims.schema.json`);
  const sh = readJson(join(ROOT, 'fixtures/v1/authorization/selection-jws-header.cases.json')).valid[0].data;
  const gh = readJson(join(ROOT, 'fixtures/v1/authorization/jws-header.cases.json')).valid[0].data;

  it('each header is refused by the other schema: the typ is a constant', () => {
    expect(selectionHeader(sh)).toBe(true);
    expect(signingHeader(gh)).toBe(true);
    expect(signingHeader(sh)).toBe(false);
    expect(selectionHeader(gh)).toBe(false);
  });
  it('each claims set is refused by the other schema: the closed members are disjoint', () => {
    expect(selectionClaims(claimsCase)).toBe(true);
    expect(signingClaimsSchema(signingClaims)).toBe(true);
    expect(signingClaimsSchema(claimsCase)).toBe(false);
    expect(selectionClaims(signingClaims)).toBe(false);
  });
  it('no required member of one is a member of the other that would let a token pass as both', () => {
    const sel = readJson(join(ROOT, 'schemas/v1/authorization/selection-claims.schema.json'));
    const sig = readJson(join(ROOT, 'schemas/v1/authorization/claims.schema.json'));
    const onlySigning = sig.required.filter((name) => !sel.required.includes(name));
    for (const name of ['certificate_sha256', 'signed_attributes_digest_b64', 'attempt_id', 'preparation_id', 'consent_manifest_sha256']) expect(onlySigning).toContain(name);
    for (const name of ['purpose', 'disclosure', 'key_policy']) expect(sel.required).toContain(name);
    expect(sel.properties.purpose).toEqual({ const: 'select-signing-certificate' });
  });
  it('carries no certificate material, digest, attempt, preparation, tenant or user identifier', () => {
    const sel = readJson(join(ROOT, 'schemas/v1/authorization/selection-claims.schema.json'));
    const banned = ['certificate_sha256', 'certificate_der_b64', 'fingerprint', 'signed_attributes_digest_b64', 'attempt_id', 'preparation_id', 'tenant_id', 'user_id', 'consent_manifest_sha256'];
    for (const name of banned) expect(Object.keys(sel.properties), name).not.toContain(name);
    expect(sel.additionalProperties).toBe(false);
  });
  it('is bounded: the lifetime rule and strict expiry are stated as runtime rules, not claimed as schema rules', () => {
    const sel = readJson(join(ROOT, 'schemas/v1/authorization/selection-claims.schema.json'));
    expect(sel.description).toMatch(/exp - iat <= 180/);
    expect(sel.description).toMatch(/now < exp strictly/);
    expect(sel.description).toMatch(/does not establish authorization, identity or possession/);
  });
});

describe('selectCertificate has two purposes and each is closed', () => {
  const v2 = validatorFor(`${S}native/protocol-2/request.schema.json`);
  const request = (payload) => ({ protocol: 2, requestId: RID, action: 'selectCertificate', payload });
  const identify = { origin: 'https://app.example.invalid', purpose: 'identify' };
  const signing = { origin: 'https://app.example.invalid', purpose: 'select-signing-certificate', authorization: JWS };
  it('accepts both, and the identification request is unchanged', () => {
    expect(v2(request(identify))).toBe(true);
    expect(v2(request(signing))).toBe(true);
  });
  it('refuses a disclosure through identification and an authorization without the signing purpose', () => {
    expect(v2(request({ ...identify, authorization: JWS }))).toBe(false);
    expect(v2(request({ ...identify, includeDer: true }))).toBe(false);
    expect(v2(request({ ...identify, purpose: 'select-signing-certificate' }))).toBe(false);
  });
  it('refuses a signing selection without an authorization and every member that asks for more', () => {
    const { authorization, ...bare } = signing;
    expect(v2(request(bare))).toBe(false);
    for (const extra of [{ includeDer: true }, { certificateSha256: 'a'.repeat(64) }, { includeChain: true }, { filter: {} }]) expect(v2(request({ ...signing, ...extra })), JSON.stringify(extra)).toBe(false);
  });
  it('is not a protocol 1 action and the frozen protocol 1 schema files are what they were (hash of the parsed JSON)', () => {
    expect(validatorFor(`${S}native/request.schema.json`)({ protocol: 1, requestId: RID, action: 'selectCertificate', payload: signing })).toBe(false);
    const pinned = {
      'schemas/v1/native/request.schema.json': '6061eccd8c680214dd542b35fe333c795b06408b69e2d082ec35365de49720cc',
      'schemas/v1/native/response.schema.json': 'e6874a53872b87ef63fde1f4d74be19fa6f320c23df1cdb0720fb4644e5dc0e7',
      'schemas/v1/native/results.schema.json': '1135c0156a45efb8f1bca3c099b089aea6daa0caf66fc225924565203b0d374b',
    };
    for (const [file, digest] of Object.entries(pinned)) expect(createHash('sha256').update(JSON.stringify(readJson(join(ROOT, file)))).digest('hex'), file).toBe(digest);
  });
});

describe('the result follows the purpose of the request, which only the client knows', () => {
  it('reads each result with its own purpose and refuses the other shape', () => {
    expect(read(NEW, 2, RID, 'selectCertificate', ok2(IDENTIFY_RESULT), { purpose: 'identify' })).toMatchObject({ ok: true });
    expect(read(NEW, 2, RID, 'selectCertificate', ok2(SIGNING_RESULT), { purpose: 'select-signing-certificate' })).toMatchObject({ ok: true });
    // An identification request answered with certificate material is a disclosure through identification: refused.
    expect(read(NEW, 2, RID, 'selectCertificate', ok2(SIGNING_RESULT), { purpose: 'identify' })).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
    expect(read(NEW, 2, RID, 'selectCertificate', ok2(IDENTIFY_RESULT), { purpose: 'select-signing-certificate' })).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
  });
  it('refuses to read a selectCertificate result without a purpose', () => {
    expect(read(NEW, 2, RID, 'selectCertificate', ok2(IDENTIFY_RESULT))).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
  });
  it('refuses every extra member, a merged shape and an oversized chain', () => {
    const purpose = { purpose: 'select-signing-certificate' };
    for (const bad of [{ ...SIGNING_RESULT, certificateSha256: 'a'.repeat(64) }, { ...SIGNING_RESULT, label: 'x' }, { ...SIGNING_RESULT, ...IDENTIFY_RESULT }, { ...SIGNING_RESULT, chainDerB64: Array(11).fill(CHAIN[0]) }, { ...SIGNING_RESULT, privateKey: 'x' }]) {
      expect(read(NEW, 2, RID, 'selectCertificate', ok2(bad), purpose), JSON.stringify(bad).slice(0, 60)).toMatchObject({ ok: false, code: 'INVALID_MESSAGE' });
    }
  });
  it('fits the native message limit in the worst case (11 certificates of the maximum encoded size)', () => {
    const worst = { selectionId: SIGNING_RESULT.selectionId, certificateDerB64: `M${'A'.repeat(16383)}`, chainDerB64: Array(10).fill(`M${'A'.repeat(16383)}`) };
    const frame = JSON.stringify({ protocol: 2, requestId: RID, success: true, result: worst });
    expect(Buffer.byteLength(frame)).toBeLessThanOrEqual(262144);
  });
  it('keeps the unavailable behavior: the action is announced only by a host that lists it', () => {
    expect(sendable(NEW, 2, ['getCapabilities', 'signHash'], 'selectCertificate')).toMatchObject({ ok: false, code: 'DRIVER_UNAVAILABLE' });
    expect(enabled(NEW, 2, ['getCapabilities', 'selectCertificate'])).toContain('selectCertificate');
  });
});

describe('the page bridge', () => {
  const bridge = validatorFor(`${S}bridge/request.schema.json`);
  const call = (payload) => ({ channel: 'signport', version: 1, direction: 'request', requestId: RID, operation: 'selectCertificate', payload });
  it('takes an empty payload or only the Hub authorization, and nothing else', () => {
    expect(bridge(call({}))).toBe(true);
    expect(bridge(call({ authorization: JWS }))).toBe(true);
    for (const payload of [{ origin: 'https://app.example.invalid' }, { purpose: 'select-signing-certificate' }, { includeDer: true }, { authorization: JWS, origin: 'https://x.example.invalid' }, { authorization: '' }, { authorization: 42 }]) {
      expect(bridge(call(payload)), JSON.stringify(payload)).toBe(false);
    }
  });
  it('answers with one of two closed shapes with disjoint required members', () => {
    const response = validatorFor(`${S}bridge/response.schema.json`);
    const envelope = (result) => ({ channel: 'signport', version: 1, direction: 'response', requestId: RID, operation: 'selectCertificate', success: true, result });
    expect(response(envelope(IDENTIFY_RESULT))).toBe(true);
    expect(response(envelope(SIGNING_RESULT))).toBe(true);
    expect(response(envelope({ ...SIGNING_RESULT, ...IDENTIFY_RESULT }))).toBe(false);
  });
});

// Mutants: each weakens one material property a schema CAN hold. The fixtures must notice every one.
describe('mutants of the signing-selection contracts are detected by the fixtures', () => {
  const CASES = [
    'fixtures/v1/authorization/selection-claims.cases.json',
    'fixtures/v1/authorization/selection-jws-header.cases.json',
    'fixtures/v1/native/protocol-2/request.cases.json',
    'fixtures/v1/native/protocol-2/result-select-signing-certificate.cases.json',
    'fixtures/v1/bridge/request.cases.json',
    'fixtures/v1/bridge/result-select-signing-certificate.cases.json',
    'fixtures/v1/bridge/response.cases.json',
  ];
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
  const HEADER = 'schemas/v1/authorization/selection-jws-header.schema.json';
  const CLAIMS = 'schemas/v1/authorization/selection-claims.schema.json';
  const REQ2 = 'schemas/v1/native/protocol-2/request.schema.json';
  const RES2 = 'schemas/v1/native/protocol-2/results.schema.json';
  const BRQ = 'schemas/v1/bridge/request.schema.json';
  const BRS = 'schemas/v1/bridge/response.schema.json';
  const mutants = {
    'the header typ is any string': [HEADER, (j) => { j.properties.typ = { type: 'string' }; }],
    'the header typ is the signing one': [HEADER, (j) => { j.properties.typ = { const: 'signport-local-authz+jwt' }; }],
    'the header accepts any alg': [HEADER, (j) => { j.properties.alg = { type: 'string' }; }],
    'the header becomes open': [HEADER, (j) => { j.additionalProperties = true; }],
    'the claims become open': [CLAIMS, (j) => { j.additionalProperties = true; }],
    'the claims may carry a certificate hash': [CLAIMS, (j) => { j.properties.certificate_sha256 = { type: 'string' }; }],
    'the claims may carry an attempt id': [CLAIMS, (j) => { j.properties.attempt_id = { type: 'string' }; }],
    'the claims may carry a user id': [CLAIMS, (j) => { j.properties.user_id = { type: 'string' }; }],
    'the purpose is any string': [CLAIMS, (j) => { j.properties.purpose = { type: 'string' }; }],
    'the disclosure is any string': [CLAIMS, (j) => { j.properties.disclosure = { type: 'string' }; }],
    'the origin accepts any string': [CLAIMS, (j) => { j.properties.origin = { type: 'string' }; }],
    'the audience is any string': [CLAIMS, (j) => { j.properties.aud = { type: 'string' }; }],
    'exp is no longer required': [CLAIMS, (j) => { j.required = j.required.filter((n) => n !== 'exp'); }],
    'jti is no longer required': [CLAIMS, (j) => { j.required = j.required.filter((n) => n !== 'jti'); }],
    'the document version is no longer required': [CLAIMS, (j) => { j.properties.document.required = ['document_id']; }],
    'the key policy may be empty': [CLAIMS, (j) => { j.properties.key_policy.properties.digest_algorithms.minItems = 0; }],
    'the title accepts control characters': [CLAIMS, (j) => { j.properties.consent.properties.document_title = { type: 'string', minLength: 1, maxLength: 200 }; }],
    'the signing selection origin is any string': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].properties.origin = { type: 'string' }; }],
    'the authorization may be shorter than a JWS': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].properties.authorization = { type: 'string', pattern: '^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$', maxLength: 8192 }; }],
    'the signing selection no longer needs an authorization': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].required = ['origin', 'purpose']; }],
    'identification takes an authorization': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[0].properties.authorization = { type: 'string' }; }],
    'the signing payload becomes open': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].additionalProperties = true; }],
    'the authorization is any string': [REQ2, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].properties.authorization = { type: 'string' }; }],
    'the signing result becomes open': [RES2, (j) => { j.$defs.SelectSigningCertificateResult.additionalProperties = true; }],
    'the signing result gains a fingerprint member': [RES2, (j) => { j.$defs.SelectSigningCertificateResult.properties.certificateSha256 = { type: 'string' }; }],
    'the chain limit is removed': [RES2, (j) => { j.$defs.SelectSigningCertificateResult.properties.chainDerB64 = { type: 'array', items: { $ref: '../../common.schema.json#/$defs/DerBase64' } }; }],
    'the leaf is any string': [RES2, (j) => { j.$defs.SelectSigningCertificateResult.properties.certificateDerB64 = { type: 'string' }; }],
    'the chain is no longer required': [RES2, (j) => { j.$defs.SelectSigningCertificateResult.required = ['selectionId', 'certificateDerB64']; }],
    'the bridge payload becomes open': [BRQ, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].additionalProperties = true; }],
    'the bridge page may supply an origin': [BRQ, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].properties.origin = { type: 'string' }; }],
    'the bridge authorization is any string': [BRQ, (j) => { j.$defs.SelectCertificatePayload.oneOf[1].properties.authorization = { type: 'string' }; }],
    'the bridge envelope no longer checks the selection result': [BRS, (j) => { j.allOf = j.allOf.filter((c) => !JSON.stringify(c).includes('SelectCertificateAnyResult')); }],
  };
  it.each(Object.entries(mutants))('%s', (_name, [file, mutate]) => {
    expect(detected(file, mutate)).toBe(true);
  });
  it('says in the bridge schema texts that a signing selection carries certificate material', () => {
    expect(readJson(join(ROOT, 'schemas/v1/bridge/results.schema.json')).description).toMatch(/personal data/);
  });
  it('and the unmutated contracts are not flagged', () => {
    expect(detected(CLAIMS, () => {})).toBe(false);
  });
});

describe('the record states what is runtime and not schema', () => {
  it('lists the runtime properties and the stages', async () => {
    const { readFileSync } = await import('node:fs');
    const doc = readFileSync(join(ROOT, '../../docs/plans/P3-D4-signing-selection-contracts.md'), 'utf8');
    expect(doc).toMatch(/Guaranteed by the schemas/);
    expect(doc).toMatch(/Runtime-only properties/);
    for (const stage of ['Stage 2', 'Stage 3', 'Stage 4', 'Stage 5', 'Stage 6']) expect(doc).toContain(stage);
    expect(doc).toMatch(/critical path/i);
  });
});
