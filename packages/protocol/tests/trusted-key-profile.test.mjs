// SPDX-License-Identifier: Apache-2.0
// Trusted ES256 key profile (PR46-REV-03). The kid resolves only in the local
// trust store, and the resolved entry must itself be an ES256 key: closed
// EcPublicJwk (kty EC, crv P-256, use sig, alg ES256, no private member), canonical
// 32-byte coordinates, and an EC public KeyObject on P-256. A trust entry that
// violates the profile is INSTANCE_UNTRUSTED ("not in the host's locally trusted
// store", errors/registry.json); malformed authorization material stays
// AUTHORIZATION_INVALID. Every key here is synthetic and ephemeral (generated per
// run, never written); no private key material is printed or stored.
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { trustedEs256Key, verifyLocalAuthorization } from './support/reference-host-verifier.mjs';
import { ROOT, readJson } from './support/schemas.mjs';

const strict = readJson(join(ROOT, 'fixtures/v1/crypto/authorization-jws-strict.vectors.json'));
const p0 = readJson(join(ROOT, 'fixtures/v1/crypto/authorization-jws.vectors.json'));
const valid = strict.cases.find((c) => c.name.startsWith('valid canonical token'));
const [h, p, s] = valid.jws.split('.');
const signingInput = Buffer.from(`${h}.${p}`, 'ascii');
const KID = strict.trust.jwks.keys[0].kid;
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');

const keyPair = (namedCurve) => generateKeyPairSync('ec', { namedCurve });
const publicJwk = (kp, extra = {}) => {
  const { kty, crv, x, y } = kp.publicKey.export({ format: 'jwk' });
  return { kty, crv, x, y, kid: KID, use: 'sig', alg: 'ES256', ...extra };
};
const p1363 = (kp) => sign('sha256', signingInput, { key: kp.privateKey, dsaEncoding: 'ieee-p1363' });
const der = (kp) => sign('sha256', signingInput, kp.privateKey);
const run = (keys, signature) =>
  verifyLocalAuthorization(`${h}.${p}.${b64u(signature)}`, {
    trust: { ...strict.trust, jwks: { keys } },
    now: valid.verify_at,
    senderOrigin: strict.sender_origin,
    command: strict.command,
  });
const UNTRUSTED_KEY = { ok: false, code: 'INSTANCE_UNTRUSTED', detail: 'trusted key profile' };

// The P-256 control key is drawn until its x coordinate contains '-' or '_', so its
// standard-alphabet Base64 spelling differs from the Base64url one.
let p256 = keyPair('prime256v1');
while (!/[-_]/.test(p256.publicKey.export({ format: 'jwk' }).x)) p256 = keyPair('prime256v1');
const k1 = keyPair('secp256k1');
const p384 = keyPair('secp384r1');
const p521 = keyPair('secp521r1');
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const good = publicJwk(p256);
const goodSignature = p1363(p256);
const coordinate = (name) => Buffer.from(good[name], 'base64url');
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const flipUnusedBit = (text) => text.slice(0, -1) + ALPHABET[ALPHABET.indexOf(text.at(-1)) ^ 1];
const offCurveY = () => {
  const y = coordinate('y');
  y[31] ^= 1;
  return b64u(y);
};

describe('trusted ES256 key profile: positive controls', () => {
  it('a fresh P-256 trust key with a valid R||S signature verifies, with the same replay identity as the fixture', async () => {
    const result = await run([good], goodSignature);
    expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
    const fixture = await run(strict.trust.jwks.keys, Buffer.from(s, 'base64url'));
    expect(fixture).toMatchObject({ ok: true });
    expect(result.identity).toEqual(fixture.identity);
  });

  it('accepts the provisioned fixture keys (P0 and strict trust stores)', () => {
    for (const jwk of [...p0.trust.jwks.keys, ...strict.trust.jwks.keys]) {
      const key = trustedEs256Key(jwk);
      expect(key, jwk.kid).not.toBeNull();
      expect(key.asymmetricKeyDetails.namedCurve).toBe('prime256v1');
    }
  });

  it('keeps accepting both mathematically valid ECDSA signatures (no low-S rule)', async () => {
    const n = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    const r = goodSignature.subarray(0, 32);
    const sBig = BigInt(`0x${goodSignature.subarray(32).toString('hex')}`);
    const malleated = Buffer.concat([r, Buffer.from((n - sBig).toString(16).padStart(64, '0'), 'hex')]);
    expect(await run([good], goodSignature)).toMatchObject({ ok: true });
    expect(await run([good], malleated)).toMatchObject({ ok: true });
  });
});

describe('trusted ES256 key profile: counterexample (secp256k1 under a trusted kid)', () => {
  const k1Signature = p1363(k1);

  it('the signature is mathematically valid and 64 bytes, so a check limited to length and verify() would accept it', () => {
    expect(k1Signature).toHaveLength(64);
    expect(verify('sha256', signingInput, { key: k1.publicKey, dsaEncoding: 'ieee-p1363' }, k1Signature)).toBe(true);
  });

  it('is refused by the trusted-key profile (accepted by this reference at b987f4e)', async () => {
    expect(await run([publicJwk(k1)], k1Signature)).toEqual(UNTRUSTED_KEY);
  });

  it('is refused even when the secp256k1 coordinates are labelled P-256 (not a P-256 point)', async () => {
    expect(await run([publicJwk(k1, { crv: 'P-256' })], k1Signature)).toEqual(UNTRUSTED_KEY);
  });
});

describe('trusted ES256 key profile: refused trust entries', () => {
  const rsaJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: KID, use: 'sig', alg: 'ES256' };
  const cases = [
    ['P-384 key', publicJwk(p384)],
    ['P-521 key', publicJwk(p521)],
    ['RSA key', rsaJwk],
    ['P-256 key carrying the private member d', { ...good, d: b64u(Buffer.alloc(32, 1)) }],
    ['conflicting alg ES384', { ...good, alg: 'ES384' }],
    ['missing alg', (({ alg, ...rest }) => rest)(good)],
    ['conflicting use enc', { ...good, use: 'enc' }],
    ['missing use', (({ use, ...rest }) => rest)(good)],
    ['unknown member', { ...good, key_ops: ['verify'] }],
    ['kty in lower case', { ...good, kty: 'ec' }],
    ['kty OKP', { ...good, kty: 'OKP' }],
    ['crv P256 (wrong identifier)', { ...good, crv: 'P256' }],
    ['crv secp256k1 with P-256 coordinates', { ...good, crv: 'secp256k1' }],
    ['crv P-384 with P-256 coordinates', { ...good, crv: 'P-384' }],
    ['x with non-zero unused bits (non-canonical Base64url)', { ...good, x: flipUnusedBit(good.x) }],
    ['y with padding', { ...good, y: `${good.y}=` }],
    ['x in the standard Base64 alphabet', { ...good, x: coordinate('x').toString('base64').replace(/=+$/, '') }],
    ['x of 43 characters that is not Base64url', { ...good, x: `${good.x.slice(0, 41)}.${good.x.at(-1)}` }],
    ['x of 31 bytes', { ...good, x: b64u(coordinate('x').subarray(1)) }],
    ['x of 33 bytes (leading zero)', { ...good, x: b64u(Buffer.concat([Buffer.alloc(1), coordinate('x')])) }],
    ['y of 31 bytes', { ...good, y: b64u(coordinate('y').subarray(1)) }],
    ['y of 33 bytes (leading zero)', { ...good, y: b64u(Buffer.concat([Buffer.alloc(1), coordinate('y')])) }],
    ['point not on the curve', { ...good, y: offCurveY() }],
    ['all-zero coordinates', { ...good, x: b64u(Buffer.alloc(32)), y: b64u(Buffer.alloc(32)) }],
    ['kid outside the profile charset', { ...good, kid: `${KID} ` }],
    ['non-string coordinate', { ...good, x: 42 }],
  ];

  it.each(cases)('%s is not a usable trust key', (_n, jwk) => {
    expect(trustedEs256Key(jwk)).toBeNull();
  });

  it.each(cases.filter(([, jwk]) => jwk.kid === KID))('%s: a valid 64-byte P-256 signature still yields INSTANCE_UNTRUSTED', async (_n, jwk) => {
    expect(await run([jwk], goodSignature)).toEqual(UNTRUSTED_KEY);
  });

  it('the trust entry is validated as provisioned: nothing is dropped before the schema check', () => {
    const withD = { ...good, d: b64u(Buffer.alloc(32, 1)) };
    expect(trustedEs256Key(withD)).toBeNull();
    expect(withD).toHaveProperty('d');
  });
});

describe('trusted ES256 key profile: kid resolution', () => {
  it('a kid with no trust entry is INSTANCE_UNTRUSTED (unknown kid)', async () => {
    expect(await run([{ ...good, kid: 'another-kid' }], goodSignature)).toEqual({ ok: false, code: 'INSTANCE_UNTRUSTED', detail: 'unknown kid' });
  });

  it('a kid that resolves to more than one trust entry is INSTANCE_UNTRUSTED (ambiguous kid), even if one entry is valid', async () => {
    const result = await run([good, publicJwk(k1)], goodSignature);
    expect(result).toEqual({ ok: false, code: 'INSTANCE_UNTRUSTED', detail: 'ambiguous kid' });
    expect(await run([good, good], goodSignature)).toEqual({ ok: false, code: 'INSTANCE_UNTRUSTED', detail: 'ambiguous kid' });
  });

  it('the key comes only from the trust store: a matching kid with a different valid P-256 key fails the signature check', async () => {
    expect(await run([publicJwk(keyPair('prime256v1'))], goodSignature)).toEqual({ ok: false, code: 'AUTHORIZATION_INVALID', detail: 'signature' });
  });
});

describe('trusted ES256 key profile: signature encoding stays AUTHORIZATION_INVALID', () => {
  const encoding = { ok: false, code: 'AUTHORIZATION_INVALID', detail: 'signature encoding' };

  it.each([
    ['63 bytes', goodSignature.subarray(0, 63)],
    ['65 bytes', Buffer.concat([goodSignature, Buffer.alloc(1)])],
    ['ASN.1 DER instead of R||S', der(p256)],
    ['P-384 R||S (96 bytes)', p1363(p384)],
  ])('%s', async (_n, signature) => {
    expect(await run([good], signature)).toEqual(encoding);
  });

  it('the DER signature is itself valid, so the rejection comes from the encoding rule', () => {
    expect(verify('sha256', signingInput, p256.publicKey, der(p256))).toBe(true);
  });
});
