// SPDX-License-Identifier: Apache-2.0
// Strict authorization parsing profile (RS-01..RS-05) and replay identity under
// ECDSA malleability (RS-08), exercised through the reference verifier.
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import canonicalize from 'canonicalize';
import { compactVerify, importJWK } from 'jose';
import { describe, expect, it } from 'vitest';
import {
  AUTHORIZATION_LIMITS,
  authorizationIdentity,
  decodeBase64UrlStrict,
  verifyLocalAuthorization,
} from './support/reference-host-verifier.mjs';
import { DEFAULT_MAX_DEPTH, StrictJsonError, decodeUtf8Strict, parseStrictJson } from './support/strict-json.mjs';
import { ROOT, readJson } from './support/schemas.mjs';

const strict = readJson(join(ROOT, 'fixtures/v1/crypto/authorization-jws-strict.vectors.json'));
const p0 = readJson(join(ROOT, 'fixtures/v1/crypto/authorization-jws.vectors.json'));
const jcs = readJson(join(ROOT, 'fixtures/v1/crypto/jcs.vectors.json'));
const ctxFor = (set, c) => ({ trust: set.trust, now: c.verify_at, command: { ...set.command, origin: set.sender_origin } });
const verifyCase = (set, c) => verifyLocalAuthorization(c.jws, ctxFor(set, c));
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const flipUnusedBit = (segment) => segment.slice(0, -1) + ALPHABET[ALPHABET.indexOf(segment.at(-1)) ^ 1];
const rejects = (text, options) => expect(() => parseStrictJson(text, options)).toThrow(StrictJsonError);

describe('strict authorization vectors (signature valid; rejection from the profile check)', () => {
  it('cover every research-derived correction and keep the P0 vectors as a separate, unchanged set', () => {
    expect(new Set(strict.cases.map((c) => c.rs).filter(Boolean))).toEqual(new Set(['RS-01', 'RS-02', 'RS-03', 'RS-04', 'RS-05', 'RS-08']));
    for (const c of strict.cases) expect(c.reason, c.name).toBeTruthy();
    expect(strict.profile).toMatchObject({ compact_max_chars: 8192, decoded_segment_max_bytes: 6144, max_container_depth: 64 });
    expect(AUTHORIZATION_LIMITS).toEqual({ compactMaxChars: 8192, decodedSegmentMaxBytes: 6144, maxDepth: 64 });
  });

  it.each(strict.cases.map((c) => [`${c.rs ?? 'base'}: ${c.name}`, c]))('%s', async (_n, c) => {
    const result = await verifyCase(strict, c);
    if (c.expect === 'valid') expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
    else expect(result).toEqual({ ok: false, code: c.expect, detail: c.expect_detail });
  });

  it('every negative case below the size limit carries a valid signature over its exact signing input', async () => {
    const { createPublicKey, verify } = await import('node:crypto');
    const jwk = strict.trust.jwks.keys[0];
    const key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' });
    for (const c of strict.cases.filter((x) => ['RS-02', 'RS-03', 'RS-04', 'RS-05'].includes(x.rs) && x.jws.length <= 8192)) {
      const [h, p, s] = c.jws.split('.');
      expect(verify('sha256', Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url')), c.name).toBe(true);
    }
  });
});

describe('RS-01 canonical Base64url', () => {
  const valid = p0.cases.find((c) => c.name === 'valid');
  const [h, p, s] = valid.jws.split('.');
  const nonCanonical = `${h}.${p}.${flipUnusedBit(s)}`;

  it('counterexample: a lenient decoder (jose, and this reference at efd3bd9) accepts a second text for the same signature', async () => {
    expect(Buffer.from(flipUnusedBit(s), 'base64url').equals(Buffer.from(s, 'base64url'))).toBe(true);
    const key = await importJWK(p0.trust.jwks.keys[0], 'ES256');
    await expect(compactVerify(nonCanonical, key, { algorithms: ['ES256'] })).resolves.toBeTruthy();
  });

  it('the corrected reference rejects that text and still accepts the canonical P0 token', async () => {
    expect(await verifyLocalAuthorization(nonCanonical, ctxFor(p0, valid))).toEqual({ ok: false, code: 'AUTHORIZATION_INVALID', detail: 'base64url' });
    expect(await verifyLocalAuthorization(valid.jws, ctxFor(p0, valid))).toMatchObject({ ok: true });
  });

  it.each([
    ['empty', ''],
    ['padding', 'QQ=='],
    ['whitespace', 'QU E'],
    ['standard alphabet +', 'a+b_'],
    ['standard alphabet /', 'a/b_'],
    ['impossible length (mod 4 = 1)', 'QUJDR'],
    ['unused bits set (2 chars)', 'QR'],
    ['unused bits set (3 chars)', 'QUJ'],
    ['non-string', 42],
  ])('decoder rejects %s', (_n, segment) => {
    expect(decodeBase64UrlStrict(segment)).toBeNull();
  });

  it.each([
    ['one byte', 'QQ', 'A'],
    ['two bytes', 'QUI', 'AB'],
    ['three bytes', 'QUJD', 'ABC'],
    ['URL-safe characters', '-_8', Buffer.from([0xfb, 0xff]).toString('latin1')],
  ])('decoder accepts canonical %s', (_n, segment, text) => {
    expect(decodeBase64UrlStrict(segment).toString('latin1')).toBe(text);
  });
});

describe('RS-08 replay identity independent of the signature representation', () => {
  const base = strict.cases[0];
  const alternatives = strict.cases.filter((c) => c.rs === 'RS-08');

  it('two alternative 64-byte signatures authenticate the same claims and identify the same authorization', async () => {
    const reference = await verifyCase(strict, base);
    expect(reference.ok).toBe(true);
    expect(alternatives).toHaveLength(2);
    const signatures = new Set([base, ...alternatives].map((c) => c.jws.split('.')[2]));
    expect(signatures.size).toBe(3);
    for (const c of alternatives) {
      const [h, p, sig] = c.jws.split('.');
      expect(`${h}.${p}`).toBe(base.jws.split('.').slice(0, 2).join('.'));
      expect(Buffer.from(sig, 'base64url')).toHaveLength(64);
      const r = await verifyCase(strict, c);
      expect(r.ok, c.name).toBe(true);
      expect(r.claims).toEqual(reference.claims);
      expect(r.identity).toEqual(reference.identity);
    }
  });

  it('claims_sha256 is SHA-256 of the decoded payload bytes, not of the encoded segment', async () => {
    const r = await verifyCase(strict, base);
    const segment = base.jws.split('.')[1];
    const decoded = Buffer.from(segment, 'base64url');
    expect(r.identity).toEqual({ jti: r.claims.jti, claims_sha256: createHash('sha256').update(decoded).digest('hex') });
    expect(r.identity.claims_sha256).not.toBe(createHash('sha256').update(segment).digest('hex'));
    expect(authorizationIdentity(r.claims, decoded)).toEqual(r.identity);
  });
});

describe('RS-02 Unicode validity (parser)', () => {
  it.each([
    ['lone high surrogate', '{"a":"\\ud800"}'],
    ['lone low surrogate', '{"a":"\\udc00"}'],
    ['high + high', '{"a":"\\ud800\\ud800"}'],
    ['low before high', '{"a":"\\udc00\\ud800"}'],
    ['high at end of string', '{"a":"x\\udbff"}'],
    ['nested value', '{"a":{"b":["ok","\\ud800"]}}'],
    ['escaped member name', '{"\\ud800":1}'],
    ['nested escaped member name', '{"a":{"\\udfff":1}}'],
    ['raw lone surrogate in the input text', `{"a":"${String.fromCharCode(0xd800)}"}`],
  ])('rejects %s', (_n, text) => rejects(text));

  it.each([
    ['duplicate after unescaping', '{"ab":1,"\\u0061b":2}'],
    ['nested duplicate after unescaping', '{"x":{"\\u006b":1,"k":2}}'],
  ])('still rejects %s', (_n, text) => rejects(text));

  it('accepts well-formed supplementary characters, escaped or raw', () => {
    expect(parseStrictJson('{"a":"\\ud83d\\ude00"}')).toEqual({ a: '😀' });
    expect(parseStrictJson('{"😀":"😀"}')).toEqual({ '😀': '😀' });
    expect(parseStrictJson('{"a":"\\u00e9\\u20ac\\uffff"}')).toEqual({ a: 'é€￿' });
  });

  it.each([
    ['invalid continuation byte', [0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xc3, 0x28, 0x22, 0x7d]],
    ['overlong encoding', [0x22, 0xc0, 0xaf, 0x22]],
    ['encoded surrogate (CESU-8)', [0x22, 0xed, 0xa0, 0x80, 0x22]],
    ['truncated sequence', [0x22, 0xe2, 0x82, 0x22]],
    ['byte 0xff', [0x22, 0xff, 0x22]],
  ])('byte decoder rejects %s', (_n, bytes) => {
    expect(() => decodeUtf8Strict(Buffer.from(bytes))).toThrow(StrictJsonError);
  });
});

describe('RS-03 BOM rejection (parser)', () => {
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  it('keeps the BOM when decoding bytes, and the parser rejects it', () => {
    const text = decodeUtf8Strict(Buffer.concat([bom, Buffer.from('{"a":1}')]));
    expect(text.charCodeAt(0)).toBe(0xfeff);
    rejects(text);
  });
  it('accepts the equivalent BOM-free input', () => {
    expect(parseStrictJson(decodeUtf8Strict(Buffer.from('{"a":1}')))).toEqual({ a: 1 });
  });
  it('rejects a BOM before whitespace and accepts U+FEFF inside a string', () => {
    rejects('﻿ {"a":1}');
    rejects(' ﻿{"a":1}');
    expect(parseStrictJson('{"a":"﻿"}')).toEqual({ a: '﻿' });
  });
});

describe('RS-04 finite numbers and integer safety (parser)', () => {
  it.each([
    ['1e400', '{"a":1e400}'],
    ['-1e400', '{"a":-1e400}'],
    ['1.8e308', '[1.8e308]'],
    ['nested overflow', '{"a":[{"b":1E+400}]}'],
  ])('rejects non-finite %s in generic mode', (_n, text) => rejects(text));

  it('keeps finite IEEE 754 extremes and subnormals in generic mode', () => {
    expect(parseStrictJson('[1.7976931348623157e308,-1.7976931348623157e308,5e-324,2.2250738585072014e-308,0.1,-0]')).toEqual([
      Number.MAX_VALUE, -Number.MAX_VALUE, Number.MIN_VALUE, 2.2250738585072014e-308, 0.1, -0,
    ]);
  });

  it('leaves generic numbers to JCS unchanged (RFC 8785 vectors through the strict parser)', () => {
    for (const c of jcs.cases) expect(canonicalize(parseStrictJson(c.input_json)), c.name).toBe(c.canonical);
  });

  it.each([
    ['fraction rounding to an integer', '{"iat":1700000000.0000000001}'],
    ['exact value with .0', '{"iat":1700000000.0}'],
    ['exponent form', '{"iat":17e8}'],
    ['negative exponent form', '{"iat":1700000000000e-3}'],
    ['2^53 (unsafe)', '{"iat":9007199254740992}'],
    ['2^53 + 1 (rounds to 2^53)', '{"iat":9007199254740993}'],
    ['negative unsafe', '{"iat":-9007199254740992}'],
    ['overflow', '{"iat":1e400}'],
  ])('integer profile rejects %s', (_n, text) => rejects(text, { integerProfile: true }));

  it('shows why a post-parse check is insufficient: ordinary parsing yields a safe integer', () => {
    const v = JSON.parse('{"iat":1700000000.0000000001}').iat;
    expect(Number.isSafeInteger(v)).toBe(true);
  });

  it('integer profile accepts plain safe integers', () => {
    expect(parseStrictJson('{"a":0,"b":-0,"c":9007199254740991,"d":-9007199254740991,"e":1700000000}', { integerProfile: true })).toEqual({
      a: 0, b: -0, c: Number.MAX_SAFE_INTEGER, d: -Number.MAX_SAFE_INTEGER, e: 1700000000,
    });
  });
});

describe('RS-05 bounded parsing (parser)', () => {
  const arrays = (n) => `${'['.repeat(n)}${']'.repeat(n)}`;
  const objects = (n) => `${'{"a":'.repeat(n - 1)}{}${'}'.repeat(n - 1)}`;

  it('uses the documented depth convention (top-level container = 1)', () => {
    expect(DEFAULT_MAX_DEPTH).toBe(64);
    expect(parseStrictJson('1')).toBe(1);
    expect(parseStrictJson('[]', { maxDepth: 1 })).toEqual([]);
    rejects('[[]]', { maxDepth: 1 });
    expect(parseStrictJson('{"a":1}', { maxDepth: 1 })).toEqual({ a: 1 });
  });

  it.each([
    ['arrays', arrays],
    ['objects', objects],
  ])('%s: accepts depth 63 and 64, rejects 65', (_n, build) => {
    expect(() => parseStrictJson(build(63))).not.toThrow();
    expect(() => parseStrictJson(build(64))).not.toThrow();
    rejects(build(65));
  });

  it('rejects malformed and very deep nesting without exhausting the stack', () => {
    rejects('['.repeat(100));
    rejects('{"a":'.repeat(100));
    rejects('['.repeat(200000));
    rejects(`${arrays(64).slice(0, -1)}`);
  });

  it('bounds the UTF-8 size of the input (decoded segment limit)', () => {
    const exact = `"${'a'.repeat(6142)}"`;
    expect(Buffer.byteLength(exact)).toBe(6144);
    expect(parseStrictJson(exact, { maxBytes: 6144 })).toHaveLength(6142);
    rejects(`"${'a'.repeat(6143)}"`, { maxBytes: 6144 });
    rejects(`"${'é'.repeat(3072)}"`, { maxBytes: 6144 }); // 3072 characters, 6146 bytes
  });

  it('keeps every P0 vector within the limits', async () => {
    for (const c of p0.cases) expect(c.jws.length).toBeLessThanOrEqual(AUTHORIZATION_LIMITS.compactMaxChars);
    const valid = p0.cases.find((c) => c.name === 'valid');
    expect(await verifyLocalAuthorization(valid.jws, ctxFor(p0, valid))).toMatchObject({ ok: true });
  });
});
