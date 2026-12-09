// SPDX-License-Identifier: Apache-2.0
// Generates synthetic cryptographic vectors for contract tests and for other
// components (Hub, Desktop, Engine). Private keys are ephemeral: they exist only
// in memory during this run and are never written. Re-running changes keys and
// signatures (ES256 and new RSA keys are randomized); commit a regenerated set
// together. All data is synthetic.
//
// Usage: node scripts/generate-crypto-fixtures.mjs [set ...]
//   sets: authorization (authorization-jws.vectors.json), rsa, jcs,
//         strict (authorization-jws-strict.vectors.json, RS-01..RS-05, RS-08).
//   Without arguments every set is regenerated. The P0 sets were generated once
//   and are kept byte-for-byte; regenerate only the set you intend to replace.
import { KeyObject, createHash, generateKeyPairSync, sign as nodeSign, webcrypto } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import canonicalize from 'canonicalize';
import { CompactSign, exportJWK, generateKeyPair } from 'jose';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = (name) => join(root, 'fixtures/v1/crypto', name);
const b64 = (buf) => Buffer.from(buf).toString('base64');
const enc = new TextEncoder();

const claimsCases = JSON.parse(readFileSync(join(root, 'fixtures/v1/authorization/claims.cases.json'), 'utf8'));
const baseClaims = claimsCases.valid[0].data;
const KID = 'synthetic-2026-11-a';
const header = { alg: 'ES256', typ: 'signport-local-authz+jwt', kid: KID };

async function es256(claims, hdr, key) {
  return new CompactSign(enc.encode(JSON.stringify(claims))).setProtectedHeader(hdr).sign(key);
}

// Signs exact header/payload bytes (needed for duplicate-member vectors that
// object-based APIs cannot express). WebCrypto ECDSA returns IEEE P1363 R||S.
async function es256Raw(headerText, payloadText, key) {
  // headerText and payloadText may be strings (UTF-8 encoded) or exact bytes (Buffer).
  const input = `${Buffer.from(headerText).toString('base64url')}.${Buffer.from(payloadText).toString('base64url')}`;
  const sig = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(input));
  return `${input}.${Buffer.from(sig).toString('base64url')}`;
}

async function authorizationVectors() {
  const trusted = await generateKeyPair('ES256', { extractable: true });
  const attacker = await generateKeyPair('ES256', { extractable: true });
  const publicJwk = { ...(await exportJWK(trusted.publicKey)), kid: KID, use: 'sig', alg: 'ES256' };
  const attackerJwk = await exportJWK(attacker.publicKey);
  const cases = [];
  const add = (name, jws, expect, verifyAt, extra = {}) => cases.push({ name, jws, expect, verify_at: verifyAt, ...extra });
  const t0 = baseClaims.iat + 30;

  const valid = await es256(baseClaims, header, trusted.privateKey);
  add('valid', valid, 'valid', t0);

  const [h, , s] = valid.split('.');
  const tamperedPayload = Buffer.from(
    JSON.stringify({ ...baseClaims, signed_attributes_digest_b64: 'JNdMGc/tNt+VOGJKyWKnwGKpAmgmVX/PU8T65xkBEjA=' }),
  ).toString('base64url');
  add('payload tampered after signing', `${h}.${tamperedPayload}.${s}`, 'AUTHORIZATION_INVALID', t0);

  add('signed by untrusted key with trusted kid', await es256(baseClaims, header, attacker.privateKey), 'AUTHORIZATION_INVALID', t0);
  add('unknown kid', await es256(baseClaims, { ...header, kid: 'unknown-kid' }, trusted.privateKey), 'INSTANCE_UNTRUSTED', t0);
  add(
    'embedded attacker jwk header',
    await es256(baseClaims, { ...header, jwk: attackerJwk }, attacker.privateKey),
    'AUTHORIZATION_INVALID',
    t0,
  );

  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: header.typ, kid: KID })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(baseClaims)).toString('base64url');
  add('alg none', `${noneHeader}.${payload}.`, 'AUTHORIZATION_INVALID', t0);

  const hmacSecret = enc.encode(JSON.stringify(publicJwk));
  add(
    'HS256 with public key as secret (algorithm confusion)',
    await new CompactSign(enc.encode(JSON.stringify(baseClaims))).setProtectedHeader({ ...header, alg: 'HS256' }).sign(hmacSecret),
    'AUTHORIZATION_INVALID',
    t0,
  );

  add('generic JWT typ', await es256(baseClaims, { ...header, typ: 'JWT' }, trusted.privateKey), 'AUTHORIZATION_INVALID', t0);
  add('expired', valid, 'AUTHORIZATION_EXPIRED', baseClaims.exp + 120);
  add('not yet valid', valid, 'AUTHORIZATION_EXPIRED', baseClaims.nbf - 120);
  add('wrong audience', await es256({ ...baseClaims, aud: 'other.host' }, header, trusted.privateKey), 'AUTHORIZATION_INVALID', t0);
  add(
    'ttl above host maximum',
    await es256({ ...baseClaims, exp: baseClaims.iat + 86400 }, header, trusted.privateKey),
    'AUTHORIZATION_INVALID',
    t0,
  );
  add(
    'untrusted issuer',
    await es256({ ...baseClaims, iss: 'https://evil.example.invalid' }, header, trusted.privateKey),
    'INSTANCE_UNTRUSTED',
    t0,
  );
  add(
    'consent manifest hash mismatch',
    await es256({ ...baseClaims, consent_manifest_sha256: '0'.repeat(64) }, header, trusted.privateKey),
    'AUTHORIZATION_INVALID',
    t0,
  );
  add(
    'consent shows a different document than claims',
    await es256(
      { ...baseClaims, document: { ...baseClaims.document, document_sha256: 'f'.repeat(64) } },
      header,
      trusted.privateKey,
    ),
    'AUTHORIZATION_INVALID',
    t0,
  );
  const claimsText = JSON.stringify(baseClaims);
  const dupPayload = claimsText.replace(
    '"signed_attributes_digest_b64":',
    '"signed_attributes_digest_b64":"JNdMGc/tNt+VOGJKyWKnwGKpAmgmVX/PU8T65xkBEjA=","signed_attributes_digest_b64":',
  );
  add('duplicate claim member (parser differential)', await es256Raw(JSON.stringify(header), dupPayload, trusted.privateKey), 'AUTHORIZATION_INVALID', t0);
  const escapedDup = claimsText.replace('"aud":', '"\\u0061ud":"other.host","aud":');
  add('duplicate claim via escaped member name', await es256Raw(JSON.stringify(header), escapedDup, trusted.privateKey), 'AUTHORIZATION_INVALID', t0);
  const dupHeader = `{"alg":"HS256","alg":"ES256","typ":"${header.typ}","kid":"${KID}"}`;
  add('duplicate header member', await es256Raw(dupHeader, claimsText, trusted.privateKey), 'AUTHORIZATION_INVALID', t0);
  const signingInput = valid.split('.').slice(0, 2).join('.');
  const derSig = nodeSign('sha256', enc.encode(signingInput), { key: KeyObject.from(trusted.privateKey), dsaEncoding: 'der' });
  add('ECDSA signature in ASN.1 DER instead of R||S', `${signingInput}.${derSig.toString('base64url')}`, 'AUTHORIZATION_INVALID', t0);

  add('valid JWS, command digest differs', valid, 'AUTHORIZATION_INVALID', t0, {
    command_override: { signedAttributesDigestB64: 'JNdMGc/tNt+VOGJKyWKnwGKpAmgmVX/PU8T65xkBEjA=' },
  });
  add('valid JWS, command certificate differs', valid, 'AUTHORIZATION_INVALID', t0, {
    command_override: { certificateSha256: 'e'.repeat(64) },
  });
  add('valid JWS, sender origin differs', valid, 'ORIGIN_DENIED', t0, { sender_origin: 'https://evil.example.invalid' });

  return {
    description:
      'Synthetic ES256 local-authorization vectors. JWS ES256 signatures are 64-byte R||S (RFC 7518 §3.4), never ASN.1 DER; header and payload must be parsed with duplicate-member rejection. Trust configuration below models the host instance store (SPEC §27.1); the JWKS is NOT a trust bootstrap. Expected outcomes follow claims.schema.json semantic rules. Private keys were ephemeral and discarded.',
    trust: {
      issuer: baseClaims.iss,
      instance_id: baseClaims.instance_id,
      jwks: { keys: [publicJwk] },
      max_ttl_seconds: 600,
      clock_skew_seconds: 30,
    },
    sender_origin: baseClaims.origin,
    command: {
      attemptId: baseClaims.attempt_id,
      signedAttributesDigestB64: baseClaims.signed_attributes_digest_b64,
      digestAlgorithm: baseClaims.digest_algorithm,
      signatureAlgorithm: baseClaims.signature_algorithm,
      certificateSha256: baseClaims.certificate_sha256,
    },
    cases,
  };
}

function rsaSignHashVector() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const message = Buffer.from('SYNTHETIC stand-in for DER-encoded CMS signed attributes (P0 vector, not a real CMS).', 'utf8');
  const digest = createHash('sha256').update(message).digest();
  // RSASSA-PKCS1-v1_5 over SHA-256(message): identical to SignHash(digest) on the host.
  const signature = nodeSign('sha256', message, privateKey);
  // The classic mistake: hashing the digest again (SignData(digest)).
  const doubleHashed = nodeSign('sha256', digest, privateKey);
  return {
    description:
      'Known-answer vector for "no double hashing" (SPEC §5). signature_b64 = RSASSA-PKCS1-v1_5/SHA-256 over message, i.e. SignHash(digest_b64). double_hashed_signature_b64 = SignData(digest) and MUST be rejected as a signature of message. Synthetic ephemeral key; private key discarded.',
    algorithm: 'RSA_PKCS1_V1_5',
    digest_algorithm: 'SHA-256',
    modulus_bits: 2048,
    public_key_spki_der_b64: b64(publicKey.export({ type: 'spki', format: 'der' })),
    message_b64: b64(message),
    digest_b64: b64(digest),
    signature_b64: b64(signature),
    double_hashed_signature_b64: b64(doubleHashed),
  };
}

function jcsVectors() {
  // Expected outputs for the RFC 8785 cases are copied from the RFC (independent of
  // the library); the manifest case is computed. Plain alphabetical sorting fails
  // the 'sorting' case (UTF-16 code-unit order) and number formatting fails 'numbers'.
  const cases = [
    {
      name: 'RFC 8785 §3.2.4 example (numbers, escapes, literals)',
      input_json:
        '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}',
      canonical: '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
    },
    {
      name: 'RFC 8785 §3.2.3 sorting by UTF-16 code units',
      input_json:
        '{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}',
      canonical:
        '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
    },
    {
      name: 'nested objects and arrays keep array order',
      input_json: '[56,{"d":true,"10":null,"1":[]}]',
      canonical: '[56,{"1":[],"10":null,"d":true}]',
    },
    { name: 'consent manifest fixture', input_json: JSON.stringify(baseClaims.consent), canonical: canonicalize(baseClaims.consent) },
  ];
  for (const c of cases) {
    if (canonicalize(JSON.parse(c.input_json)) !== c.canonical) throw new Error(`JCS mismatch: ${c.name}`);
    c.canonical_utf8_sha256 = createHash('sha256').update(c.canonical, 'utf8').digest('hex');
  }
  return {
    description:
      'RFC 8785 (JCS) cross-language vectors. Every implementation (PHP Hub, .NET Desktop, JS tests) must produce canonical exactly and the same SHA-256 over its UTF-8 bytes.',
    cases,
  };
}

// P-256 group order n (SEC 2 / FIPS 186-4); used only to build the high-S
// counterpart (r, n - s) of a valid signature (RS-08).
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// Re-encodes a segment with one of its unused low bits set: same decoded bytes,
// different text (non-canonical Base64url, RS-01). Null when the segment has no
// unused bits (length multiple of 4).
function withUnusedBit(segment) {
  const unused = { 2: 4, 3: 2 }[segment.length % 4];
  if (!unused) return null;
  const idx = B64URL_ALPHABET.indexOf(segment.at(-1));
  const flipped = B64URL_ALPHABET[idx ^ 1];
  return segment.slice(0, -1) + flipped;
}

async function strictAuthorizationVectors() {
  // KID length chosen so that header and payload segments both carry unused bits.
  const kid = 'synthetic-2026-12-strict-a';
  const trusted = await generateKeyPair('ES256', { extractable: true });
  const publicJwk = { ...(await exportJWK(trusted.publicKey)), kid, use: 'sig', alg: 'ES256' };
  const hdr = { alg: 'ES256', typ: 'signport-local-authz+jwt', kid };
  const headerText = JSON.stringify(hdr);
  const claimsText = JSON.stringify(baseClaims);
  const t0 = baseClaims.iat + 30;
  const cases = [];
  const add = (rs, name, jws, expect, detail, reason) =>
    cases.push({ rs, name, jws, expect, ...(detail ? { expect_detail: detail } : {}), verify_at: t0, reason });
  const sign = (h, p) => es256Raw(h, p, trusted.privateKey);
  // Re-signs claims after changing the consent document title (consent hash recomputed).
  const withTitle = (title) => {
    const c = structuredClone(baseClaims);
    c.consent.document.title = title;
    c.consent_manifest_sha256 = createHash('sha256').update(canonicalize(c.consent), 'utf8').digest('hex');
    return c;
  };

  const valid = await sign(headerText, claimsText);
  add(null, 'valid canonical token (BOM-free, plain integers, canonical Base64url)', valid, 'valid', null, 'Baseline: the BOM-free, canonical equivalent of every negative case below.');

  // RS-08: alternative valid signatures over the same signing input.
  const [vh, vp, vs] = valid.split('.');
  const second = await sign(headerText, claimsText);
  if (second.split('.')[2] === vs) throw new Error('ECDSA produced an identical signature twice');
  add('RS-08', 'second ECDSA signature over the same signing input', second, 'valid', null, 'Randomized ECDSA: a different valid signature authenticates the same claims; same jti and claims_sha256 as the canonical token.');
  const sig = Buffer.from(vs, 'base64url');
  const s = BigInt(`0x${sig.subarray(32).toString('hex')}`);
  const highS = Buffer.concat([sig.subarray(0, 32), Buffer.from((P256_N - s).toString(16).padStart(64, '0'), 'hex')]);
  add('RS-08', 'malleated counterpart (r, n - s) of the canonical signature', `${vh}.${vp}.${highS.toString('base64url')}`, 'valid', null, 'ECDSA malleability: (r, n - s) also verifies; no low-S rule is part of the profile. Same jti and claims_sha256.');

  // RS-01: non-canonical or malformed Base64url segments.
  const sigBits = withUnusedBit(vs);
  const hdrBits = withUnusedBit(vh);
  const payBits = withUnusedBit(vp);
  if (!sigBits || !hdrBits || !payBits) throw new Error('every segment must carry unused bits for the RS-01 vectors');
  add('RS-01', 'signature segment with non-zero unused bits', `${vh}.${vp}.${sigBits}`, 'AUTHORIZATION_INVALID', 'base64url', 'Same 64 decoded bytes, different token text; accepted by lenient decoders (reference verifier at efd3bd9, jose 6.2.18).');
  add('RS-01', 'header segment with non-zero unused bits', `${hdrBits}.${vp}.${vs}`, 'AUTHORIZATION_INVALID', 'base64url', 'Non-canonical header encoding; also not the signed text.');
  add('RS-01', 'payload segment with non-zero unused bits', `${vh}.${payBits}.${vs}`, 'AUTHORIZATION_INVALID', 'base64url', 'Non-canonical payload encoding; also not the signed text.');
  add('RS-01', 'signature segment of impossible length (length mod 4 = 1)', `${vh}.${vp}.${vs}AAA`, 'AUTHORIZATION_INVALID', 'base64url', '89 characters cannot encode whole bytes.');
  add('RS-01', 'padded signature segment', `${vh}.${vp}.${vs}==`, 'AUTHORIZATION_INVALID', 'compact form', 'Padding is not part of the compact serialization.');
  add('RS-01', 'whitespace inside the payload segment', `${vh}.${vp.slice(0, 10)} ${vp.slice(10)}.${vs}`, 'AUTHORIZATION_INVALID', 'compact form', 'Whitespace is never ignored.');
  add('RS-01', 'standard Base64 alphabet in the payload segment', `${vh}.${vp.slice(0, -1)}+.${vs}`, 'AUTHORIZATION_INVALID', 'compact form', "'+' and '/' are not Base64url characters.");

  // RS-02: invalid Unicode in signed JSON (signatures are valid; parsing must reject).
  const titled = (escaped) => {
    const text = JSON.stringify(withTitle('TITLE_PLACEHOLDER'));
    return text.replace('"TITLE_PLACEHOLDER"', `"Contrato ${escaped}"`);
  };
  add('RS-02', 'lone high surrogate escape in a nested string', await sign(headerText, titled('\\ud800')), 'AUTHORIZATION_INVALID', 'payload json', 'Unpaired surrogate in consent.document.title; must never reach JCS or evaluation.');
  add('RS-02', 'lone low surrogate escape in a nested string', await sign(headerText, titled('\\udc00')), 'AUTHORIZATION_INVALID', 'payload json', 'Unpaired low surrogate.');
  add('RS-02', 'two high surrogates', await sign(headerText, titled('\\ud800\\ud800')), 'AUTHORIZATION_INVALID', 'payload json', 'Invalid surrogate combination.');
  add('RS-02', 'low surrogate before high surrogate', await sign(headerText, titled('\\udc00\\ud800')), 'AUTHORIZATION_INVALID', 'payload json', 'Reversed pair.');
  add('RS-02', 'lone surrogate in an escaped member name', await sign(headerText, claimsText.replace('{', '{"\\ud800x":1,')), 'AUTHORIZATION_INVALID', 'payload json', 'Rejected by the parser before the closed claims schema is applied.');
  add('RS-02', 'lone surrogate in a header value', await sign(JSON.stringify(hdr).replace(kid, `${kid}\\ud800`), claimsText), 'AUTHORIZATION_INVALID', 'header decode', 'Header strings follow the same rule.');
  const rawTitled = (bytes) => {
    const [a, b] = JSON.stringify(withTitle('TITLE_PLACEHOLDER')).split('TITLE_PLACEHOLDER');
    return Buffer.concat([Buffer.from(a, 'utf8'), Buffer.from(bytes), Buffer.from(b, 'utf8')]);
  };
  add('RS-02', 'malformed UTF-8 byte sequence in the payload', await sign(headerText, rawTitled([0xc3, 0x28])), 'AUTHORIZATION_INVALID', 'payload json', 'Invalid continuation byte.');
  add('RS-02', 'overlong UTF-8 encoding in the payload', await sign(headerText, rawTitled([0xc0, 0xaf])), 'AUTHORIZATION_INVALID', 'payload json', "Overlong form of '/'.");
  add('RS-02', 'encoded surrogate code point (CESU-8) in the payload', await sign(headerText, rawTitled([0xed, 0xa0, 0x80])), 'AUTHORIZATION_INVALID', 'payload json', 'UTF-8 never encodes surrogate code points.');
  add('RS-02', 'duplicate nested member visible only after unescaping', await sign(headerText, claimsText.replace('"purpose":', '"\\u0070urpose":"other","purpose":')), 'AUTHORIZATION_INVALID', 'payload json', 'Escaped name equals an existing member after unescaping.');
  const emoji = withTitle('Contrato \u{1F4C4}');
  add('RS-02', 'supplementary character as an escaped surrogate pair (valid)', await sign(headerText, JSON.stringify(emoji).replace('\u{1F4C4}', '\\ud83d\\udcc4')), 'valid', null, 'A well-formed surrogate pair remains interoperable.');
  add('RS-02', 'supplementary character as raw UTF-8 (valid)', await sign(headerText, JSON.stringify(emoji)), 'valid', null, 'Four-byte UTF-8 remains interoperable.');

  // RS-03: BOM rejection (the BOM-free equivalents are the valid tokens above).
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  add('RS-03', 'UTF-8 BOM before the payload JSON', await sign(headerText, Buffer.concat([bom, Buffer.from(claimsText)])), 'AUTHORIZATION_INVALID', 'payload json', 'Never stripped: the signed bytes stay exactly as received.');
  add('RS-03', 'UTF-8 BOM before the header JSON', await sign(Buffer.concat([bom, Buffer.from(headerText)]), claimsText), 'AUTHORIZATION_INVALID', 'header decode', 'Never stripped.');

  // RS-04: numeric representation in integer-constrained fields.
  const num = (field, lexeme) => claimsText.replace(`"${field}":${baseClaims[field]}`, `"${field}":${lexeme}`);
  add('RS-04', 'exponent overflow (1e400) in exp', await sign(headerText, num('exp', '1e400')), 'AUTHORIZATION_INVALID', 'payload json', 'Not finite after conversion; never Infinity.');
  add('RS-04', 'negative exponent overflow (-1e400) in nbf', await sign(headerText, num('nbf', '-1e400')), 'AUTHORIZATION_INVALID', 'payload json', 'Not finite after conversion.');
  add('RS-04', 'fraction that rounds to the integer exp', await sign(headerText, num('exp', `${baseClaims.exp}.0000000000001`)), 'AUTHORIZATION_INVALID', 'payload json', 'Number() rounds it to an integer that the schema would accept; Number.isSafeInteger after parsing cannot detect it.');
  add('RS-04', 'exact integer value written with a fraction (exp.0)', await sign(headerText, num('exp', `${baseClaims.exp}.0`)), 'AUTHORIZATION_INVALID', 'payload json', 'Authorization integers use the plain integer form only.');
  add('RS-04', 'exact integer value written with an exponent', await sign(headerText, num('iat', `${baseClaims.iat / 10}e1`)), 'AUTHORIZATION_INVALID', 'payload json', 'Exponent form is not a plain integer.');
  add('RS-04', 'unsafe integer in iat', await sign(headerText, num('iat', '9007199254740993')), 'AUTHORIZATION_INVALID', 'payload json', 'Above 2^53 - 1: not exactly representable.');

  // RS-05: nesting depth and size boundaries.
  const nested = (depth) => claimsText.replace('{', `{"nest":${'['.repeat(depth - 1)}${']'.repeat(depth - 1)},`);
  add('RS-05', 'container depth 64 (limit): parser accepts, closed schema rejects', await sign(headerText, nested(64)), 'AUTHORIZATION_INVALID', 'claims schema', 'Top-level object = depth 1; 63 nested arrays reach depth 64.');
  add('RS-05', 'container depth 65 (limit + 1)', await sign(headerText, nested(65)), 'AUTHORIZATION_INVALID', 'payload json', 'Rejected by the parser before the schema.');
  // One insignificant space in the header shifts the segment lengths so that an
  // exactly 8192-character token exists (a Base64url segment is never 1 mod 4).
  const spacedHeader = headerText.replace(',"typ"', ', "typ"');
  const padded = async (target) => {
    for (let n = 0; n < 8192; n++) {
      const jws = await sign(spacedHeader, claimsText.replace('{', `{"pad":"${'a'.repeat(n)}",`));
      if (jws.length === target) return jws;
      if (jws.length > target) break;
    }
    throw new Error(`cannot build a token of exactly ${target} characters`);
  };
  const atLimit = await padded(8192);
  add('RS-05', 'compact JWS of exactly 8192 characters', atLimit, 'AUTHORIZATION_INVALID', 'claims schema', 'Within every size bound (decoded payload below 6144 bytes); rejected only by the closed claims schema (extra member).');
  add('RS-05', 'compact JWS of 8193 characters', `${atLimit.slice(0, -1)}AA`, 'AUTHORIZATION_INVALID', 'compact form', 'Above the CompactJws limit; rejected before any decoding.');

  return {
    description:
      'Synthetic ES256 vectors for the strict authorization parsing profile (RS-01..RS-05) and for replay identity under ECDSA malleability (RS-08). Signatures are valid over the exact signing input of each case, so every rejection comes from encoding, parsing, schema or size checks, never from the signature. expect_detail names the reference verifier step. The P0 vectors (authorization-jws.vectors.json) are unchanged. Private keys were ephemeral and discarded; regenerating changes keys and signatures but not the cases.',
    profile: {
      base64url: 'canonical unpadded Base64url for all three segments; decode/re-encode equality',
      compact_max_chars: 8192,
      decoded_segment_max_bytes: 6144,
      max_container_depth: 64,
      depth_convention: 'top-level array or object = 1; each directly nested container adds 1; scalars add 0',
      numbers: 'finite; header and claims integers use the plain integer form -?(0|[1-9][0-9]*) with a safe-integer value',
      unicode: 'well-formed UTF-8, no BOM, no unpaired or misordered surrogate escapes',
    },
    trust: {
      issuer: baseClaims.iss,
      instance_id: baseClaims.instance_id,
      jwks: { keys: [publicJwk] },
      max_ttl_seconds: 600,
      clock_skew_seconds: 30,
    },
    sender_origin: baseClaims.origin,
    command: {
      attemptId: baseClaims.attempt_id,
      signedAttributesDigestB64: baseClaims.signed_attributes_digest_b64,
      digestAlgorithm: baseClaims.digest_algorithm,
      signatureAlgorithm: baseClaims.signature_algorithm,
      certificateSha256: baseClaims.certificate_sha256,
    },
    cases,
  };
}

const write = (name, data) => writeFileSync(out(name), `${JSON.stringify(data, null, 2)}\n`);
const SETS = {
  authorization: async () => write('authorization-jws.vectors.json', await authorizationVectors()),
  rsa: async () => write('rsa-signhash.vector.json', rsaSignHashVector()),
  jcs: async () => write('jcs.vectors.json', jcsVectors()),
  strict: async () => write('authorization-jws-strict.vectors.json', await strictAuthorizationVectors()),
};
const selected = process.argv.slice(2).filter((a) => a !== '--'); // pnpm run passes a literal --
for (const name of selected) if (!SETS[name]) throw new Error(`unknown set ${name}; expected one of ${Object.keys(SETS).join(', ')}`);
for (const name of selected.length ? selected : Object.keys(SETS)) await SETS[name]();
console.log(`crypto fixtures written to fixtures/v1/crypto: ${(selected.length ? selected : Object.keys(SETS)).join(', ')}`);
