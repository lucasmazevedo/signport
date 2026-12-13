// SPDX-License-Identifier: Apache-2.0
// Executable specification of the native-host authorization checks
// (claims.schema.json description, SPEC §§8.5, 27.2, DESK-08). Test-only
// reference: it is NOT the Desktop implementation and NOT a library to ship.
// It performs no online consumption; that step belongs to the Hub (P1.5).
import { createHash, createPublicKey, verify } from 'node:crypto';
import canonicalize from 'canonicalize';
import { validatorFor } from './schemas.mjs';
import { decodeUtf8Strict, parseStrictJson } from './strict-json.mjs';

const S = 'https://signport.invalid/schemas/v1/';
const fail = (code, detail) => ({ ok: false, code, detail });

// Authorization parsing limits (RS-05). The compact JWS is bounded by the
// CompactJws schema (8192 characters) before anything is decoded; a decoded
// header or payload is therefore at most 6144 bytes, and that bound is checked
// again explicitly before JSON parsing. Container depth convention: strict-json.mjs.
export const AUTHORIZATION_LIMITS = Object.freeze({ compactMaxChars: 8192, decodedSegmentMaxBytes: 6144, maxDepth: 64 });

const BASE64URL = /^[A-Za-z0-9_-]+$/;

/**
 * Canonical unpadded Base64url (RFC 7515 §2, RFC 4648 §5; RS-01): alphabet
 * A-Z a-z 0-9 - _ only, no padding or whitespace, a possible length
 * (length mod 4 != 1), and zero unused bits, verified as decode/re-encode
 * equality. Returns the bytes, or null when the segment is not canonical.
 */
export function decodeBase64UrlStrict(segment) {
  if (typeof segment !== 'string' || !BASE64URL.test(segment) || segment.length % 4 === 1) return null;
  const bytes = Buffer.from(segment, 'base64url');
  return bytes.toString('base64url') === segment ? bytes : null;
}

const parseSegment = (bytes) =>
  parseStrictJson(decodeUtf8Strict(bytes), {
    maxBytes: AUTHORIZATION_LIMITS.decodedSegmentMaxBytes,
    maxDepth: AUTHORIZATION_LIMITS.maxDepth,
    integerProfile: true,
  });

export function consentManifestHash(consent) {
  return createHash('sha256').update(canonicalize(consent), 'utf8').digest('hex');
}

/**
 * Replay identity of an authenticated authorization (RS-08). The compact JWS
 * bytes and the signature bytes are NOT the identity: ECDSA admits other valid
 * signatures for the same signing input. The authorization is identified by its
 * authenticated `jti`; `claims_sha256` is SHA-256 over the exact decoded payload
 * bytes (never over the Base64url segment), and the Hub compares both with the
 * persisted authorization.
 */
export function authorizationIdentity(claims, payloadBytes) {
  return { jti: claims.jti, claims_sha256: createHash('sha256').update(payloadBytes).digest('hex') };
}

/**
 * ES256 trusted-key profile (RFC 7518 §3.4, §6.2.1; jwks.schema.json EcPublicJwk).
 * The complete trust entry, as provisioned, is validated against the closed
 * EcPublicJwk schema (kty EC, crv P-256, use sig, alg ES256, a profile kid and no
 * private or unknown member such as 'd'); nothing is discarded before that check.
 * Each coordinate must then be canonical unpadded Base64url of exactly 32 bytes,
 * and the constructed key must be an EC public key on P-256 (OpenSSL name
 * prime256v1); key construction rejects points that are not on the curve.
 * Returns the KeyObject, or null when the entry is not a usable ES256 key.
 */
export function trustedEs256Key(jwk) {
  if (!validatorFor(`${S}authorization/jwks.schema.json#/$defs/EcPublicJwk`)(jwk)) return null;
  const x = decodeBase64UrlStrict(jwk.x);
  const y = decodeBase64UrlStrict(jwk.y);
  if (!x || !y || x.length !== 32 || y.length !== 32) return null;
  let key;
  try {
    key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' });
  } catch {
    return null;
  }
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
  return key;
}

/**
 * @param {string} jws compact JWS from the signHash payload
 * @param {object} ctx { trust: {issuer, instance_id, jwks, max_ttl_seconds, clock_skew_seconds}, now, command }; command is the signHash payload, whose origin is the page origin the extension asserts
 */
export async function verifyLocalAuthorization(jws, ctx) {
  if (!validatorFor(`${S}common.schema.json#/$defs/CompactJws`)(jws)) return fail('AUTHORIZATION_INVALID', 'compact form');

  // Every segment must be canonical Base64url before anything is decoded or verified (RS-01).
  const segments = jws.split('.');
  const [headerBytes, payloadBytes, signature] = segments.map(decodeBase64UrlStrict);
  if (!headerBytes || !payloadBytes || !signature) return fail('AUTHORIZATION_INVALID', 'base64url');

  let header;
  try {
    // Strict UTF-8 (no BOM stripping) and strict JSON: duplicate members rejected
    // after unescaping, well-formed Unicode, finite plain integers, bounded size and depth.
    header = parseSegment(headerBytes);
  } catch {
    return fail('AUTHORIZATION_INVALID', 'header decode');
  }
  if (!validatorFor(`${S}authorization/jws-header.schema.json`)(header)) return fail('AUTHORIZATION_INVALID', 'header schema');

  // ES256 JWS signatures are exactly 64 bytes R||S (RFC 7518 §3.4), never DER.
  if (signature.length !== 64) return fail('AUTHORIZATION_INVALID', 'signature encoding');

  // Only locally trusted keys; never keys or URLs from the message. The kid must
  // resolve to exactly one entry of the local trust store.
  const matches = ctx.trust.jwks.keys.filter((k) => k.kid === header.kid);
  if (matches.length === 0) return fail('INSTANCE_UNTRUSTED', 'unknown kid');
  if (matches.length !== 1) return fail('INSTANCE_UNTRUSTED', 'ambiguous kid');

  // The resolved trusted key must itself satisfy the ES256 key profile before it
  // is used. The algorithm is fixed by the profile, so a trust entry with another
  // key type or curve (for example secp256k1, which also takes 64-byte R||S
  // signatures over SHA-256) is never usable, whatever the header says.
  const key = trustedEs256Key(matches[0]);
  if (!key) return fail('INSTANCE_UNTRUSTED', 'trusted key profile');

  // The signature is verified over the exact received signing input: the first
  // two segments as transmitted, never re-encoded or reconstructed.
  const signingInput = Buffer.from(`${segments[0]}.${segments[1]}`, 'ascii');
  let verified = false;
  try {
    verified = verify('sha256', signingInput, { key, dsaEncoding: 'ieee-p1363' }, signature);
  } catch {
    verified = false;
  }
  if (!verified) return fail('AUTHORIZATION_INVALID', 'signature');

  let claims;
  try {
    claims = parseSegment(payloadBytes);
  } catch {
    return fail('AUTHORIZATION_INVALID', 'payload json');
  }
  if (!validatorFor(`${S}authorization/claims.schema.json`)(claims)) return fail('AUTHORIZATION_INVALID', 'claims schema');

  if (claims.iss !== ctx.trust.issuer || claims.instance_id !== ctx.trust.instance_id)
    return fail('INSTANCE_UNTRUSTED', 'issuer/instance');

  const skew = ctx.trust.clock_skew_seconds;
  if (claims.exp - claims.iat > ctx.trust.max_ttl_seconds || claims.nbf > claims.exp || claims.iat > claims.exp)
    return fail('AUTHORIZATION_INVALID', 'lifetime');
  if (ctx.now + skew < claims.nbf || ctx.now - skew >= claims.exp) return fail('AUTHORIZATION_EXPIRED', 'time window');

  if (claims.origin !== ctx.command.origin) return fail('ORIGIN_DENIED', 'origin');

  const c = ctx.command;
  const bound =
    c.attemptId === claims.attempt_id &&
    c.signedAttributesDigestB64 === claims.signed_attributes_digest_b64 &&
    c.digestAlgorithm === claims.digest_algorithm &&
    c.signatureAlgorithm === claims.signature_algorithm &&
    c.certificateSha256 === claims.certificate_sha256;
  if (!bound) return fail('AUTHORIZATION_INVALID', 'command binding');

  const m = claims.consent;
  const consistent =
    m.instance.instance_id === claims.instance_id &&
    m.instance.origin === claims.origin &&
    m.document.document_sha256 === claims.document.document_sha256 &&
    m.certificate.certificate_sha256 === claims.certificate_sha256 &&
    m.purpose === claims.purpose;
  if (!consistent) return fail('AUTHORIZATION_INVALID', 'consent consistency');
  if (consentManifestHash(m) !== claims.consent_manifest_sha256) return fail('AUTHORIZATION_INVALID', 'consent hash');

  // Only now may the host display claims.consent (exactly the signed data), then
  // consume online at the Hub, and only after a confirmed consumption call SignHash.
  return {
    ok: true,
    claims,
    identity: authorizationIdentity(claims, payloadBytes),
    next: ['display_consent', 'consume_online', 'sign_hash'],
  };
}
