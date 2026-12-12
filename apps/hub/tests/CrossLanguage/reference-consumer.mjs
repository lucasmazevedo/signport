// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo
// Reference consumer of one authorization with native-shaped inputs only: the command, the local trust, the consume
// response and the certificate store. It never sees the issuance response. Test-only; it is not the Desktop host.
// Order (hub-authorization.v1.yaml consume, C-04; plan §9.3, §18.1): verify, one consume request, a timely and
// matching 200, fingerprint reread, final temporal checks, then exactly one SignHash. Never a retry.

const protocol = new URL('../../../../packages/protocol/', import.meta.url);
const from = (path) => import(new URL(path, protocol));
const { verifyLocalAuthorization } = await from('tests/support/reference-host-verifier.mjs');
const { validatorFor } = await from('tests/support/schemas.mjs');
const { parseStrictJson, decodeUtf8Strict } = await from('tests/support/strict-json.mjs');

export const CONSUME_DEADLINE_MS = 10_000;
export const SIGN_AFTER_RESPONSE_MS = 5_000;

// The codes the contract declares for each definitive status, and their native mapping.
const DEFINITIVE = {
  401: { AUTHORIZATION_INVALID: 'AUTHORIZATION_INVALID' },
  409: { REPLAY: 'REPLAY', AUTHORIZATION_REVOKED: 'AUTHORIZATION_REVOKED', ATTEMPT_NOT_ACTIVE: 'AUTHORIZATION_REVOKED' },
  410: { AUTHORIZATION_EXPIRED: 'AUTHORIZATION_EXPIRED' },
  413: { PAYLOAD_TOO_LARGE: 'AUTHORIZATION_CONSUME_FAILED' },
  422: { VALIDATION_FAILED: 'AUTHORIZATION_CONSUME_FAILED' },
  429: { RATE_LIMITED: 'AUTHORIZATION_CONSUME_FAILED' },
};
const FAILED = 'AUTHORIZATION_CONSUME_FAILED';

const parse = (text) => {
  try {
    return parseStrictJson(decodeUtf8Strict(Buffer.from(text, 'utf8')), { maxBytes: 16_384, maxDepth: 8 });
  } catch {
    return null;
  }
};

/**
 * @param {object} host { jws, ctx (verifier context), send(body) -> {status, body, elapsedMs} | throws,
 *   fingerprint() -> hex, wallSeconds(), sinceResponseMs(), signHash() }
 * @returns {Promise<string>} 'signed' or the native error code
 */
export async function consumeAndSign(host) {
  const verified = await verifyLocalAuthorization(host.jws, host.ctx);
  if (!verified.ok) return verified.code;
  const { claims } = verified;

  let response;
  try {
    response = await host.send({
      authorization: host.jws,
      attempt_id: host.ctx.command.attemptId,
      certificate_sha256: host.ctx.command.certificateSha256,
      signed_attributes_digest_b64: host.ctx.command.signedAttributesDigestB64,
    });
  } catch {
    return FAILED; // transport failure or timeout: ambiguous
  }
  if (!(response.elapsedMs <= CONSUME_DEADLINE_MS)) return FAILED;
  const body = parse(response.body);
  if (body === null) return FAILED;
  if (response.status !== 200) {
    const codes = DEFINITIVE[response.status];
    const valid = codes && validatorFor('https://signport.invalid/schemas/v1/errors.schema.json#/$defs/HttpError')(body);
    return (valid && Object.hasOwn(codes, body.code) && codes[body.code]) || FAILED;
  }
  const consumed = validatorFor('https://signport.invalid/schemas/v1/authorization/api.schema.json#/$defs/ConsumeAuthorizationResponse')(body);
  if (!consumed || body.status !== 'consumed' || body.attempt_id !== claims.attempt_id || body.jti !== claims.jti) return FAILED;

  if ((await host.fingerprint()) !== claims.certificate_sha256) return FAILED;
  if (!(host.wallSeconds() < claims.exp + host.ctx.trust.clock_skew_seconds)) return FAILED;
  if (!(host.sinceResponseMs() <= SIGN_AFTER_RESPONSE_MS)) return FAILED;
  await host.signHash();
  return 'signed';
}
