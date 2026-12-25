<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Domain\LocalAuthorization\DTOs\AuthorizationClaims;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use Closure;
use InvalidArgumentException;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use SensitiveParameter;
use Throwable;

/**
 * Strict ES256 compact-JWS verification (SPEC §8.5, RS-01..RS-05). Only lcobucci's signer is used (D-A02): its
 * token parser, which keeps the last duplicate member, never sees the input. The signature is checked over the
 * received bytes before the payload is parsed.
 */
final readonly class JwsVerifier
{
    public const int MAX_COMPACT_LENGTH = 8192;

    public function __construct(private SchemaValidator $schemas) {}

    /**
     * @param  Closure(string): ?Es256PublicKey  $trustedKey  resolves a kid in the locally trusted keys only
     *
     * @throws JwsRejected
     */
    public function verify(#[SensitiveParameter] string $compact, Closure $trustedKey): VerifiedJws
    {
        if (strlen($compact) < 16 || strlen($compact) > self::MAX_COMPACT_LENGTH
            || preg_match('/\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\z/', $compact, $segments) !== 1) {
            throw new JwsRejected(JwsRejection::CompactForm);
        }

        try {
            $header = StrictBase64Url::decode($segments[1]);
            $payload = StrictBase64Url::decode($segments[2]);
            $signature = StrictBase64Url::decode($segments[3]);
        } catch (InvalidArgumentException) {
            throw new JwsRejected(JwsRejection::Base64Url);
        }

        $headerValue = $this->parse($header, JwsRejection::HeaderDecode);
        if (! $headerValue instanceof JsonObject || ! $this->schemas->accepts('authorization/jws-header.schema.json', $headerValue)) {
            throw new JwsRejected(JwsRejection::HeaderSchema);
        }
        $kid = $headerValue->get('kid');
        if (! is_string($kid)) {
            throw new JwsRejected(JwsRejection::HeaderSchema);
        }

        // ES256 signatures are exactly R||S (RFC 7518 §3.4), never ASN.1 DER.
        if (strlen($signature) !== 64) {
            throw new JwsRejected(JwsRejection::SignatureEncoding);
        }

        $key = $trustedKey($kid);
        if ($key === null || $key->kid !== $kid) {
            throw new JwsRejected(JwsRejection::UnknownKey);
        }

        if (! $this->signatureValid($signature, $segments[1].'.'.$segments[2], $key)) {
            throw new JwsRejected(JwsRejection::Signature);
        }

        $claims = $this->parse($payload, JwsRejection::PayloadJson);
        if (! $claims instanceof JsonObject || ! $this->schemas->accepts('authorization/claims.schema.json', $claims)) {
            throw new JwsRejected(JwsRejection::ClaimsSchema);
        }

        return new VerifiedJws($kid, $payload, $this->claims($claims));
    }

    /** @internal the strict parsing shared by the typed verifiers; it decides nothing about a token's type */
    public static function parse(#[SensitiveParameter] string $bytes, JwsRejection $onFailure): mixed
    {
        try {
            return StrictJson::decode($bytes, JsonProfile::authorization());
        } catch (StrictJsonException) {
            throw new JwsRejected($onFailure);
        }
    }

    /** @internal the ES256 R||S check shared by the typed verifiers */
    public static function signatureValid(#[SensitiveParameter] string $signature, #[SensitiveParameter] string $signingInput, Es256PublicKey $key): bool
    {
        if ($signature === '' || $signingInput === '' || $key->pem === '') {
            return false;
        }
        try {
            return (new Sha256)->verify($signature, $signingInput, InMemory::plainText($key->pem));
        } catch (Throwable) {
            return false;
        }
    }

    private function claims(JsonObject $claims): AuthorizationClaims
    {
        $document = $claims->get('document');
        $consent = $claims->get('consent');
        if (! $document instanceof JsonObject || ! $consent instanceof JsonObject) {
            throw new JwsRejected(JwsRejection::ClaimsSchema);
        }
        $text = static fn (JsonObject $from, string $name): string => is_string($value = $from->get($name))
            ? $value : throw new JwsRejected(JwsRejection::ClaimsSchema);
        $time = static fn (string $name): int => is_int($value = $claims->get($name))
            ? $value : throw new JwsRejected(JwsRejection::ClaimsSchema);

        return new AuthorizationClaims(
            iss: $text($claims, 'iss'),
            aud: $text($claims, 'aud'),
            iat: $time('iat'),
            nbf: $time('nbf'),
            exp: $time('exp'),
            jti: $text($claims, 'jti'),
            instanceId: $text($claims, 'instance_id'),
            tenantId: $text($claims, 'tenant_id'),
            userId: $text($claims, 'user_id'),
            transactionId: $text($claims, 'transaction_id'),
            attemptId: $text($claims, 'attempt_id'),
            preparationId: $text($claims, 'preparation_id'),
            origin: $text($claims, 'origin'),
            documentId: $text($document, 'document_id'),
            documentVersionId: $text($document, 'version_id'),
            documentSha256: $text($document, 'document_sha256'),
            certificateSha256: $text($claims, 'certificate_sha256'),
            signedAttributesDigestB64: $text($claims, 'signed_attributes_digest_b64'),
            digestAlgorithm: $text($claims, 'digest_algorithm'),
            signatureAlgorithm: $text($claims, 'signature_algorithm'),
            purpose: $text($claims, 'purpose'),
            consentManifestSha256: $text($claims, 'consent_manifest_sha256'),
            consent: $consent,
        );
    }
}
