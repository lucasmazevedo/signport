<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Domain\LocalAuthorization\DTOs\SelectionClaims;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Json\JsonObject;
use Closure;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * The typed entry point of a selection authorization (ADR-0022), apart from the signing one: it accepts only the
 * selection `typ`, checked before any claim is read, and only the closed selection claims. The strict parsing and the
 * ES256 check are those of the signing verifier. It reads no clock: see VerifiedSelectionJws::activeAt().
 */
final readonly class SelectionJwsVerifier
{
    public const int MAX_LIFETIME_SECONDS = 180;

    public function __construct(private SchemaValidator $schemas) {}

    /**
     * @param  Closure(string): ?Es256PublicKey  $trustedKey  resolves a kid in the locally trusted keys only
     *
     * @throws JwsRejected
     */
    public function verify(#[SensitiveParameter] string $compact, Closure $trustedKey): VerifiedSelectionJws
    {
        if (strlen($compact) < 16 || strlen($compact) > JwsVerifier::MAX_COMPACT_LENGTH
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

        $headerValue = JwsVerifier::parse($header, JwsRejection::HeaderDecode);
        if (! $headerValue instanceof JsonObject || ! $this->schemas->accepts('authorization/selection-jws-header.schema.json', $headerValue)) {
            throw new JwsRejected(JwsRejection::HeaderSchema);
        }
        $kid = $headerValue->get('kid');
        if (! is_string($kid)) {
            throw new JwsRejected(JwsRejection::HeaderSchema);
        }

        if (strlen($signature) !== 64) {
            throw new JwsRejected(JwsRejection::SignatureEncoding);
        }

        $key = $trustedKey($kid);
        if ($key === null || $key->kid !== $kid) {
            throw new JwsRejected(JwsRejection::UnknownKey);
        }

        if (! JwsVerifier::signatureValid($signature, $segments[1].'.'.$segments[2], $key)) {
            throw new JwsRejected(JwsRejection::Signature);
        }

        $claims = JwsVerifier::parse($payload, JwsRejection::PayloadJson);
        if (! $claims instanceof JsonObject || ! $this->schemas->accepts('authorization/selection-claims.schema.json', $claims)) {
            throw new JwsRejected(JwsRejection::ClaimsSchema);
        }

        $decoded = $this->claims($claims);
        if ($decoded->exp <= $decoded->iat
            || $decoded->exp <= $decoded->nbf
            || $decoded->exp - $decoded->iat > self::MAX_LIFETIME_SECONDS
            || $decoded->origin !== $decoded->iss) {
            throw new JwsRejected(JwsRejection::Semantics);
        }

        return new VerifiedSelectionJws($kid, $decoded);
    }

    private function claims(JsonObject $claims): SelectionClaims
    {
        $object = static fn (string $name): JsonObject => ($value = $claims->get($name)) instanceof JsonObject
            ? $value : throw new JwsRejected(JwsRejection::ClaimsSchema);
        $text = static fn (JsonObject $from, string $name): string => is_string($value = $from->get($name))
            ? $value : throw new JwsRejected(JwsRejection::ClaimsSchema);
        $time = static fn (string $name): int => is_int($value = $claims->get($name))
            ? $value : throw new JwsRejected(JwsRejection::ClaimsSchema);
        $list = static function (JsonObject $from, string $name): array {
            $value = $from->get($name);
            if (! is_array($value)) {
                throw new JwsRejected(JwsRejection::ClaimsSchema);
            }

            return array_values(array_map(static fn (mixed $item): string => is_string($item)
                ? $item : throw new JwsRejected(JwsRejection::ClaimsSchema), $value));
        };
        $document = $object('document');
        $policy = $object('key_policy');
        $consent = $object('consent');

        return new SelectionClaims(
            iss: $text($claims, 'iss'),
            aud: $text($claims, 'aud'),
            iat: $time('iat'),
            nbf: $time('nbf'),
            exp: $time('exp'),
            jti: $text($claims, 'jti'),
            instanceId: $text($claims, 'instance_id'),
            transactionId: $text($claims, 'transaction_id'),
            documentId: $text($document, 'document_id'),
            documentVersionId: $text($document, 'version_id'),
            origin: $text($claims, 'origin'),
            purpose: $text($claims, 'purpose'),
            disclosure: $text($claims, 'disclosure'),
            digestAlgorithms: $list($policy, 'digest_algorithms'),
            signatureAlgorithms: $list($policy, 'signature_algorithms'),
            documentTitle: $text($consent, 'document_title'),
            locale: $text($consent, 'locale'),
        );
    }
}
