<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization\DTOs;

/**
 * Claims of a verified local authorization (claims.schema.json). Built only from schema-validated values, with
 * strict types: no coercion, no rounding, no renaming. `consent` stays the exact object that was signed.
 */
final readonly class AuthorizationClaims
{
    public function __construct(
        public string $iss,
        public string $aud,
        public int $iat,
        public int $nbf,
        public int $exp,
        public string $jti,
        public string $instanceId,
        public string $tenantId,
        public string $userId,
        public string $transactionId,
        public string $attemptId,
        public string $preparationId,
        public string $origin,
        public string $documentId,
        public string $documentVersionId,
        public string $documentSha256,
        public string $certificateSha256,
        public string $signedAttributesDigestB64,
        public string $digestAlgorithm,
        public string $signatureAlgorithm,
        public string $purpose,
        public string $consentManifestSha256,
        public object $consent,
    ) {}
}
