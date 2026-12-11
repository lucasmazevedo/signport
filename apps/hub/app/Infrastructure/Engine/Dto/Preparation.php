<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/** A validated Preparation response (engine/api.schema.json). Built only from a body that passed the schema. */
final readonly class Preparation
{
    public function __construct(
        public string $preparationId,
        public string $status,
        public string $documentVersionId,
        public string $documentSha256,
        public string $byteRangeDigestBase64,
        public string $signedAttributesDigestBase64,
        public string $digestAlgorithm,
        public string $signatureAlgorithm,
        public string $certificateSha256,
        public string $policy,
        public string $createdAt,
        public string $expiresAt,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        return new self(
            Fields::string($body, 'preparation_id'),
            Fields::string($body, 'status'),
            Fields::string($body, 'document_version_id'),
            Fields::string($body, 'document_sha256'),
            Fields::string($body, 'byte_range_digest_b64'),
            Fields::string($body, 'signed_attributes_digest_b64'),
            Fields::string($body, 'digest_algorithm'),
            Fields::string($body, 'signature_algorithm'),
            Fields::string($body, 'certificate_sha256'),
            Fields::string($body, 'policy'),
            Fields::string($body, 'created_at'),
            Fields::string($body, 'expires_at'),
        );
    }
}
