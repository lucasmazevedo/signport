<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;

/**
 * The body of POST /v1/pdf/preparations (engine/api.schema.json CreatePreparationRequest). Its canonical (RFC 8785)
 * serialization is what is sent and what request_body_sha256 covers, so a retry under the same Engine idempotency key
 * is byte for byte the same request. The certificate material is passed through as the Base64 text the Engine
 * expects; the Hub does not parse it.
 */
final readonly class CreatePreparationRequest
{
    /** @param  list<string>  $chainDerBase64 */
    public function __construct(
        public string $documentVersionId,
        public string $storageRef,
        public string $documentSha256,
        public string $certificateDerBase64,
        public array $chainDerBase64,
        public string $policy,
        public string $digestAlgorithm,
        public string $signatureAlgorithm,
        public string $expiresAt,
    ) {}

    public function toJsonObject(): JsonObject
    {
        return JsonObject::fromMap([
            'document_version_id' => $this->documentVersionId,
            'storage_ref' => $this->storageRef,
            'document_sha256' => $this->documentSha256,
            'certificate_der_b64' => $this->certificateDerBase64,
            'chain_der_b64' => $this->chainDerBase64,
            'policy' => $this->policy,
            'digest_algorithm' => $this->digestAlgorithm,
            'signature_algorithm' => $this->signatureAlgorithm,
            'expires_at' => $this->expiresAt,
        ]);
    }

    public function canonicalJson(): string
    {
        return Jcs::canonicalize($this->toJsonObject());
    }

    public function bodySha256(): string
    {
        return hash('sha256', $this->canonicalJson());
    }

    public function __debugInfo(): array
    {
        return ['document_version_id' => $this->documentVersionId, 'body_sha256' => $this->bodySha256()];
    }
}
