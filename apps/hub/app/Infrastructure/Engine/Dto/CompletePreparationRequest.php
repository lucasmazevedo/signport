<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use LogicException;
use SensitiveParameter;

/**
 * The body of POST /v1/pdf/preparations/{id}/complete (CompletePreparationRequest). The Engine is idempotent for the
 * same preparation, attempt and signature, so a caller that must repeat it sends these exact bytes. The raw signature is
 * never shown by dumps and the object is never serialized.
 */
final readonly class CompletePreparationRequest
{
    public function __construct(
        public string $attemptId,
        #[SensitiveParameter] private string $signatureBase64,
        public string $signatureAlgorithm,
        public string $certificateSha256,
    ) {}

    public function canonicalJson(): string
    {
        return Jcs::canonicalize(JsonObject::fromMap([
            'attempt_id' => $this->attemptId,
            'signature_b64' => $this->signatureBase64,
            'signature_algorithm' => $this->signatureAlgorithm,
            'certificate_sha256' => $this->certificateSha256,
        ]));
    }

    public function __serialize(): never
    {
        throw new LogicException('a raw signature is never serialized');
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['attempt_id' => $this->attemptId, 'certificate_sha256' => $this->certificateSha256];
    }
}
