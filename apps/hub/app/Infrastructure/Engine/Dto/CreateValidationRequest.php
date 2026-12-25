<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;

/** The body of POST /v1/pdf/validations (CreateValidationRequest). Absent expectations are omitted, never null. */
final readonly class CreateValidationRequest
{
    public function __construct(
        public string $artifactRef,
        public string $expectedSha256,
        public ?string $expectedPolicy = null,
        public ?string $expectedCertificateSha256 = null,
    ) {}

    public function canonicalJson(): string
    {
        return Jcs::canonicalize(JsonObject::fromMap(array_filter([
            'artifact_ref' => $this->artifactRef,
            'expected_sha256' => $this->expectedSha256,
            'expected_policy' => $this->expectedPolicy,
            'expected_certificate_sha256' => $this->expectedCertificateSha256,
        ], static fn (?string $value): bool => $value !== null)));
    }
}
