<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/** One signature of a validation report: its decision and each dimension as `status` with an optional code. */
final readonly class SignatureReport
{
    private const array DIMENSIONS = ['integrity', 'coverage', 'chain', 'validity_period', 'revocation', 'key_usage', 'policy', 'timestamp', 'modifications'];

    /** @param  array<string, array{status: string, code: ?string}>  $checks */
    public function __construct(
        public string $fieldName,
        public string $signerCertificateSha256,
        public string $decision,
        public array $checks,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $checks = [];
        $all = Fields::object($body, 'checks');
        foreach (self::DIMENSIONS as $dimension) {
            $check = Fields::object($all, $dimension);
            $checks[$dimension] = [
                'status' => Fields::string($check, 'status'),
                'code' => $check->has('code') ? Fields::string($check, 'code') : null,
            ];
        }

        return new self(
            Fields::string($body, 'field_name'),
            Fields::string($body, 'signer_certificate_sha256'),
            Fields::string($body, 'decision'),
            $checks,
        );
    }
}
