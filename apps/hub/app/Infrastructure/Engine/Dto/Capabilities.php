<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

final readonly class Capabilities
{
    /**
     * @param  list<string>  $digestAlgorithms
     * @param  list<string>  $signatureAlgorithms
     * @param  list<string>  $policies
     */
    public function __construct(
        public string $engineVersion,
        public array $digestAlgorithms,
        public array $signatureAlgorithms,
        public array $policies,
        public int $maxPdfBytes,
        public int $preparationTtlSeconds,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $limits = Fields::object($body, 'limits');

        return new self(
            Fields::string($body, 'engine_version'),
            Fields::strings($body, 'digest_algorithms'),
            Fields::strings($body, 'signature_algorithms'),
            Fields::strings($body, 'policies'),
            Fields::int($limits, 'max_pdf_bytes'),
            Fields::int($limits, 'preparation_ttl_seconds'),
        );
    }
}
