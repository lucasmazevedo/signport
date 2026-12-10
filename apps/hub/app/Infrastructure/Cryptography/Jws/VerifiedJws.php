<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Domain\LocalAuthorization\DTOs\AuthorizationClaims;

/**
 * A token whose form, signature and claims schema were accepted. This is not an authorization decision: trust of
 * the issuer, time, persisted state and echo checks belong to consumption (plan §12.1).
 */
final readonly class VerifiedJws
{
    public function __construct(
        public string $kid,
        public string $payload,
        public AuthorizationClaims $claims,
    ) {}

    /** SHA-256 over the exact decoded payload bytes, never over the encoded segment (RS-08). */
    public function claimsSha256(): string
    {
        return hash('sha256', $this->payload);
    }
}
