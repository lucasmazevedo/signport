<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Jws;

use App\Domain\LocalAuthorization\DTOs\SelectionClaims;

/**
 * A selection token whose type, signature, claims schema and claim rules were accepted. It is not a receipt and it
 * authorizes nothing by itself: trust of the instance, persisted state and single acceptance are not decided here.
 */
final readonly class VerifiedSelectionJws
{
    /** Skew of the signing profile, granted to `nbf` only (ADR-0022). */
    public const int SKEW_SECONDS = 30;

    public function __construct(
        public string $kid,
        public SelectionClaims $claims,
    ) {}

    /** Whether a window may be open at `$now`: strict on `exp`. Not the deadline of a receipt at the Hub. */
    public function activeAt(int $now): bool
    {
        return $now >= $this->claims->nbf - self::SKEW_SECONDS && $now < $this->claims->exp;
    }
}
