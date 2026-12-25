<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/**
 * What one Engine call of a finalization must know beyond its own arguments: how long it may take, and the expectations
 * that were asked of a validation. Without it nothing is sent. The budget never outlives the finalization window or the
 * worker's lease, so a slow answer cannot let a second worker send the same step while the first one still waits.
 */
final readonly class EngineCallContext
{
    public const int LEASE_MARGIN_SECONDS = 10;

    public function __construct(
        public float $windowSeconds,
        public float $leaseSeconds,
        public ?string $expectedPolicy = null,
        public ?string $expectedCertificateSha256 = null,
    ) {}

    public function budgetSeconds(): float
    {
        return max(0.0, min($this->windowSeconds, $this->leaseSeconds - self::LEASE_MARGIN_SECONDS));
    }
}
