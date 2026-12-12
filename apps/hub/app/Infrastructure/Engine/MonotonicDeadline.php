<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use Closure;

/**
 * One operation-wide deadline on a monotonic clock (A0S-REV-04 conditions 12–17, D-A09). It is created once for an
 * operation and consulted before every send; a later transport attempt never resets it. The wall clock plays no part, so
 * a civil-clock change can neither extend nor shorten it. hrtime() is monotonic on every supported platform.
 */
final class MonotonicDeadline
{
    private readonly int $endNanoseconds;

    /** @param  Closure(): int|null  $nanoseconds  a monotonic counter in nanoseconds; tests inject a fake one */
    public function __construct(float $budgetSeconds, private readonly ?Closure $nanoseconds = null)
    {
        $this->endNanoseconds = $this->now() + (int) max(0.0, $budgetSeconds * 1_000_000_000);
    }

    public function remaining(): float
    {
        return max(0.0, ($this->endNanoseconds - $this->now()) / 1_000_000_000);
    }

    /** @phpstan-impure the clock moves */
    public function expired(): bool
    {
        return $this->remaining() <= 0.0;
    }

    private function now(): int
    {
        return $this->nanoseconds === null ? hrtime(true) : ($this->nanoseconds)();
    }
}
