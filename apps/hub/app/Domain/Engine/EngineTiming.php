<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use InvalidArgumentException;

/**
 * The timing relationship between a reservation and the Engine's idempotency retention (plan §15.3):
 * P (requested lifetime) <= 900 s, tau = D + 10 s (HTTP timeout of the POST), and P + tau + 300 < R, so the Engine still
 * holds the key for the whole life of the request. D and R are assumptions about the Engine that must equal its own
 * configuration; they cannot be read from it. Construction refuses an inconsistent set, which is how boot refuses it.
 */
final readonly class EngineTiming
{
    public const int MAX_LIFETIME = 900;

    public const int MIN_LIFETIME = 120;

    public const int MIN_RETENTION = 3600;

    /** Seconds before the requested expiry after which no create is sent: consent and issuance need that time. */
    public const int HORIZON_MARGIN = 60;

    public const int HTTP_MARGIN = 10;

    public const int RETENTION_MARGIN = 300;

    /** Seconds allowed for one DELETE, and so the lifetime of its dispatch claim. */
    public const int DELETE_TAU = 20;

    public function __construct(public int $lifetime, public int $operationDeadline, public int $retention)
    {
        if ($lifetime < self::MIN_LIFETIME || $lifetime > self::MAX_LIFETIME) {
            throw new InvalidArgumentException('the preparation lifetime is outside 120..900 seconds');
        }
        if ($operationDeadline < 5 || $operationDeadline > 900) {
            throw new InvalidArgumentException('the assumed Engine operation deadline is outside 5..900 seconds');
        }
        if ($retention < self::MIN_RETENTION) {
            throw new InvalidArgumentException('the assumed Engine idempotency retention is below 3600 seconds');
        }
        if ($lifetime + $this->tau() + self::RETENTION_MARGIN >= $retention) {
            throw new InvalidArgumentException('the preparation lifetime does not fit the Engine idempotency retention');
        }
    }

    public static function fromConfig(): self
    {
        return new self(
            config()->integer('signport.engine.preparation_lifetime_seconds'),
            config()->integer('signport.engine.operation_deadline_assumed_seconds'),
            config()->integer('signport.engine.idempotency_retention_assumed_seconds'),
        );
    }

    /** The Hub's HTTP timeout for the POST, and the lifetime of its dispatch claim. */
    public function tau(): int
    {
        return $this->operationDeadline + self::HTTP_MARGIN;
    }

    /** Seconds of retention left after which a create may no longer be sent, counted from T0. */
    public function retentionLimit(): int
    {
        return $this->retention - self::RETENTION_MARGIN;
    }

    /** Backoff before send number $sent + 1: 2, 4, 8, 16, 30, 30 ... seconds, with up to 20 % jitter. */
    public static function backoff(int $sent): float
    {
        $base = [2.0, 4.0, 8.0, 16.0, 30.0][min(max($sent, 1), 5) - 1];

        return $base * (1.0 + random_int(0, 200) / 1000.0);
    }
}
