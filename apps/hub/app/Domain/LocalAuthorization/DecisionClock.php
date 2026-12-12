<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * The worker's high-water mark of decision instants (plan §9.3), in memory only. It detects gross clock
 * regressions; the database host clock stays trusted. Read once from what was already issued and consumed.
 */
final class DecisionClock
{
    private ?int $newest = null;

    public function __construct(private readonly Connection $database) {}

    /** @param int $instant microseconds since the epoch, on the database clock */
    public function regressed(int $instant): bool
    {
        return $instant < $this->newest();
    }

    /** Never reads: it runs after a commit, and the first read will include what that commit stored. */
    public function advance(int $instant): void
    {
        if ($this->newest !== null) {
            $this->newest = max($instant, $this->newest);
        }
    }

    private function newest(): int
    {
        return $this->newest ??= Row::of($this->database->selectOne(
            'SELECT coalesce((extract(epoch FROM greatest(max(issued_at), max(consumed_at))) * 1000000)::bigint, 0) AS newest FROM local_authorizations',
        ))->int('newest');
    }
}
