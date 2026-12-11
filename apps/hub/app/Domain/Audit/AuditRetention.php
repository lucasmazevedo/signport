<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Audit;

use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use InvalidArgumentException;

/**
 * The one way rows leave the audit log (plan §18.2): the dedicated retention role deletes rows older than the
 * cutoff, and the run is itself audited in the same transaction. The database refuses any other role and any row
 * younger than 90 days, whatever this class asks.
 */
final readonly class AuditRetention
{
    public const int MINIMUM_DAYS = 90;

    /** @param Connection $database a connection whose user is the retention role */
    public function __construct(private Connection $database) {}

    /** @return int rows removed */
    public function prune(int $days): int
    {
        if ($days < self::MINIMUM_DAYS) {
            throw new InvalidArgumentException('audit rows are kept at least '.self::MINIMUM_DAYS.' days');
        }

        return $this->database->transaction(function () use ($days): int {
            $cutoff = Row::of($this->database->selectOne(
                'SELECT to_char((clock_timestamp() - make_interval(days => ?)) AT TIME ZONE \'UTC\', \'YYYY-MM-DD"T"HH24:MI:SS"Z"\') AS cutoff',
                [$days],
            ))->string('cutoff');
            $removed = $this->database->delete('DELETE FROM audit_events WHERE occurred_at < ?', [$cutoff]);
            (new AuditRecorder($this->database))->record(
                AuditEvent::AuditRetentionRun,
                ActorType::Operator,
                details: ['count' => $removed, 'cutoff' => $cutoff],
            );

            return $removed;
        });
    }
}
