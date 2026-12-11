<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Database;

use Closure;
use Illuminate\Database\Connection;

/** Database lock order helpers (plan §12.3). F0 is taken before any of these; L0 is always the first inside. */
final class Locks
{
    /** The single L0 advisory key: "SIGNPORT" as a 64-bit integer. */
    public const int L0 = 0x5349474E504F5254;

    /**
     * One transaction of a key command or recovery step, holding L0 exclusively. Waits are bounded by the server.
     *
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    public static function exclusive(Connection $database, Closure $work): mixed
    {
        return $database->transaction(function () use ($database, $work): mixed {
            $database->unprepared("SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = '35s'; SET LOCAL transaction_timeout = '60s'");
            $database->select('SELECT pg_advisory_xact_lock(?)', [self::L0]);

            return $work();
        });
    }
}
