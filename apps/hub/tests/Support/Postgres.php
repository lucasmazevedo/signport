<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use PDO;
use PDOException;

/** Raw connections for SQLSTATE and privilege confirmations (plan §12.3, §13.2). */
final class Postgres
{
    public static function connect(?string $user = null, ?string $password = null): PDO
    {
        $dsn = sprintf('pgsql:host=%s;port=%s;dbname=%s', getenv('DB_HOST') ?: '127.0.0.1', getenv('DB_PORT') ?: '5432', getenv('DB_DATABASE') ?: 'signport_hub');

        return new PDO($dsn, $user ?? (getenv('DB_USERNAME') ?: 'signport_hub'), $password ?? (getenv('DB_PASSWORD') ?: ''), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    }

    /** SQLSTATE raised by the statement, or null when it succeeds. */
    public static function sqlState(PDO $connection, string $sql): ?string
    {
        try {
            $connection->query($sql);
        } catch (PDOException $e) {
            return (string) $e->getCode();
        }

        return null;
    }
}
