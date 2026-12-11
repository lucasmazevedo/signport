<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Database;

/** Identity and key state are exchanged with the database only over loopback or verified TLS. */
final class DatabaseTransport
{
    public static function refusalReason(mixed $host, mixed $sslMode): ?string
    {
        $local = is_string($host)
            && ($host === 'localhost' || $host === '::1' || preg_match('/\A127(\.[0-9]{1,3}){3}\z/', $host) === 1 || preg_match('#\A/[^,;]*\z#', $host) === 1);

        // libpq takes these from the environment and they would override the configured host.
        $local = $local && getenv('PGHOSTADDR') === false && getenv('PGSERVICE') === false && getenv('PGSERVICEFILE') === false;

        return $local || $sslMode === 'verify-full' ? null : 'DB_SSLMODE must be verify-full for a database that is not local';
    }
}
