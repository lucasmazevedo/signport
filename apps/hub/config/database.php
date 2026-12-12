<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

$pgsql = [
    'driver' => 'pgsql',
    'host' => env('DB_HOST', '127.0.0.1'),
    'port' => env('DB_PORT', '5432'),
    'database' => env('DB_DATABASE', 'signport_hub'),
    'username' => env('DB_USERNAME', 'signport_hub'),
    'password' => env('DB_PASSWORD', ''),
    'charset' => 'utf8',
    'prefix' => '',
    'search_path' => 'public',
    'sslmode' => env('DB_SSLMODE', 'prefer'),
    'options' => [PDO::ATTR_PERSISTENT => false, PDO::ATTR_TIMEOUT => 2],
];

return [
    'default' => 'pgsql',
    'connections' => [
        'pgsql' => $pgsql,
        'recovery' => [
            ...$pgsql,
            'host' => env('DB_RECOVERY_SOCKET'),
            'username' => env('DB_RECOVERY_OWNER'),
            'password' => env('DB_RECOVERY_PASSWORD', ''),
        ],
        // Used only by signport:audit:prune; the role is provisioned by the operator (README).
        'audit_retention' => [
            ...$pgsql,
            'username' => env('DB_AUDIT_RETENTION_USERNAME'),
            'password' => env('DB_AUDIT_RETENTION_PASSWORD', ''),
        ],
    ],
    'migrations' => ['table' => 'migrations', 'update_date_on_publish' => true],
];
