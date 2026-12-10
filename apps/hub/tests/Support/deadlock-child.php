<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);
use Tests\Support\Postgres;

// Second party of the deadlock test: locks row 2, reports it, then waits for row 1. Prints the outcome.
require dirname(__DIR__, 2).'/vendor/autoload.php';

$connection = Postgres::connect();
$table = $argv[1];
$connection->exec('BEGIN');
$connection->query("SELECT 1 FROM $table WHERE id = 2 FOR UPDATE");
echo "locked\n";
echo Postgres::sqlState($connection, "SELECT 1 FROM $table WHERE id = 1 FOR UPDATE") ?? 'none';
echo "\n";
$connection->exec('ROLLBACK');
