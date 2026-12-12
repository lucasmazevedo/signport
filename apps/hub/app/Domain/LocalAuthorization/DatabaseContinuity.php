<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use PDOException;

/**
 * Which database history a connection is talking to (plan §12.2): the installation, its recovery, the cluster, its
 * live timeline and the server. Read inside the transaction of that connection. A standby cannot answer.
 */
final readonly class DatabaseContinuity
{
    private function __construct(private string $value, public int $restoreEpoch, public string $recoveryId) {}

    public static function of(Connection $database): self
    {
        $found = $database->selectOne(
            "SELECT i.instance_id::text AS instance_id, coalesce(i.recovery_id::text, '') AS recovery_id, i.restore_epoch, "
            .'(SELECT system_identifier::text FROM pg_control_system()) AS cluster, '
            .'left(pg_walfile_name(pg_current_wal_lsn()), 8) AS timeline, '
            ."coalesce(host(inet_server_addr()), '') AS address, coalesce(inet_server_port(), 0) AS port "
            .'FROM installation i WHERE NOT pg_is_in_recovery()',
        );
        // A database that cannot say which history it is, a standby included, is an unavailable database.
        $row = Row::of($found ?? throw new PDOException('the database continuity cannot be read'));

        return new self(implode('|', [
            $row->string('instance_id'), $row->string('recovery_id'), $row->int('restore_epoch'), $row->string('cluster'),
            $row->string('timeline'), $row->string('address'), $row->int('port'),
        ]), $row->int('restore_epoch'), $row->string('recovery_id'));
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }
}
