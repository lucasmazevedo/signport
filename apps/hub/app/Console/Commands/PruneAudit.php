<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\AuditRetention;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;

final class PruneAudit extends OperatorCommand
{
    protected $signature = 'signport:audit:prune {--days= : rows older than this many days, at least 90}';

    protected $description = 'Delete audit rows older than the retention cutoff, as the retention role';

    protected function perform(): int
    {
        $days = $this->option('days') ?? config('signport.audit_retention_days');
        if (! is_numeric($days) || (int) $days < AuditRetention::MINIMUM_DAYS) {
            $this->error('audit rows are kept at least '.AuditRetention::MINIMUM_DAYS.' days');

            return self::INVALID;
        }
        if (! is_string(config('database.connections.audit_retention.username'))) {
            $this->error('DB_AUDIT_RETENTION_USERNAME is not set');

            return self::FAILURE;
        }
        $connection = DB::connection('audit_retention');
        /** @var Connection $connection */
        $this->info((new AuditRetention($connection))->prune((int) $days).' audit row(s) removed');

        return self::SUCCESS;
    }
}
