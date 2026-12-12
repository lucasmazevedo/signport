<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\DomainRefused;
use App\Domain\Reconciliation\Reconciler;
use App\Infrastructure\Cryptography\Sealing\Uuid;
use PDOException;

final class Reconcile extends OperatorCommand
{
    protected $signature = 'signport:reconcile {--close= : close one attempt that is in reconciliation_required, as failed}';

    protected $description = 'Reconcile interrupted Engine work, expiry and integrity holds (run every minute)';

    protected function perform(): int
    {
        $close = $this->option('close');
        try {
            $reconciler = app(Reconciler::class);
            if ($close !== null) {
                if (! is_string($close) || ! Uuid::isCanonical($close)) {
                    $this->error('--close takes an attempt id');

                    return self::FAILURE;
                }
                $reconciler->close($close);
                $this->info('closed');

                return self::SUCCESS;
            }
            $report = $reconciler->run();
        } catch (DomainRefused $refused) {
            $this->error($refused->getMessage());

            return self::FAILURE;
        } catch (PDOException) {
            $this->error('the database step failed; run the command again once the database is available');

            return self::FAILURE;
        }
        foreach ($report as $name => $count) {
            $this->line("$name: $count");
        }

        return $report['failed'] === 0 ? self::SUCCESS : self::FAILURE;
    }
}
