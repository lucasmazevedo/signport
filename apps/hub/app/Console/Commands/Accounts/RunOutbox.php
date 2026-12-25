<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Accounts;

use App\Domain\Finalization\Finalizer;
use App\Domain\PublicApi\Entitlements;
use App\Infrastructure\Outbox\OutboxWorker;
use Illuminate\Console\Command;

/** Delivers due outbox events. `--once` for one pass (scheduler, tests); otherwise polls until stopped. */
final class RunOutbox extends Command
{
    protected $signature = 'signport:outbox:work {--once : one pass, then exit} {--sleep=2 : seconds between passes}';

    protected $description = 'Deliver pending outbox events (e-mail), end expired requests and finalize admitted results.';

    public function handle(OutboxWorker $worker, Entitlements $entitlements, Finalizer $finalizer): int
    {
        do {
            $counts = $worker->runOnce();
            // The same periodic pass gives back the use of requests that expired unsigned.
            $entitlements->releaseExpired();
            // Admitted results are finalized by the same worker: durable, leased and repeatable.
            $finalizer->runDue();
            if ($counts['sent'] + $counts['retried'] + $counts['failed'] > 0) {
                $this->line(sprintf('sent=%d retried=%d failed=%d', $counts['sent'], $counts['retried'], $counts['failed']));
            }
            if ($this->option('once')) {
                return $counts['failed'] > 0 ? self::FAILURE : self::SUCCESS;
            }
            sleep(max(1, (int) $this->option('sleep')));
        } while (true);
    }
}
