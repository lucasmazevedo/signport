<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use Illuminate\Console\Command;

final class PurgeCompromisedSecrets extends Command
{
    protected $signature = 'signport:secrets:compromise {--force : do not ask}';

    protected $description = 'After a compromise: purge idempotency records and sealed responses and replace every secret';

    public function handle(SecretAdministration $secrets): int
    {
        if (! $this->option('force') && ! $this->confirm('This destroys every sealing key and HMAC secret. Continue?')) {
            return self::FAILURE;
        }
        $secrets->compromise();
        $this->info('purged and replaced');

        return self::SUCCESS;
    }
}
