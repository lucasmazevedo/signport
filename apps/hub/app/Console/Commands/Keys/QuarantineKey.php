<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class QuarantineKey extends OperatorCommand
{
    protected $signature = 'signport:keys:quarantine {kid} {--force : do not ask}';

    protected $description = 'Discard a key file that the database does not know, permanently';

    protected function perform(): int
    {
        $kid = $this->argument('kid');
        if (! $this->confirmed("Discard $kid permanently?", $this->option('force'))) {
            $this->error('not confirmed');

            return self::FAILURE;
        }
        app(KeyAdministration::class)->quarantine($kid);
        $this->info('quarantined '.$kid);

        return self::SUCCESS;
    }
}
