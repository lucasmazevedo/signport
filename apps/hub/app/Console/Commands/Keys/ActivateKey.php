<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class ActivateKey extends OperatorCommand
{
    protected $signature = 'signport:keys:activate {kid}';

    protected $description = 'Activate a pending signing key when none is active';

    protected function perform(): int
    {
        $kid = $this->argument('kid');
        app(KeyAdministration::class)->activate($kid);
        $this->info('active '.$kid);

        return self::SUCCESS;
    }
}
