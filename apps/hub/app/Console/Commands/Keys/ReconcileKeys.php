<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class ReconcileKeys extends OperatorCommand
{
    protected $signature = 'signport:keys:reconcile';

    protected $description = 'Apply tombstones to the database and repair keyring metadata';

    protected function perform(): int
    {
        foreach (app(KeyAdministration::class)->reconcile() as $pending) {
            $this->warn($pending);
        }
        $this->info('reconciled');

        return self::SUCCESS;
    }
}
