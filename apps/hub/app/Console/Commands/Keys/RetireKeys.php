<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class RetireKeys extends OperatorCommand
{
    protected $signature = 'signport:keys:retire';

    protected $description = 'Retire superseded signing keys whose verification window has ended';

    protected function perform(): int
    {
        foreach (app(KeyAdministration::class)->retire() as $kid) {
            $this->info("retired $kid");
        }

        return self::SUCCESS;
    }
}
