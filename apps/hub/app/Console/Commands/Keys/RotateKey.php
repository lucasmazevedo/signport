<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class RotateKey extends OperatorCommand
{
    protected $signature = 'signport:keys:rotate {kid : the pending key that becomes active}';

    protected $description = 'Replace the active signing key with a pending one';

    protected function perform(): int
    {
        $kid = $this->argument('kid');
        app(KeyAdministration::class)->rotate($kid);
        $this->info('active '.$kid);

        return self::SUCCESS;
    }
}
