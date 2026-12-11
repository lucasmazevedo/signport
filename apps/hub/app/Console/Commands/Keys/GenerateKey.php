<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class GenerateKey extends OperatorCommand
{
    protected $signature = 'signport:keys:generate {--resume= : kid of an interrupted generation}';

    protected $description = 'Generate a pending signing key';

    protected function perform(): int
    {
        $keys = app(KeyAdministration::class);
        $kid = $this->option('resume');
        if (is_string($kid)) {
            $keys->resume($kid);
        } else {
            $kid = $keys->generate();
        }
        $this->info("pending $kid");

        return self::SUCCESS;
    }
}
