<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;

final class CleanupKeys extends OperatorCommand
{
    protected $signature = 'signport:keys:cleanup';

    protected $description = 'Remove interrupted writes and private key files that no state may load';

    protected function perform(): int
    {
        $this->info(app(KeyAdministration::class)->cleanup().' file(s) removed');

        return self::SUCCESS;
    }
}
