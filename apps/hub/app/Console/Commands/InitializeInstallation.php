<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\InitializeInstallation as Initialize;

final class InitializeInstallation extends OperatorCommand
{
    protected $signature = 'signport:installation:init';

    protected $description = 'Create the installation identity, the keyring and the recovery journal (once)';

    protected function perform(): int
    {
        $this->info('instance '.app(Initialize::class)());

        return self::SUCCESS;
    }
}
