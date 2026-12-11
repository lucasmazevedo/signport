<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\InstallationReadiness;

final class CheckReadiness extends OperatorCommand
{
    protected $signature = 'signport:readiness';

    protected $description = 'Report whether the installation identity and signing keys are consistent and usable';

    protected function perform(): int
    {
        $problems = app(InstallationReadiness::class)->problems();
        foreach ($problems as $problem) {
            $this->error("not_ready: $problem");
        }
        if ($problems === []) {
            $this->info('ready');
        }

        return $problems === [] ? self::SUCCESS : self::FAILURE;
    }
}
