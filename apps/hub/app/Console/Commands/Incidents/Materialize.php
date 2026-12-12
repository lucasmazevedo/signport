<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Incidents;

use App\Domain\Engine\IntegrityIncidents;
use App\Domain\Installation\OperatingMode;
use Illuminate\Console\Command;
use PDOException;

final class Materialize extends Command
{
    protected $signature = 'signport:engine:incident:materialize';

    protected $description = 'Materialize integrity holds on attempts from older Engine integrity generations';

    public function handle(IntegrityIncidents $incidents, OperatingMode $mode): int
    {
        if ($mode->modeRefusalReason() !== null) {
            $this->error('a usable operating mode is required');

            return self::FAILURE;
        }
        try {
            do {
                $changed = $incidents->materialize();
            } while ($changed > 0);
        } catch (PDOException) {
            $this->error('Engine integrity holds could not all be materialized');

            return self::FAILURE;
        }

        return self::SUCCESS;
    }
}
