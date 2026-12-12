<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Incidents;

use App\Console\Commands\EngineIncident;

final class Clear extends EngineIncident
{
    protected const string ACTION = 'clear';

    protected $signature = 'signport:engine:incident:clear {incident} {--operator= : Operator identifier} {--remediated : Confirm Engine remediation}';

    protected function remediated(): bool
    {
        return $this->option('remediated') === true;
    }
}
