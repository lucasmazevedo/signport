<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Incidents;

use App\Console\Commands\EngineIncident;

final class Investigate extends EngineIncident
{
    protected const string ACTION = 'investigate';

    protected $signature = 'signport:engine:incident:investigate {incident} {--operator= : Operator identifier}';
}
