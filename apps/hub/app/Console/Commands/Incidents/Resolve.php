<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Incidents;

use App\Console\Commands\EngineIncident;

final class Resolve extends EngineIncident
{
    protected const string ACTION = 'resolve';

    protected $signature = 'signport:engine:incident:resolve {incident} {--operator= : Operator identifier} {--resolution= : Root cause and evidence reference}';

    protected function resolution(): ?string
    {
        $resolution = $this->option('resolution');

        return is_string($resolution) ? $resolution : null;
    }
}
