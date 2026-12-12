<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\DomainRefused;
use App\Domain\Engine\IncidentLifecycle;
use App\Domain\Installation\OperatingMode;
use Illuminate\Console\Command;
use PDOException;

abstract class EngineIncident extends Command
{
    protected const string ACTION = '';

    final public function handle(IncidentLifecycle $lifecycle, OperatingMode $mode): int
    {
        $id = $this->argument('incident');
        $operator = $this->option('operator');

        if ($mode->modeRefusalReason() !== null || ! is_string($id) || ! is_string($operator)) {
            $this->error('a usable operating mode and operator identifier are required');

            return self::FAILURE;
        }
        try {
            $lifecycle->advance($id, static::ACTION, $operator, $this->resolution(), $this->remediated());
        } catch (DomainRefused $failure) {
            $this->error($failure->getMessage());

            return self::FAILURE;
        } catch (PDOException) {
            $this->error('the incident transition could not be committed');

            return self::FAILURE;
        }

        return self::SUCCESS;
    }

    protected function resolution(): ?string
    {
        return null;
    }

    protected function remediated(): bool
    {
        return false;
    }
}
