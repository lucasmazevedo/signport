<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\OperatingMode;
use Illuminate\Console\Command;

final class CheckAuthorizationGate extends Command
{
    protected $signature = 'signport:gate:check {action : issue, replay, consume, revoke or start_attempt}';

    protected $description = 'Report whether the operating mode and stage gate allow an authorization action';

    public function handle(OperatingMode $operatingMode): int
    {
        $name = $this->argument('action');
        $action = is_string($name) ? AuthorizationAction::tryFrom($name) : null;

        if ($action === null) {
            $this->error('unknown action');

            return self::INVALID;
        }

        try {
            $operatingMode->require($action);
        } catch (ActionRefused|IdentityUnavailable $refused) {
            $this->error($refused->getMessage());

            return self::FAILURE;
        }

        $this->info("authorization action {$action->value} allowed");

        return self::SUCCESS;
    }
}
