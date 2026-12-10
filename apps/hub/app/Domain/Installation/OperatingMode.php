<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/**
 * The single guard for every entry point (HTTP, console, internal) that could issue, replay, consume,
 * revoke or start an attempt. Fails closed (plan §13.1). Installation service state and the global
 * integrity gate join this guard in the stages that create them (A2a, A7a).
 */
final readonly class OperatingMode
{
    public function __construct(
        private ?string $configured,
        private string $runtimeEnvironment,
        private string $configuredEnvironment,
        private bool $configurationCached,
        private StageGate $stageGate,
    ) {}

    public function require(AuthorizationAction $action): void
    {
        $reason = $this->refusalReason($action);

        if ($reason !== null) {
            throw new ActionRefused($action, $reason);
        }
    }

    public function refusalReason(AuthorizationAction $action): ?string
    {
        $mode = $this->configured === null ? null : Mode::tryFrom($this->configured);

        // P1.5 builds never run authorization actions in production, however the rest is configured. The
        // framework's runtime environment can be overridden with `--env` on the command line, so the
        // configured environment (APP_ENV, default production) is checked as well and either one refuses.
        if ($this->runtimeEnvironment === 'production' || $this->configuredEnvironment === 'production') {
            return 'production environment';
        }

        return match ($mode) {
            null => 'operating mode missing or unknown',
            Mode::Production => 'production mode',
            Mode::Prealpha => 'no recorded pre-alpha risk acceptance',
            // Testing relaxes the stage gate: both environments must say testing, and never from a cache.
            Mode::Testing => $this->isTestingEnvironment() ? null : 'testing mode outside a testing environment',
            Mode::Development => $this->stageGate->satisfies($action) ? null : 'stage dependencies incomplete',
        };
    }

    private function isTestingEnvironment(): bool
    {
        return $this->runtimeEnvironment === 'testing' && $this->configuredEnvironment === 'testing'
            && ! $this->configurationCached;
    }
}
