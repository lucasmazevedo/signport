<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use Closure;

/**
 * The single guard for every entry point (HTTP, console, internal) that could issue, replay, consume,
 * revoke or start an attempt. Fails closed (plan §13.1). The service gate adds the installation's own state; the
 * global integrity gate joins it in A7a.
 */
final readonly class OperatingMode
{
    /** @param Closure(): ServiceGate $serviceGate resolved only when everything else allows the action */
    public function __construct(
        private ?string $configured,
        private string $runtimeEnvironment,
        private string $configuredEnvironment,
        private bool $configurationCached,
        private StageGate $stageGate,
        private Closure $serviceGate,
        private ?StagingProfile $staging = null,
    ) {}

    public function require(AuthorizationAction $action): void
    {
        $this->refuse($action, $this->refusalReason($action));
    }

    public function refusalReason(AuthorizationAction $action): ?string
    {
        return $this->modeRefusalReason() ?? $this->gateRefusalReason($action);
    }

    public function mode(): ?Mode
    {
        return $this->configured === null ? null : Mode::tryFrom($this->configured);
    }

    /** Why this process has no usable operating mode at all, whatever the action: identity and key commands too. */
    public function modeRefusalReason(): ?string
    {
        // P1.5 builds never run authorization actions in production, however the rest is configured. The
        // framework's runtime environment can be overridden with `--env` on the command line, so the
        // configured environment (APP_ENV, default production) is checked as well and either one refuses.
        if ($this->runtimeEnvironment === 'production' || $this->configuredEnvironment === 'production') {
            return 'production environment';
        }
        if ($this->mode() !== Mode::Staging && ($this->runtimeEnvironment === 'staging' || $this->configuredEnvironment === 'staging')) {
            return 'staging environment without the staging mode';
        }

        return match ($this->mode()) {
            null => 'operating mode missing or unknown',
            Mode::Production => 'production mode',
            Mode::Prealpha => 'no recorded pre-alpha risk acceptance',
            // Testing relaxes the stage gate: both environments must say testing, and never from a cache.
            Mode::Testing => $this->isTestingEnvironment() ? null : 'testing mode outside a testing environment',
            Mode::Development => null,
            // Always: most callers read "no refusal" as development or testing. What staging opens is asked by name.
            Mode::Staging => 'staging mode',
        };
    }

    /** The same question for an entry point that staging may open (ADR-0026): the only way in for that mode. */
    public function capabilityRefusalReason(Capability $capability): ?string
    {
        $refusal = $this->modeRefusalReason();
        if ($refusal === null || $this->mode() !== Mode::Staging || ! $capability->openInStaging()) {
            return $refusal;
        }

        return $this->staging === null ? $refusal : $this->staging->refusalReason();
    }

    /**
     * The selection of a certificate from the browser needs what issuing an authorization needs, except that staging opens
     * it by name (ADR-0026) and issuing stays closed there.
     */
    public function requireSelection(): void
    {
        $this->refuse(
            AuthorizationAction::Issue,
            $this->capabilityRefusalReason(Capability::CertificateSelection) ?? $this->gateRefusalReason(AuthorizationAction::Issue),
        );
    }

    /** Why a staging server serves nothing at all; null in every other installation. */
    public function stagingRefusalReason(): ?string
    {
        if ($this->mode() !== Mode::Staging && $this->runtimeEnvironment !== 'staging' && $this->configuredEnvironment !== 'staging') {
            return null;
        }

        return $this->capabilityRefusalReason(Capability::InstallationAndKeys);
    }

    private function refuse(AuthorizationAction $action, ?string $reason): void
    {
        if ($reason !== null) {
            throw new ActionRefused($action, $reason);
        }
    }

    private function gateRefusalReason(AuthorizationAction $action): ?string
    {
        return $this->stageRefusalReason($action) ?? ($this->serviceGate)()->refusalReason();
    }

    private function stageRefusalReason(AuthorizationAction $action): ?string
    {
        return $this->mode() === Mode::Testing || $this->stageGate->satisfies($action) ? null : 'stage dependencies incomplete';
    }

    private function isTestingEnvironment(): bool
    {
        return $this->runtimeEnvironment === 'testing' && $this->configuredEnvironment === 'testing'
            && ! $this->configurationCached;
    }
}
