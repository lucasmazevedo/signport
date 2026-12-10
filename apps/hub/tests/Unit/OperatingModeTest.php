<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\StageDependency;
use App\Domain\Installation\StageGate;

$all = [StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement, StageDependency::Issuance];

it('declares no completed stage in this build', function (): void {
    foreach (AuthorizationAction::cases() as $action) {
        expect(StageGate::ofThisBuild()->satisfies($action))->toBeFalse();
    }
});

it('requires observation, incident gating and restore enforcement before any issuer or consumer', function (): void {
    foreach (AuthorizationAction::cases() as $action) {
        expect(StageGate::requirements($action))
            ->toContain(StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement);
    }
});

it('requires issuance before consumption and revocation', function (): void {
    expect(StageGate::requirements(AuthorizationAction::Consume))->toContain(StageDependency::Issuance)
        ->and(StageGate::requirements(AuthorizationAction::Revoke))->toContain(StageDependency::Issuance)
        ->and(StageGate::requirements(AuthorizationAction::Issue))->not->toContain(StageDependency::Issuance);
});

it('opens development actions only when every requirement is declared', function () use ($all): void {
    foreach (AuthorizationAction::cases() as $action) {
        $complete = new OperatingMode('development', 'local', 'local', false, new StageGate($all));
        expect($complete->refusalReason($action))->toBeNull();

        foreach (StageGate::requirements($action) as $missing) {
            $gate = new StageGate(array_values(array_filter($all, fn (StageDependency $d): bool => $d !== $missing)));
            expect((new OperatingMode('development', 'local', 'local', false, $gate))->refusalReason($action))->not->toBeNull();
        }
    }
});

it('refuses production regardless of the declared stages', function () use ($all): void {
    $gate = new StageGate($all);

    expect(fn () => (new OperatingMode('production', 'local', 'local', false, $gate))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class)
        ->and(fn () => (new OperatingMode('development', 'production', 'local', false, $gate))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class)
        // Only the configured environment says production (the runtime one was overridden).
        ->and(fn () => (new OperatingMode('development', 'local', 'production', false, $gate))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class);
});

it('opens testing mode only when both environments say testing and nothing is cached', function (string $runtime, string $configured, bool $cached, bool $allowed): void {
    $mode = new OperatingMode('testing', $runtime, $configured, $cached, StageGate::ofThisBuild());

    expect($mode->refusalReason(AuthorizationAction::Consume) === null)->toBe($allowed);
})->with([
    'both testing' => ['testing', 'testing', false, true],
    '--env override over the closed default' => ['testing', 'production', false, false],
    '--env override over a local install' => ['testing', 'local', false, false],
    'configured testing only' => ['local', 'testing', false, false],
    'cached configuration' => ['testing', 'testing', true, false],
]);
