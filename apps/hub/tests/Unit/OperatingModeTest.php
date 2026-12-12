<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceGate;
use App\Domain\Installation\StageDependency;
use App\Domain\Installation\StageGate;

$all = [StageDependency::ObservationAndIncidentGating, StageDependency::RestoreEnforcement, StageDependency::Issuance];
$gate = fn (?string $reason): Closure => fn (): ServiceGate => new class($reason) implements ServiceGate
{
    public function __construct(private ?string $reason) {}

    public function refusalReason(): ?string
    {
        return $this->reason;
    }
};
$serving = $gate(null);

it('refuses an unknown mode even with every stage complete', function (?string $mode) use ($all, $serving): void {
    $operating = new OperatingMode($mode, 'local', 'local', false, new StageGate($all), $serving);
    expect($operating->modeRefusalReason())->toBe('operating mode missing or unknown')
        ->and($operating->refusalReason(AuthorizationAction::Consume))->toBe('operating mode missing or unknown');
})->with([null, '', 'Development']);

it('refuses every action while the installation itself refuses', function () use ($all, $gate): void {
    foreach (AuthorizationAction::cases() as $action) {
        expect((new OperatingMode('testing', 'testing', 'testing', false, StageGate::ofThisBuild(), $gate('recovering')))->refusalReason($action))->toBe('recovering')
            ->and((new OperatingMode('development', 'local', 'local', false, new StageGate($all), $gate('recovering')))->refusalReason($action))->toBe('recovering');
    }
});

it('opens issuance, replay and attempt start in this build, and neither consumption nor revocation', function (): void {
    foreach (AuthorizationAction::cases() as $action) {
        expect(StageGate::ofThisBuild()->satisfies($action))
            ->toBe(! in_array($action, [AuthorizationAction::Consume, AuthorizationAction::Revoke], true));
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

it('opens development actions only when every requirement is declared', function () use ($all, $serving): void {
    foreach (AuthorizationAction::cases() as $action) {
        $complete = new OperatingMode('development', 'local', 'local', false, new StageGate($all), $serving);
        expect($complete->refusalReason($action))->toBeNull();

        foreach (StageGate::requirements($action) as $missing) {
            $gate = new StageGate(array_values(array_filter($all, fn (StageDependency $d): bool => $d !== $missing)));
            expect((new OperatingMode('development', 'local', 'local', false, $gate, $serving))->refusalReason($action))->not->toBeNull();
        }
    }
});

it('refuses production regardless of the declared stages', function () use ($all, $serving): void {
    $gate = new StageGate($all);

    expect(fn () => (new OperatingMode('production', 'local', 'local', false, $gate, $serving))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class)
        ->and(fn () => (new OperatingMode('development', 'production', 'local', false, $gate, $serving))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class)
        // Only the configured environment says production (the runtime one was overridden).
        ->and(fn () => (new OperatingMode('development', 'local', 'production', false, $gate, $serving))->require(AuthorizationAction::Issue))
        ->toThrow(ActionRefused::class);
});

it('opens testing mode only when both environments say testing and nothing is cached', function (string $runtime, string $configured, bool $cached, bool $allowed) use ($serving): void {
    $mode = new OperatingMode('testing', $runtime, $configured, $cached, StageGate::ofThisBuild(), $serving);

    expect($mode->refusalReason(AuthorizationAction::Consume) === null)->toBe($allowed);
})->with([
    'both testing' => ['testing', 'testing', false, true],
    '--env override over the closed default' => ['testing', 'production', false, false],
    '--env override over a local install' => ['testing', 'local', false, false],
    'configured testing only' => ['local', 'testing', false, false],
    'cached configuration' => ['testing', 'testing', true, false],
]);
