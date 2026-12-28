<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\Capability;
use App\Domain\Installation\IdentityConfiguration;
use App\Domain\Installation\IdentityUnavailable;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceGate;
use App\Domain\Installation\StageGate;
use App\Domain\Installation\StagingProfile;
use App\Infrastructure\Engine\EngineSettings;
use Tests\Support\Schemas;

// ADR-0026: staging opens what is asked by name, and only when everything around it is right.

/** @param array<string, mixed> $change */
function stgMode(array $change = [], string $mode = 'staging'): OperatingMode
{
    $with = [...['runtime' => 'staging', 'configured' => 'staging', 'debug' => false, 'issuer' => 'https://app.example.test',
        'console' => 'https://console.example.test', 'api' => null, 'origins' => 'https://app.example.test,https://console.example.test',
        'registration' => 'closed', 'laboratory' => false], ...$change];

    return new OperatingMode($mode, $with['runtime'], $with['configured'], true, StageGate::ofThisBuild(),
        fn () => throw new LogicException('staging must be refused before the installation is asked'),
        new StagingProfile($with['runtime'], $with['configured'], $with['debug'], $with['issuer'], $with['console'], $with['api'],
            $with['origins'], $with['registration'], $with['laboratory']));
}

it('opens in staging only what is asked by name', function (): void {
    foreach (Capability::cases() as $capability) {
        expect(stgMode()->capabilityRefusalReason($capability))->toBeNull($capability->name);
    }
    expect(stgMode(['api' => ''])->capabilityRefusalReason(Capability::Requests))->toBeNull()
        ->and(stgMode()->modeRefusalReason())->toBe('staging mode');
    foreach (AuthorizationAction::cases() as $action) {
        expect(stgMode()->refusalReason($action))->toBe('staging mode');
    }
});

it('stays closed in staging unless everything around it is right', function (array $change, string $reason): void {
    foreach (Capability::cases() as $capability) {
        expect(stgMode($change)->capabilityRefusalReason($capability))->toBe($reason);
    }
})->with([
    'production runtime' => [['runtime' => 'production'], 'staging mode outside a staging environment'],
    'production configured' => [['configured' => 'production'], 'staging mode outside a staging environment'],
    '--env override' => [['configured' => 'local'], 'staging mode outside a staging environment'],
    'runtime override' => [['runtime' => 'local'], 'staging mode outside a staging environment'],
    'debug' => [['debug' => true], 'staging with debug output'],
    'debug missing' => [['debug' => null], 'staging with debug output'],
    'no issuer' => [['issuer' => null], 'staging without public https origins'],
    'http issuer' => [['issuer' => 'http://app.example.test'], 'staging without public https origins'],
    'localhost' => [['issuer' => 'https://localhost'], 'staging without public https origins'],
    'a name under localhost' => [['issuer' => 'https://app.localhost'], 'staging without public https origins'],
    'a private name' => [['issuer' => 'https://hub.internal'], 'staging without public https origins'],
    'an address' => [['issuer' => 'https://127.0.0.1'], 'staging without public https origins'],
    'a port' => [['issuer' => 'https://app.example.test:8443'], 'staging without public https origins'],
    'a trailing line' => [['issuer' => "https://app.example.test\n"], 'staging without public https origins'],
    'no Console' => [['console' => null], 'staging without public https origins'],
    'http Console' => [['console' => 'http://console.example.test'], 'staging without public https origins'],
    'one origin' => [['console' => 'https://app.example.test', 'origins' => 'https://app.example.test,https://app.example.test'], 'staging with the App and the Console on one origin'],
    'an API origin' => [['api' => 'https://api.example.test'], 'staging with an API origin'],
    'no list' => [['origins' => null], 'staging origins differ from the approved list'],
    'another issuer' => [['issuer' => 'https://app2.example.test'], 'staging origins differ from the approved list'],
    'another Console' => [['console' => 'https://console2.example.test'], 'staging origins differ from the approved list'],
    'a longer list' => [['origins' => 'https://app.example.test,https://console.example.test,https://x.example.test'], 'staging origins differ from the approved list'],
    'open registration' => [['registration' => 'open'], 'staging with open registration'],
    'laboratory finalization' => [['laboratory' => true], 'staging with laboratory finalization'],
]);

it('refuses any other mode in a staging environment', function (?string $mode, string $runtime, string $configured): void {
    $operating = stgMode(['runtime' => $runtime, 'configured' => $configured], (string) $mode);

    expect($operating->modeRefusalReason())->toBe('staging environment without the staging mode')
        ->and($operating->capabilityRefusalReason(Capability::Requests))->toBe('staging environment without the staging mode');
})->with([
    ['development', 'staging', 'staging'], ['development', 'staging', 'local'], ['development', 'local', 'staging'],
    ['testing', 'staging', 'testing'], ['production', 'staging', 'staging'], ['', 'staging', 'staging'],
]);

it('asks for the selection of a certificate what it asks for an issue, and opens only that in staging', function (): void {
    $gate = fn (?string $reason): Closure => fn (): ServiceGate => new class($reason) implements ServiceGate
    {
        public function __construct(private ?string $reason) {}

        public function refusalReason(): ?string
        {
            return $this->reason;
        }
    };
    $profile = fn (bool $debug): StagingProfile => new StagingProfile('staging', 'staging', $debug, 'https://a.example.test', 'https://b.example.test', null, 'https://a.example.test,https://b.example.test', 'closed', false);
    $staging = fn (StageGate $stage, ?string $service, bool $debug = false): OperatingMode => new OperatingMode('staging', 'staging', 'staging', false, $stage, $gate($service), $profile($debug));

    $staging(StageGate::ofThisBuild(), null)->requireSelection();
    expect(fn () => $staging(StageGate::ofThisBuild(), null)->require(AuthorizationAction::Issue))->toThrow(ActionRefused::class, 'staging mode')
        ->and(fn () => $staging(StageGate::ofThisBuild(), null, true)->requireSelection())->toThrow(ActionRefused::class, 'debug')
        ->and(fn () => $staging(new StageGate([]), null)->requireSelection())->toThrow(ActionRefused::class, 'stage dependencies')
        ->and(fn () => $staging(StageGate::ofThisBuild(), 'recovering')->requireSelection())->toThrow(ActionRefused::class, 'recovering')
        ->and(fn () => (new OperatingMode('production', 'local', 'local', false, StageGate::ofThisBuild(), $gate(null)))->requireSelection())->toThrow(ActionRefused::class, 'production mode');
});

it('is closed when nobody verified what is around it', function (): void {
    $unverified = new OperatingMode('staging', 'staging', 'staging', false, StageGate::ofThisBuild(), fn () => throw new LogicException);

    expect($unverified->capabilityRefusalReason(Capability::Requests))->toBe('staging mode');
});

it('changes nothing for the other modes', function (string $mode, string $environment, ?string $reason): void {
    $operating = stgMode(['runtime' => $environment, 'configured' => $environment], $mode);

    foreach (Capability::cases() as $capability) {
        expect($operating->capabilityRefusalReason($capability))->toBe($reason)->and($operating->modeRefusalReason())->toBe($reason);
    }
})->with([
    ['development', 'local', null], ['production', 'local', 'production mode'], ['prealpha', 'local', 'no recorded pre-alpha risk acceptance'],
    ['development', 'production', 'production environment'], ['testing', 'local', 'testing mode outside a testing environment'],
]);

it('has an identity in staging, never a local one', function (): void {
    $identity = fn (string $origin): IdentityConfiguration => IdentityConfiguration::validated($origin, 'Hub', 'https://code.example.test', stgMode(), Schemas::validator());

    expect($identity('https://app.example.test')->environment)->toBe(Mode::Staging)
        ->and(fn () => $identity('https://localhost'))->toThrow(IdentityUnavailable::class);
});

it('speaks plain http in staging only to a private address', function (string $url, bool $accepted): void {
    $settings = fn (): EngineSettings => new EngineSettings($url, str_repeat('t', 32), Mode::Staging);

    $accepted ? expect($settings()->origin())->toBe($url) : expect($settings)->toThrow(InvalidArgumentException::class);
})->with([
    ['http://172.30.40.10:8080', true], ['http://10.0.0.1:8080', true], ['http://[fd00::1]:8080', true], ['https://engine.example.test', true],
    ['http://127.0.0.1:8080', false], ['http://127.9.9.9:8080', false], ['http://[::1]:8080', false], ['http://localhost:8080', false],
    ['http://engine:8080', false], ['http://8.8.8.8:8080', false], ['http://169.254.169.254', false],
]);
