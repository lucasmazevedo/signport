<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\AuthorizationAction;
use Illuminate\Support\Facades\Route;

function configureGate(?string $mode, string $environment): void
{
    config()->set('signport.operating_mode', $mode);
    app()->detectEnvironment(fn (): string => $environment);
}

beforeEach(function (): void {
    foreach (AuthorizationAction::cases() as $action) {
        Route::post('/_t/'.$action->value, fn () => response()->json(['ran' => true]))->middleware('signport.gate:'.$action->value);
    }
});

it('refuses every authorization action in production, over HTTP and CLI, with otherwise valid settings', function (string $environment, ?string $mode): void {
    config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
    config()->set('app.url', 'https://hub.example.invalid');
    configureGate($mode, $environment);

    foreach (AuthorizationAction::cases() as $action) {
        $this->postJson('/_t/'.$action->value)->assertStatus(503)->assertJsonPath('code', 'SERVICE_UNAVAILABLE');
        $this->artisan('signport:gate:check', ['action' => $action->value])->assertExitCode(1);
    }
})->with([
    'production environment, production mode' => ['production', 'production'],
    'production environment, testing mode' => ['production', 'testing'],
    'production environment, development mode' => ['production', 'development'],
    'testing environment, production mode' => ['testing', 'production'],
]);

it('fails closed on a missing, unknown or unaccepted mode', function (?string $mode, string $environment): void {
    configureGate($mode, $environment);

    $this->postJson('/_t/consume')->assertStatus(503);
    $this->artisan('signport:gate:check', ['action' => 'consume'])->assertExitCode(1);
})->with([
    'missing' => [null, 'testing'],
    'empty' => ['', 'testing'],
    'unknown' => ['Testing', 'testing'],
    'prealpha without acceptance' => ['prealpha', 'local'],
    'testing mode outside a testing environment' => ['testing', 'local'],
    'development with incomplete stages' => ['development', 'local'],
]);

it('allows stage-incomplete actions only in the testing mode of a testing environment', function (): void {
    configureGate('testing', 'testing');

    $this->postJson('/_t/consume')->assertOk()->assertJsonPath('ran', true);
    $this->artisan('signport:gate:check', ['action' => 'consume'])->assertExitCode(0);
});

it('rejects an unknown action name on the command line', function (): void {
    $this->artisan('signport:gate:check', ['action' => 'everything'])->assertExitCode(2);
});

it('never opens an unknown action through the middleware', function (): void {
    configureGate('testing', 'testing');
    Route::post('/_t/typo', fn () => response()->json(['ran' => true]))->middleware('signport.gate:consum');

    $this->postJson('/_t/typo')->assertStatus(500)->assertJsonPath('code', 'INTERNAL_ERROR');
});

// Real processes, booted from the real environment (SR-01): `--env` must not open anything.
it('stays closed on a booted command line whatever --env says', function (array $environment, array $arguments): void {
    $process = proc_open(
        [PHP_BINARY, base_path('artisan'), 'signport:gate:check', 'consume', ...$arguments],
        [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        base_path(),
        ['PATH' => (string) getenv('PATH'), 'LOG_LEVEL' => 'emergency', ...$environment],
    );
    $output = stream_get_contents($pipes[1]).stream_get_contents($pipes[2]);

    expect(proc_close($process))->toBe(1)->and($output)->toContain('refused');
})->with([
    'APP_ENV unset' => [['SIGNPORT_OPERATING_MODE' => 'testing'], []],
    'APP_ENV unset, --env=testing' => [['SIGNPORT_OPERATING_MODE' => 'testing'], ['--env=testing']],
    'APP_ENV=production, --env=testing' => [['SIGNPORT_OPERATING_MODE' => 'testing', 'APP_ENV' => 'production'], ['--env=testing']],
    'APP_ENV=production, --env testing' => [['SIGNPORT_OPERATING_MODE' => 'testing', 'APP_ENV' => 'production'], ['--env', 'testing']],
    'APP_ENV=local, --env=testing' => [['SIGNPORT_OPERATING_MODE' => 'testing', 'APP_ENV' => 'local'], ['--env=testing']],
]);

it('opens a booted command line in a real testing environment, and not from a cached configuration', function (): void {
    $cache = sys_get_temp_dir().'/signport-config-'.bin2hex(random_bytes(6)).'.php';
    $environment = ['PATH' => (string) getenv('PATH'), 'LOG_LEVEL' => 'emergency', 'APP_ENV' => 'testing', 'SIGNPORT_OPERATING_MODE' => 'testing', 'APP_CONFIG_CACHE' => $cache];
    $run = function (string ...$arguments) use ($environment): int {
        $process = proc_open([PHP_BINARY, base_path('artisan'), ...$arguments], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, base_path(), $environment);
        stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);

        return proc_close($process);
    };

    expect($run('signport:gate:check', 'consume'))->toBe(0)
        ->and($run('config:cache'))->toBe(0)
        ->and($run('signport:gate:check', 'consume'))->toBe(1);
    unlink($cache);
});

// `--env=testing` makes the framework load this file instead of .env, so it must never open the gate.
it('keeps the committed .env.testing free of gate settings', function (): void {
    expect((string) file_get_contents(base_path('.env.testing')))
        ->not->toMatch('/^\s*(export\s+)?(APP_ENV|SIGNPORT_OPERATING_MODE)\s*=/m');
});
