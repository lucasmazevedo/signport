<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\InstallationReadiness;
use App\Domain\Installation\RecoveryEntry;
use App\Domain\Installation\RecoveryEvent;
use App\Domain\Installation\RecoveryJournal;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Hub;

beforeEach(function (): void {
    $this->hub = Hub::fresh();
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @return object the installation row */
function installationRow(): object
{
    return DB::selectOne('SELECT * FROM installation');
}

it('creates the identity, the keyring and the journal once', function (): void {
    $this->artisan('signport:installation:init')->assertExitCode(0);
    $row = installationRow();
    expect($row->instance_id)->toMatch('/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-/')
        ->and($row->issuer_origin)->toBe(Hub::ORIGIN)
        ->and($row->environment)->toBe('testing')
        ->and($row->service_state)->toBe('serving')
        ->and([$row->restore_epoch, $row->key_generation, $row->integrity_generation])->toBe([0, 0, 0]);
    $modes = array_map(fn (string $path): int => fileperms($this->hub->path($path)) & 0o777, ['keyring', 'keyring/keys', 'keyring/revoked', 'keyring/.lock', 'keyring/manifest.json', 'keyring/generation', 'recovery', 'recovery/journal.json']);
    expect($modes)->toBe([0o700, 0o700, 0o700, 0o600, 0o600, 0o600, 0o700, 0o600]);

    $before = [$this->hub->snapshot(), installationRow()];
    $this->artisan('signport:installation:init')->assertExitCode(1);
    expect([$this->hub->snapshot(), installationRow()])->toEqual($before);
});

it('completes an initialization that was killed', function (string $point): void {
    expect($this->hub->killedAt($point, 'signport:installation:init')->wait())->toBe(137)
        ->and(DB::select('SELECT 1 FROM installation'))->toBe([]);

    $this->artisan('signport:installation:init')->assertExitCode(0);
    $this->artisan('signport:keys:cleanup')->assertExitCode(0);
    $kid = Hub::generate();
    $this->artisan('signport:keys:activate', ['kid' => $kid])->assertExitCode(0);
    $this->artisan('signport:readiness')->assertExitCode(0);
})->with(['file:temporary:manifest.json', 'file:renamed:manifest.json', 'file:renamed:generation', 'file:temporary:journal.json', 'file:renamed:journal.json']);

it('lets exactly one of several concurrent initializations win', function (): void {
    $runs = array_map(fn () => $this->hub->artisan('signport:installation:init'), range(1, 4));
    $codes = array_map(fn ($run): int => $run->wait(), $runs);
    expect(array_count_values($codes)[0] ?? 0)->toBe(1)
        ->and(DB::select('SELECT 1 FROM installation'))->toHaveCount(1);
});

it('refuses to adopt the files of an earlier installation whose database was lost', function (): void {
    Hub::must('signport:installation:init');
    Hub::generate();
    Hub::must('db:wipe', ['--force' => true]);
    Hub::must('migrate', ['--force' => true]);
    $before = $this->hub->snapshot();

    $this->artisan('signport:installation:init')->assertExitCode(1);
    expect($this->hub->snapshot())->toBe($before)->and(DB::select('SELECT 1 FROM installation'))->toBe([]);
});

it('writes nothing into a damaged keyring whose database was lost', function (array $lost, bool $withKey): void {
    Hub::must('signport:installation:init');
    if ($withKey) {
        Hub::must('signport:keys:revoke', ['kid' => Hub::generate(), '--force' => true]);
        Hub::generate();
    }
    Hub::must('db:wipe', ['--force' => true]);
    Hub::must('migrate', ['--force' => true]);
    foreach ($lost as $name) {
        exec('rm -rf '.escapeshellarg($this->hub->path($name)));
    }
    $before = $this->hub->snapshot();

    $this->artisan('signport:installation:init')->assertExitCode(1);
    expect($this->hub->snapshot())->toBe($before)->and(DB::select('SELECT 1 FROM installation'))->toBe([]);
})->with([
    'lock' => [['keyring/.lock'], true],
    'turnstile' => [['keyring/.turnstile'], true],
    'keys' => [['keyring/keys'], true],
    'tombstones' => [['keyring/revoked'], true],
    'keys, tombstones and journal' => [['keyring/keys', 'keyring/revoked', 'recovery/journal.json'], true],
    'manifest' => [['keyring/manifest.json'], true],
    'generation' => [['keyring/generation'], true],
    'manifest and generation' => [['keyring/manifest.json', 'keyring/generation'], true],
    'journal' => [['recovery/journal.json'], true],
    'the whole keyring' => [['keyring'], false],
]);

it('never replaces or invents the lock file', function (): void {
    Hub::must('signport:installation:init');
    unlink($this->hub->keyring('.lock'));

    $this->artisan('signport:keys:generate')->assertExitCode(1);
    $this->artisan('signport:keys:reconcile')->assertExitCode(1);
    expect(file_exists($this->hub->keyring('.lock')))->toBeFalse();
});

it('refuses unsafe locations', function (string $setting, string $path): void {
    config()->set("signport.$setting", str_replace('{hub}', $this->hub->directory, $path));
    $this->artisan('signport:installation:init')->assertExitCode(1);
    expect(DB::select('SELECT 1 FROM installation'))->toBe([]);
})->with([
    'relative' => ['keyring_dir', 'keyring'],
    'inside the repository' => ['keyring_dir', dirname(__DIR__, 2).'/storage/keyring'],
    'not normalized' => ['recovery_state_dir', '{hub}/../recovery'],
    'journal inside the keyring' => ['recovery_state_dir', '{hub}/keyring/recovery'],
]);

it('is not ready when the configuration diverges, whatever the field', function (string $setting, string $value): void {
    Hub::must('signport:installation:init');
    config()->set("signport.$setting", $value);

    expect(app(InstallationReadiness::class)->problems())->toHaveCount(1);
    $this->getJson(Hub::ORIGIN.'/api/v1/instance')->assertStatus($setting === 'issuer_origin' ? 404 : 503);
    // Administration that only reduces trust keeps working.
    $this->artisan('signport:keys:reconcile')->assertExitCode(0);
})->with([
    ['issuer_origin', 'https://other.example.test'],
    ['display_name', 'Other'],
    ['source_code_url', 'https://code.example.test/other'],
]);

it('refuses an unprotected connection to a remote database before any identity exists', function (): void {
    config()->set('database.connections.pgsql.host', 'db.example.test');
    config()->set('database.connections.pgsql.sslmode', 'require');
    DB::purge();
    $this->artisan('signport:installation:init')->expectsOutputToContain('verify-full')->assertExitCode(1);
    expect(file_exists($this->hub->path('keyring')))->toBeFalse();
    config()->set('database.connections.pgsql.host', getenv('DB_HOST'));
    DB::purge();
});

it('opens a booted command line in a real testing environment only once initialized', function (): void {
    expect($this->hub->artisan('signport:gate:check', 'consume')->wait())->toBe(1);
    Hub::must('signport:installation:init');
    expect($this->hub->artisan('signport:gate:check', 'consume')->wait())->toBe(0);
    DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7(), restore_epoch = 1");
    expect($this->hub->artisan('signport:gate:check', 'consume')->wait())->toBe(1);
});

it('closes while the recovery journal is missing, corrupt, foreign, open or ahead of the database', function (Closure $damage): void {
    Hub::must('signport:installation:init');
    $this->artisan('signport:gate:check', ['action' => 'consume'])->assertExitCode(0);
    $damage($this->hub);
    $this->artisan('signport:gate:check', ['action' => 'consume'])->assertExitCode(1);
})->with([
    'missing' => [fn (Hub $hub) => unlink($hub->path('recovery/journal.json'))],
    'corrupt' => [fn (Hub $hub) => file_put_contents($hub->path('recovery/journal.json'), '{}')],
    'readable by others' => [fn (Hub $hub) => chmod($hub->path('recovery/journal.json'), 0o640)],
    'foreign' => [fn (Hub $hub) => [unlink($hub->path('recovery/journal.json')), app(RecoveryJournal::class)->create((string) Str::uuid7())]],
    'open' => [function (Hub $hub): void {
        $id = (string) Str::uuid7();
        DB::update('UPDATE installation SET service_state = ?, recovery_id = ?, restore_epoch = 1', ['recovering', $id]);
        DB::update("UPDATE installation SET service_state = 'serving'");
        app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::Opened, $id, 1, 'backup'));
    }],
    'recovering' => [function (Hub $hub): void {
        $id = (string) Str::uuid7();
        foreach (['opened', 'finished', 'closed'] as $event) {
            app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::from($event), $id, 1, ''));
        }
        DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = ?, restore_epoch = 1", [$id]);
    }],
    'journal ahead with the same recovery id' => [function (): void {
        $id = (string) Str::uuid7();
        DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = ?, restore_epoch = 1", [$id]);
        DB::update("UPDATE installation SET service_state = 'serving'");
        foreach (['opened', 'finished', 'closed'] as $event) {
            app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::from($event), $id, 3, ''));
        }
    }],
    'different recovery id at the same epoch' => [function (): void {
        DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7(), restore_epoch = 1");
        DB::update("UPDATE installation SET service_state = 'serving'");
        $id = (string) Str::uuid7();
        foreach (['opened', 'finished', 'closed'] as $event) {
            app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::from($event), $id, 1, ''));
        }
    }],
    'abandoned' => [function (): void {
        $id = (string) Str::uuid7();
        DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = ?, restore_epoch = 1", [$id]);
        DB::update("UPDATE installation SET service_state = 'serving'");
        app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::Opened, $id, 1, 'backup'));
        app(RecoveryJournal::class)->append(new RecoveryEntry(RecoveryEvent::Abandoned, $id, 1, 'new restore'));
    }],
]);

it('protects the identity inside the database', function (string $statement): void {
    Hub::must('signport:installation:init');
    expect(fn () => DB::statement($statement))->toThrow(PDOException::class);
})->with([
    'second row' => "INSERT INTO installation (instance_id, issuer_origin, display_name, source_code_url, environment, service_state) VALUES (uuidv7(), 'x', 'x', 'x', 'testing', 'serving')",
    'instance id' => 'UPDATE installation SET instance_id = uuidv7()',
    'lower key generation' => 'UPDATE installation SET key_generation = -1',
    'environment' => "UPDATE installation SET environment = 'development'",
    'lower epoch' => 'UPDATE installation SET restore_epoch = restore_epoch - 1',
    'production' => "UPDATE installation SET environment = 'production'",
    'recovering without id' => "UPDATE installation SET service_state = 'recovering'",
    'recovery without epoch' => "UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7()",
    'delete' => 'DELETE FROM installation',
    'truncate' => 'TRUNCATE installation',
]);
