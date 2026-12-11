<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Tests\Support\Hub;
use Tests\Support\Postgres;

// Real processes: administrators that die or lose their database in the middle of a command, beside workers that
// hold a cached key from before. Process death is not power loss: what fsync guarantees is not observable here.

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->worker = $this->hub->worker();
    expect($this->worker->ask('sign'))->toBe($this->kid);
});

afterEach(function (): void {
    ($this->worker ?? null)?->kill();
    $this->hub->destroy();
});

/** @return list<string> */
function publishedKids(): array
{
    return array_column(test()->getJson(Hub::ORIGIN.'/.well-known/jwks.json')->json('keys') ?? [], 'kid');
}

it('never trusts a key whose generation was killed, and can finish or discard it', function (string $point, bool $registered, bool $leavesKey, string $choice): void {
    expect($this->hub->killedAt($point, 'signport:keys:generate')->wait())->toBe(137);
    $orphans = array_values(array_diff(Hub::files()->privateKeys(), array_column(DB::select('SELECT kid FROM authorization_signing_keys'), 'kid')));

    expect(DB::select("SELECT 1 FROM authorization_signing_keys WHERE status = 'pending'"))->toHaveCount($registered ? 1 : 0)
        ->and($orphans)->toHaveCount($leavesKey ? 1 : 0)
        ->and($this->worker->ask('sign'))->toBe($this->kid)
        ->and(publishedKids())->toHaveCount($registered ? 2 : 1);
    foreach ($orphans as $kid) {
        expect($this->worker->ask("verify $kid"))->toBe('untrusted');
        Hub::must(...$choice === 'resume' ? ['signport:keys:generate', ['--resume' => $kid]] : ['signport:keys:quarantine', ['kid' => $kid, '--force' => true]]);
        expect($this->hub->status($kid))->toBe($choice === 'resume' ? 'pending' : null);
    }
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
    expect(glob($this->hub->keyring('{,keys/,revoked/}.*.tmp'), GLOB_BRACE))->toBe([]);
})->with([
    'before the key file' => ['file:temporary:k*.pem', false, false],
    'after the key file' => ['generate:key-file', false, true],
    'before the manifest' => ['file:temporary:manifest.json', false, true],
    'after the manifest' => ['generate:manifest', false, true],
    'before the generation' => ['file:temporary:generation', false, true],
    'after the generation' => ['generate:generation', false, true],
    'before the commit' => ['generate:before-commit', false, true],
    'after the commit' => ['generate:committed', true, false],
])->with(['resume', 'quarantine']);

it('has one active key wherever a rotation was killed', function (string $point, bool $rotated): void {
    $new = Hub::generate();
    expect($this->hub->killedAt($point, 'signport:keys:rotate', $new)->wait())->toBe(137);

    expect($this->worker->ask('sign'))->toBe($rotated ? $new : $this->kid)
        ->and($this->worker->ask("verify $this->kid"))->toBe('trusted')
        ->and($this->worker->ask("verify $new"))->toBe($rotated ? 'trusted' : 'untrusted');
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
    expect(file_exists($this->hub->keyring("keys/$this->kid.pem")))->toBe(! $rotated);
})->with([
    'before the commit' => ['promote:before-commit', false],
    'after the commit' => ['promote:committed', true],
    'before the generation' => ['file:temporary:generation', true],
    'after the generation' => ['promote:generation', true],
]);

it('never trusts a key again once its revocation reached the disk', function (string $point): void {
    $backup = Hub::generate();
    expect($this->worker->ask('sign'))->toBe($this->kid);
    expect($this->hub->killedAt($point, 'signport:keys:revoke', $this->kid, '--force')->wait())->toBe(137);

    $fresh = $this->hub->worker();
    foreach ([$this->worker, $fresh] as $worker) {
        expect($worker->ask('sign'))->toStartWith('unavailable')
            ->and($worker->ask("verify $this->kid"))->toBe('untrusted');
    }
    $fresh->kill();
    expect(publishedKids())->toBe([$backup]);

    Hub::must('signport:keys:reconcile');
    expect($this->hub->status($this->kid))->toBe('revoked')
        ->and(DB::selectOne('SELECT revocation_reason FROM authorization_signing_keys WHERE kid = ?', [$this->kid])->revocation_reason)->toBe('operator')
        ->and(file_exists($this->hub->keyring("keys/$this->kid.pem")))->toBeFalse();
    Hub::must('signport:keys:activate', ['kid' => $backup]);
    expect($this->worker->ask('sign'))->toBe($backup);
    Hub::must('signport:readiness');
})->with(['file:renamed:k*', 'revoke:tombstone', 'file:temporary:generation', 'revoke:generation', 'revoke:before-commit', 'revoke:committed']);

it('has not revoked anything when killed before the tombstone', function (): void {
    expect($this->hub->killedAt('file:temporary:k*', 'signport:keys:revoke', $this->kid, '--force')->wait())->toBe(137)
        ->and($this->worker->ask('sign'))->toBe($this->kid);
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
});

it('never trusts a key whose quarantine was killed', function (): void {
    expect($this->hub->killedAt('generate:manifest', 'signport:keys:generate')->wait())->toBe(137);
    [$orphan] = array_values(array_diff(Hub::files()->privateKeys(), [$this->kid]));
    expect($this->hub->killedAt('quarantine:tombstone', 'signport:keys:quarantine', $orphan, '--force')->wait())->toBe(137);
    $this->artisan('signport:keys:generate', ['--resume' => $orphan])->assertExitCode(1);
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
    expect(Hub::files()->privateKeys())->toBe([$this->kid])->and($this->worker->ask('sign'))->toBe($this->kid);
});

it('lets nobody have an active key while the first activation is killed before its commit', function (): void {
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);
    $new = Hub::generate();
    expect($this->hub->killedAt('promote:before-commit', 'signport:keys:activate', $new)->wait())->toBe(137)
        ->and($this->worker->ask('sign'))->toStartWith('unavailable');
    expect($this->hub->killedAt('promote:committed', 'signport:keys:activate', $new)->wait())->toBe(137)
        ->and($this->worker->ask('sign'))->toBe($new);
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
});

it('survives reconciliation being killed', function (): void {
    unlink($this->hub->keyring('manifest.json'));
    expect($this->hub->killedAt('reconcile:files', 'signport:keys:reconcile')->wait())->toBe(137);
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
    expect($this->worker->ask('sign'))->toBe($this->kid);
});

it('retires after being killed between the commit and the generation', function (): void {
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    Hub::endVerification($this->kid);
    expect($this->hub->killedAt('retire:committed', 'signport:keys:retire')->wait())->toBe(137)
        ->and($this->hub->status($this->kid))->toBe('retired')
        ->and($this->worker->ask("verify $this->kid"))->toBe('untrusted');
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:readiness');
});

it('keeps excluding running workers when the administrator loses its database backend', function (string $point): void {
    $admin = $this->hub->pausedAt($point, 'signport:keys:revoke', $this->kid, '--force');
    expect($admin->line())->toBe('reached');
    $killed = Postgres::connect()->query("SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = 'paused'")->fetchColumn();
    expect((int) $killed)->toBe(1);

    // No advisory or row lock is left, and still no decision happens: F0 belongs to the process.
    expect($this->worker->ask('sign'))->toBe('unavailable: keyring lock not acquired in time');

    $admin->send('go');
    // Between transactions the framework reconnects, still under F0, and completes; inside one, it fails.
    expect($admin->wait())->toBe($point === 'revoke:before-commit' ? 1 : 0)
        ->and($this->hub->status($this->kid))->toBe($point === 'revoke:before-commit' ? 'active' : 'revoked');
    expect($this->worker->ask('sign'))->toStartWith('unavailable')
        ->and($this->worker->ask("verify $this->kid"))->toBe('untrusted');
    Hub::must('signport:keys:reconcile');
    expect($this->hub->status($this->kid))->toBe('revoked');
})->with(['revoke:tombstone', 'revoke:before-commit']);

it('lets a rotation that lost its backend change nothing', function (): void {
    $new = Hub::generate();
    $admin = $this->hub->pausedAt('promote:before-commit', 'signport:keys:rotate', $new);
    expect($admin->line())->toBe('reached');
    Postgres::connect()->query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'paused'");
    $admin->send('go');
    expect($admin->output())->toContain('database step failed')->not->toContain('SQLSTATE')
        ->and($admin->wait())->toBe(1)
        ->and($this->worker->ask('sign'))->toBe($this->kid)
        ->and($this->hub->status($new))->toBe('pending');
});

it('waits for a decision in progress, so nothing uses a key after its revocation returned', function (): void {
    $second = $this->hub->worker();
    $this->worker->send('hold');
    expect($this->worker->line())->toBe('held')
        ->and($second->ask('sign'))->toBe($this->kid);

    $admin = $this->hub->artisan('signport:keys:revoke', $this->kid, '--force');
    usleep(1_500_000);
    expect($admin->isRunning())->toBeTrue()
        ->and(file_exists($this->hub->keyring("revoked/$this->kid")))->toBeFalse();
    // New decisions queue behind the waiting command, so a stream of them cannot postpone it.
    expect($second->ask('sign'))->toBe('unavailable: keyring lock not acquired in time');

    expect($this->worker->ask('release'))->toBe($this->kid);
    expect($admin->wait())->toBe(0);
    expect($this->worker->ask('sign'))->toStartWith('unavailable')->and($second->ask('sign'))->toStartWith('unavailable');
    $second->kill();
});

it('is released by the kernel when the holder dies', function (): void {
    $this->worker->send('hold');
    expect($this->worker->line())->toBe('held');
    $admin = $this->hub->artisan('signport:keys:revoke', $this->kid, '--force');
    usleep(500_000);
    expect($admin->isRunning())->toBeTrue();
    $this->worker->kill();
    expect($admin->wait())->toBe(0);
});

it('refuses a lock acquired on a file that is no longer the one named', function (): void {
    $this->worker->send('hold');
    expect($this->worker->line())->toBe('held');
    $admin = $this->hub->artisan('signport:keys:revoke', $this->kid, '--force');
    usleep(1_500_000);
    rename($this->hub->keyring('.lock'), $this->hub->path('old-lock'));
    touch($this->hub->keyring('.lock'));
    chmod($this->hub->keyring('.lock'), 0o600);
    $this->worker->send('release');

    expect($admin->output())->toContain('replaced')->and($admin->wait())->toBe(1)
        ->and(file_exists($this->hub->keyring("revoked/$this->kid")))->toBeFalse();
});

it('serializes competing commands', function (): void {
    $kids = [Hub::generate(), Hub::generate(), Hub::generate()];
    $runs = [];
    foreach ($kids as $kid) {
        $runs[] = $this->hub->artisan('signport:keys:rotate', $kid);
        $runs[] = $this->hub->artisan('signport:keys:generate');
    }
    expect(array_map(fn ($run): int => $run->wait(), $runs))->toBe([0, 0, 0, 0, 0, 0])
        ->and(DB::select("SELECT 1 FROM authorization_signing_keys WHERE status = 'active'"))->toHaveCount(1)
        ->and(DB::select("SELECT 1 FROM authorization_signing_keys WHERE status = 'verify_only'"))->toHaveCount(3)
        ->and(Hub::files()->manifest())->toHaveCount(7);
    Hub::must('signport:readiness');
});
