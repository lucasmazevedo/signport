<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Keys\KeyStatus;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** What a decision made now would do with a key: [signs, verifies, published]. */
function trust(string $kid): array
{
    $keyring = app(SigningKeyring::class);
    try {
        $signs = $keyring->decide(fn (SigningKeyring $keys): bool => $keys->signingKey()->kid === $kid);
    } catch (KeyringUnavailable) {
        $signs = false;
    }
    try {
        $published = array_map(fn ($jwk) => $jwk->get('kid'), $keyring->published());
    } catch (KeyringUnavailable) {
        $published = [];
    }

    return [$signs, $keyring->decide(fn (SigningKeyring $keys): bool => $keys->verificationKey($kid) !== null), in_array($kid, $published, true)];
}

it('follows the state table (plan §14.1)', function (): void {
    $old = $this->kid;
    expect($this->hub->status($old))->toBe('active')->and(trust($old))->toBe([true, true, true]);

    $new = Hub::generate();
    expect($this->hub->status($new))->toBe('pending')->and(trust($new))->toBe([false, false, true]);

    Hub::must('signport:keys:rotate', ['kid' => $new]);
    expect($this->hub->status($old))->toBe('verify_only')->and(trust($old))->toBe([false, true, true])
        ->and($this->hub->status($new))->toBe('active')->and(trust($new))->toBe([true, true, true])
        ->and(file_exists($this->hub->keyring("keys/$old.pem")))->toBeFalse();
    $window = DB::selectOne("SELECT s.verify_until - n.activated_at BETWEEN interval '359 seconds' AND interval '361 seconds' AS exact FROM authorization_signing_keys s, authorization_signing_keys n WHERE s.kid = ? AND n.kid = ?", [$old, $new]);
    expect($window->exact)->toBeTrue();

    // Not before the window ends.
    Hub::must('signport:keys:retire');
    expect($this->hub->status($old))->toBe('verify_only');
    Hub::endVerification($old);
    expect(trust($old))->toBe([false, false, false]);
    Hub::must('signport:keys:retire');
    expect($this->hub->status($old))->toBe('retired')->and(trust($old))->toBe([false, false, false]);

    Hub::must('signport:keys:revoke', ['kid' => $new, '--force' => true]);
    expect($this->hub->status($new))->toBe('revoked')->and(trust($new))->toBe([false, false, false])
        ->and(file_exists($this->hub->keyring("keys/$new.pem")))->toBeFalse();
});

it('moves both change counters with every operation', function (): void {
    $counters = fn (): array => [Hub::files()->generation(), DB::selectOne('SELECT key_generation FROM installation')->key_generation];
    $last = $counters();
    $moved = function () use (&$last, $counters): void {
        [$file, $database] = $counters();
        expect($file)->toBeGreaterThan($last[0])->and($database)->toBeGreaterThan($last[1]);
        $last = [$file, $database];
    };
    $kid = Hub::generate();
    $moved();
    Hub::must('signport:keys:rotate', ['kid' => $kid]);
    $moved();
    Hub::endVerification($this->kid);
    Hub::must('signport:keys:retire');
    $moved();
    Hub::must('signport:keys:revoke', ['kid' => $kid, '--force' => true]);
    $moved();
    Hub::must('signport:keys:reconcile');
    $moved();
});

it('refuses transitions outside the table without any effect', function (Closure $command): void {
    $pending = Hub::generate();
    $revoked = Hub::generate();
    Hub::must('signport:keys:revoke', ['kid' => $revoked, '--force' => true]);
    $state = fn (): array => [$this->hub->snapshot(), DB::select('SELECT * FROM authorization_signing_keys ORDER BY id')];
    $before = $state();

    [$name, $arguments] = $command($this->kid, $pending, $revoked);
    $this->artisan($name, $arguments)->assertExitCode(1);
    expect($state())->toEqual($before);
})->with([
    'activate beside an active key' => [fn ($active, $pending) => ['signport:keys:activate', ['kid' => $pending]]],
    'rotate to the active key' => [fn ($active) => ['signport:keys:rotate', ['kid' => $active]]],
    'rotate to a revoked key' => [fn ($active, $pending, $revoked) => ['signport:keys:rotate', ['kid' => $revoked]]],
    'rotate to an unknown key' => [fn () => ['signport:keys:rotate', ['kid' => 'k20260101-00000000000000000000']]],
    'rotate to a path' => [fn () => ['signport:keys:rotate', ['kid' => '../manifest']]],
    'revoke an unknown key' => [fn () => ['signport:keys:revoke', ['kid' => 'k20260101-00000000000000000000', '--force' => true]]],
    'quarantine a registered key' => [fn ($active, $pending) => ['signport:keys:quarantine', ['kid' => $pending, '--force' => true]]],
    'quarantine a path' => [fn () => ['signport:keys:quarantine', ['kid' => '..', '--force' => true]]],
    'resume a registered key' => [fn ($active, $pending) => ['signport:keys:generate', ['--resume' => $pending]]],
    'resume a revoked key' => [fn ($active, $pending, $revoked) => ['signport:keys:generate', ['--resume' => $revoked]]],
]);

it('asks before anything irreversible', function (): void {
    $this->artisan('signport:keys:revoke', ['kid' => $this->kid])->expectsConfirmation("Revoke $this->kid permanently?", 'no')->assertExitCode(1);
    expect($this->hub->status($this->kid))->toBe('active')->and(file_exists($this->hub->keyring("revoked/$this->kid")))->toBeFalse();
});

it('only reduces trust outside a usable operating mode', function (): void {
    $pending = Hub::generate();
    config()->set('signport.operating_mode', 'production');

    $this->artisan('signport:keys:generate')->assertExitCode(1);
    $this->artisan('signport:keys:rotate', ['kid' => $pending])->assertExitCode(1);
    expect($this->hub->status($pending))->toBe('pending');
    $this->artisan('signport:keys:revoke', ['kid' => $pending, '--force' => true])->assertExitCode(0);
    expect($this->hub->status($pending))->toBe('revoked');
});

it('adds no trust in the testing mode outside a testing environment', function (): void {
    config()->set('app.env', 'local');
    $before = $this->hub->snapshot();
    $this->artisan('signport:keys:generate')->expectsOutputToContain('outside a testing environment')->assertExitCode(1);
    expect($this->hub->snapshot())->toBe($before);
});

it('publishes at most ten keys', function (): void {
    foreach (range(2, 10) as $ignored) {
        Hub::generate();
    }
    $before = $this->hub->snapshot();
    $this->artisan('signport:keys:generate')->assertExitCode(1);
    expect($this->hub->snapshot())->toBe($before);
});

it('protects signing keys inside the database', function (string $statement): void {
    $old = $this->kid;
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    Hub::endVerification($old);
    Hub::must('signport:keys:retire');
    Hub::generate();
    expect(fn () => DB::statement($statement))->toThrow(PDOException::class);
})->with([
    'revive a retired key' => "UPDATE authorization_signing_keys SET status = 'active', retired_at = NULL WHERE status = 'retired'",
    'two active keys' => "UPDATE authorization_signing_keys SET status = 'active', activated_at = now() WHERE status = 'pending'",
    'rebind' => "UPDATE authorization_signing_keys SET jwk_thumbprint = repeat('A', 43) WHERE status = 'active'",
    'rename' => "UPDATE authorization_signing_keys SET kid = 'x' WHERE status = 'active'",
    'delete' => 'DELETE FROM authorization_signing_keys',
    'truncate' => 'TRUNCATE authorization_signing_keys',
    'private member' => "INSERT INTO authorization_signing_keys (kid, jwk_thumbprint, public_jwk, status, environment) SELECT 'n', repeat('B', 43), public_jwk || '{\"kid\":\"n\",\"d\":\"x\"}', 'pending', environment FROM authorization_signing_keys LIMIT 1",
    'incomplete public key' => "INSERT INTO authorization_signing_keys (kid, jwk_thumbprint, public_jwk, status, environment) VALUES ('n', repeat('B', 43), '{\"kid\":\"n\"}', 'pending', 'testing')",
    'born active' => "INSERT INTO authorization_signing_keys (kid, jwk_thumbprint, public_jwk, status, environment, activated_at) SELECT 'n', repeat('B', 43), public_jwk || '{\"kid\":\"n\"}', 'active', environment, now() FROM authorization_signing_keys LIMIT 1",
]);

it('never signs with a key file that is not the registered one', function (): void {
    $other = Hub::generate();
    copy($this->hub->keyring("keys/$other.pem"), $this->hub->keyring("keys/$this->kid.pem"));
    expect(trust($this->kid))->toBe([false, true, true]);
});

it('drops a cached private key when either change counter moves', function (Closure $change): void {
    $keyring = app(SigningKeyring::class);
    $sign = fn (): string => $keyring->decide(fn (SigningKeyring $keys): string => $keys->signingKey()->kid);
    expect($sign())->toBe($this->kid);
    unlink($this->hub->keyring("keys/$this->kid.pem"));
    expect($sign())->toBe($this->kid);
    $change();
    expect($sign)->toThrow(KeyringUnavailable::class);
})->with([
    'file generation' => [fn () => Hub::files()->advanceGeneration()],
    'database key_generation' => [fn () => DB::update('UPDATE installation SET key_generation = key_generation + 1')],
]);

it('never regenerates a missing private key', function (): void {
    unlink($this->hub->keyring("keys/$this->kid.pem"));
    expect(trust($this->kid))->toBe([false, true, true]);
    $this->artisan('signport:readiness')->assertExitCode(1);
    Hub::must('signport:keys:reconcile');
    expect(file_exists($this->hub->keyring("keys/$this->kid.pem")))->toBeFalse()->and(trust($this->kid)[0])->toBeFalse();
});

it('stops signing but keeps verifying while only the manifest is unreadable', function (): void {
    file_put_contents($this->hub->keyring('manifest.json'), 'x');
    expect(trust($this->kid))->toBe([false, true, true]);
    foreach ([['signport:keys:generate', []], ['signport:keys:revoke', ['kid' => $this->kid, '--force' => true]], ['signport:keys:retire', []]] as [$name, $arguments]) {
        $this->artisan($name, $arguments)->assertExitCode(1);
    }
    Hub::must('signport:keys:reconcile');
    expect(trust($this->kid))->toBe([true, true, true]);
    $this->artisan('signport:readiness')->assertExitCode(0);
});

it('refuses every decision while the change signal or the tombstones cannot be read', function (Closure $damage): void {
    $damage($this->hub, $this->kid);
    $keyring = app(SigningKeyring::class);
    expect(fn () => $keyring->decide(fn ($keys) => $keys->signingKey()))->toThrow(KeyringUnavailable::class)
        ->and(fn () => $keyring->decide(fn ($keys) => $keys->verificationKey($this->kid)))->toThrow(KeyringUnavailable::class)
        ->and(fn () => $keyring->published())->toThrow(KeyringUnavailable::class);
    $this->artisan('signport:readiness')->assertExitCode(1);
})->with('unreadable');

it('reconciles always towards less trust', function (): void {
    $pending = Hub::generate();
    // A tombstone nobody can read, for the active key; a revocation in the database whose tombstone was lost.
    touch($this->hub->keyring("revoked/$this->kid"));
    chmod($this->hub->keyring("revoked/$this->kid"), 0o600);
    Hub::must('signport:keys:revoke', ['kid' => $pending, '--force' => true]);
    unlink($this->hub->keyring("revoked/$pending"));
    unlink($this->hub->keyring('manifest.json'));
    unlink($this->hub->keyring('generation'));

    Hub::must('signport:keys:reconcile');
    expect($this->hub->status($this->kid))->toBe('revoked')
        ->and(Hub::files()->isTombstoned($this->kid))->toBeTrue()->and(Hub::files()->isTombstoned($pending))->toBeTrue()
        ->and(file_exists($this->hub->keyring("keys/$this->kid.pem")))->toBeFalse()
        ->and(trust($this->kid))->toBe([false, false, false])
        ->and(Hub::files()->generation())->toBeGreaterThan(1_000_000);

    // A rebuilt keyring works again with a new key, and never with an old one.
    $new = Hub::generate();
    Hub::must('signport:keys:activate', ['kid' => $new]);
    $this->artisan('signport:readiness')->assertExitCode(0);
});

it('reports an unregistered key and leaves the choice to the operator', function (): void {
    $kid = Hub::generate();
    DB::unprepared('ALTER TABLE authorization_signing_keys DISABLE TRIGGER USER');
    DB::delete('DELETE FROM authorization_signing_keys WHERE kid = ?', [$kid]);
    DB::unprepared('ALTER TABLE authorization_signing_keys ENABLE TRIGGER USER');

    $this->artisan('signport:keys:reconcile')->expectsOutputToContain("unregistered key $kid")->assertExitCode(0);
    $this->artisan('signport:readiness')->assertExitCode(1);
    Hub::must('signport:keys:quarantine', ['kid' => $kid, '--force' => true]);
    $this->artisan('signport:readiness')->assertExitCode(0);
    $this->artisan('signport:keys:generate', ['--resume' => $kid])->assertExitCode(1);
});

it('becomes ready again with a fresh key after an old copy of the keyring', function (): void {
    exec('cp -Rp '.escapeshellarg($this->hub->path('keyring')).' '.escapeshellarg($this->hub->path('copy')));
    $lost = Hub::generate();
    rename($this->hub->path('keyring'), $this->hub->path('current'));
    rename($this->hub->path('copy'), $this->hub->path('keyring'));
    $this->artisan('signport:readiness')->assertExitCode(1);

    Hub::must('signport:keys:revoke', ['kid' => $lost, '--force' => true]);
    Hub::must('signport:keys:reconcile');
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    $this->artisan('signport:readiness')->assertExitCode(0);
});

it('never reads keys over an unprotected connection to a remote database', function (string $command): void {
    $before = $this->hub->snapshot();
    config()->set('database.connections.pgsql.host', 'db.example.test');
    DB::purge();
    try {
        $this->artisan($command)->expectsOutputToContain('verify-full')->assertExitCode(1);
    } finally {
        config()->set('database.connections.pgsql.host', getenv('DB_HOST'));
        DB::purge();
    }
    expect($this->hub->snapshot())->toBe($before);
})->with(['signport:keys:cleanup', 'signport:keys:retire', 'signport:keys:reconcile', 'signport:readiness']);

it('detects an old copy of the keyring', function (): void {
    $copy = $this->hub->path('copy');
    exec('cp -Rp '.escapeshellarg($this->hub->path('keyring')).' '.escapeshellarg($copy));
    $new = Hub::generate();
    Hub::must('signport:keys:rotate', ['kid' => $new]);
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);
    rename($this->hub->path('keyring'), $this->hub->path('current'));
    rename($copy, $this->hub->path('keyring'));

    $this->artisan('signport:readiness')->assertExitCode(1);
    expect(trust($this->kid))->toBe([false, false, false])->and(trust($new)[0])->toBeFalse();
});

it('encrypts private keys under the passphrase file', function (): void {
    file_put_contents($this->hub->path('passphrase'), "correct horse\n");
    chmod($this->hub->path('passphrase'), 0o600);
    config()->set('signport.keyring_passphrase_file', $this->hub->path('passphrase'));
    $kid = Hub::generate();
    expect(file_get_contents($this->hub->keyring("keys/$kid.pem")))->toContain('BEGIN ENCRYPTED PRIVATE KEY');
    Hub::must('signport:keys:rotate', ['kid' => $kid]);
    expect(trust($kid)[0])->toBeTrue();

    foreach (["wrong\n", "\n"] as $passphrase) {
        file_put_contents($this->hub->path('passphrase'), $passphrase);
        expect(trust($kid)[0])->toBeFalse();
    }
});

it('never prints or stores private key material outside its file', function (): void {
    $pem = implode('', array_slice(explode("\n", (string) file_get_contents($this->hub->keyring("keys/$this->kid.pem"))), 1, 1));
    $row = DB::selectOne('SELECT public_jwk::text AS jwk, k::text AS everything FROM authorization_signing_keys k');
    expect(array_keys(json_decode($row->jwk, true)))->not->toContain('d')->and($row->everything)->not->toContain($pem);
    $child = $this->hub->artisan('signport:keys:generate', '-vvv');
    expect($child->output())->not->toContain('PRIVATE');
});

it('knows every state', function (): void {
    expect(array_column(KeyStatus::cases(), 'value'))->toBe(['pending', 'active', 'verify_only', 'retired', 'revoked'])
        ->and(app(SigningKeyring::class)->decide(fn ($keys) => $keys->verificationKey($this->kid)))->toBeInstanceOf(Es256PublicKey::class)
        ->and(app(SigningKeyring::class)->decide(fn ($keys) => $keys->verificationKey('..')))->toBeNull();
});

// Issued authorizations, inserted synthetically: nothing in this build issues one (plan §14.3).

it('does not retire a key while an authorization of it is still issued', function (): void {
    $domain = Domain::tenant();
    $authorization = $domain->authorize($domain->consented());
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    Hub::endVerification($this->kid);

    Hub::must('signport:keys:retire');
    expect($this->hub->status($this->kid))->toBe('verify_only')->and(Domain::events($this->kid))->not->toContain('key.retired');

    DB::table('local_authorizations')->where('id', $authorization)->update(['status' => 'expired', 'expired_at' => Domain::in('0 seconds')]);
    Hub::must('signport:keys:retire');
    expect($this->hub->status($this->kid))->toBe('retired')->and(Domain::events($this->kid))->toContain('key.retired');
});

it('revokes every issued authorization of a revoked key, in batches, once', function (): void {
    $domain = Domain::tenant();
    $version = $domain->version();
    $sealing = Domain::insert('response_sealing_keys', ['status' => 'active']);
    $authorizations = [];
    foreach (range(1, 103) as $i) {
        $authorizations[] = $domain->authorize($domain->consented($domain->request($version)),
            ['sealed_response' => 'sealed', 'sealed_response_key_id' => $sealing]);
    }
    $consumed = $domain->authorize($domain->consented($domain->request($version)));
    DB::table('local_authorizations')->where('id', $consumed)->update([
        'status' => 'consumed', 'consumed_at' => Domain::in('0 seconds'), 'consume_request_id' => $consumed,
    ]);

    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);
    // One command revokes all of them, past the batch size; a second one finds nothing to do.
    expect(DB::table('local_authorizations')->where('status', 'issued')->count())->toBe(0);
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--force' => true]);
    expect(DB::table('local_authorizations')->where('status', 'revoked')->where('revocation_reason', 'key_revoked')
        ->whereNull('sealed_response')->count())->toBe(103)
        ->and(Domain::status('local_authorizations', $consumed))->toBe('consumed')
        ->and(DB::table('audit_events')->where('event_type', 'authorization.revoked')->count())->toBe(103)
        ->and(Domain::events($this->kid))->toBe(['key.generated', 'key.activated', 'key.revoked'])
        ->and(Domain::events($authorizations[0]))->toBe(['authorization.revoked']);
});

it('finishes a revocation that stopped before its authorizations', function (string $command): void {
    $domain = Domain::tenant();
    $authorization = $domain->authorize($domain->consented());
    $revoke = $this->hub->killedAt('revoke:committed', 'signport:keys:revoke', $this->kid, '--force');
    expect($revoke->wait())->toBe(137)
        ->and($this->hub->status($this->kid))->toBe('revoked')
        ->and(Domain::status('local_authorizations', $authorization))->toBe('issued');

    Hub::must($command, $command === 'signport:keys:reconcile' ? [] : ['kid' => $this->kid, '--force' => true]);
    expect(Domain::status('local_authorizations', $authorization))->toBe('revoked')
        ->and(Domain::events($this->kid))->toBe(['key.generated', 'key.activated', 'key.revoked']);
    // The keyring and the database still agree on the generation: a new key works.
    Hub::must('signport:keys:activate', ['kid' => $new = Hub::generate()]);
    expect(trust($new))->toBe([true, true, true]);
})->with(['signport:keys:reconcile', 'signport:keys:revoke']);
