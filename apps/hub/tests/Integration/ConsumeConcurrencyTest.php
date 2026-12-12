<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Engine\IntegrityIncidents;
use App\Domain\LocalAuthorization\ExpireAuthorizations;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\AuthoritySuspension;
use App\Infrastructure\Database\Locks;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/** A6a: the lock matrix, the commit outcomes and revocation under rotation, in separate database sessions. */
const RECORD_KEY = 'synthetic-revocation-key-0002';

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('consuming');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
    $this->issued = Consumption::issued($this->domain);
});

afterEach(function (): void {
    $this->hub->destroy();
});

/**
 * @param  array<string, mixed>  $task
 * @param  array<string, string>  $environment
 */
function contender(array $task, array $environment = []): Child
{
    return test()->hub->child(['PGAPPNAME' => 'consumer', ...$environment], base_path('tests/Support/consume-child.php'), 'once',
        (string) json_encode($task));
}

/** @param array<string, string> $faults */
function consumer(array $faults = [], array $environment = [], int $seconds = 8): Child
{
    return contender(['body' => test()->issued->body(), 'faults' => $faults, 'seconds' => $seconds], $environment);
}

/** @param array<string, string> $faults */
function revoker(?string $key, array $faults = []): Child
{
    return contender(['revoke' => [test()->domain->user, test()->issued->authorization, $key], 'faults' => $faults]);
}

/** Until a session of a contender waits for a lock. */
function untilBlocked(): void
{
    for ($i = 0; $i < 300; $i++) {
        // The activity view is otherwise frozen for the caller's transaction.
        DB::select('SELECT pg_stat_clear_snapshot()');
        if (DB::scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'consumer' AND wait_event_type = 'Lock'") > 0) {
            return;
        }
        usleep(5_000);
    }
    throw new RuntimeException('no contender waits for a lock');
}

/** @return array{string, int} the durable status and the successful-consumption audit events */
function outcome(): array
{
    return [DB::table('local_authorizations')->where('id', test()->issued->authorization)->value('status'),
        DB::table('audit_events')->where('event_type', 'authorization.consumed')->count()];
}

function held(array $faults = ['consume:decided' => 'pause']): Child
{
    $child = consumer($faults);
    expect($child->line())->toBe('reached '.array_search('pause', $faults, true));

    return $child;
}

// ---- the lock matrix (plan §12.3, §12.4) ----

it('serializes two consumptions of one token: one success, then REPLAY', function (): void {
    $first = held();
    $second = consumer();
    untilBlocked();
    $first->send('go');

    expect($first->line())->toStartWith('ok ')->and($second->line())->toStartWith('refused REPLAY')->and(outcome())->toBe(['consumed', 1]);
});

it('makes a revocation wait for the consumption, which then conflicts', function (): void {
    $first = held();
    $revocation = revoker(RECORD_KEY);
    untilBlocked();
    $first->send('go');

    expect($first->line())->toStartWith('ok ')->and($revocation->line())->toBe('refused conflict')->and(outcome())->toBe(['consumed', 1]);
});

it('refuses a consumption that waited for a revocation', function (): void {
    $revocation = revoker(null, ['revoke:decided' => 'pause']);
    expect($revocation->line())->toBe('reached revoke:decided');
    $late = consumer();
    untilBlocked();
    $revocation->send('go');

    expect($revocation->line())->toStartWith('ok ')->and($late->line())->toStartWith('refused AUTHORIZATION_REVOKED')
        ->and(outcome())->toBe(['revoked', 0]);
});

it('makes cancellation, withdrawal and suspension wait for the consumption', function (Closure $change, string $attempt): void {
    $first = held();

    expect(fn () => $change($this))->toThrow(Exception::class);
    $first->send('go');
    expect($first->line())->toStartWith('ok ')->and(outcome())->toBe(['consumed', 1])
        ->and(Domain::status('signing_attempts', $this->issued->attempt))->toBe($attempt);
})->with([
    'attempt cancellation' => [fn ($t) => app(SigningWorkflow::class)->cancelAttempt($t->domain->actor(), $t->issued->attempt), 'signing'],
    'consent withdrawal' => [fn ($t) => app(Consents::class)->withdraw($t->domain->actor(), $t->issued->attempt), 'signing'],
    'membership suspension' => [fn ($t) => app(AuthoritySuspension::class)->suspend('membership', $t->domain->membership), 'signing'],
]);

it('refuses a consumption after cancellation, withdrawal, suspension or supersession', function (Closure $change): void {
    $change($this);

    expect(consumer()->line())->toStartWith('refused AUTHORIZATION_REVOKED')->and(outcome()[1])->toBe(0);
})->with([
    'attempt cancellation' => [fn ($t) => app(SigningWorkflow::class)->cancelAttempt($t->domain->actor(), $t->issued->attempt)],
    'consent withdrawal' => [fn ($t) => app(Consents::class)->withdraw($t->domain->actor(), $t->issued->attempt)],
    'membership suspension' => [fn ($t) => app(AuthoritySuspension::class)->suspend('membership', $t->domain->membership)],
    'supersession' => [function ($t): void {
        Issuance::answer($t->issued->attempt);
        app(IssueAuthorization::class)->issue($t->domain->user, $t->issued->attempt, null);
    }],
]);

it('serializes a reissuance behind the consumption, which then refuses it', function (): void {
    Issuance::answer($this->issued->attempt);
    $environment = ['ENGINE_BASE_URL' => TransportFixture::get()->url(), 'ENGINE_SERVICE_TOKEN' => Dispatch::TOKEN, 'PGAPPNAME' => 'consumer'];
    $first = held();
    $issuer = $this->hub->child($environment, base_path('tests/Support/issue-child.php'), $this->domain->user, $this->issued->attempt, '-');
    untilBlocked();
    $first->send('go');

    expect($first->line())->toStartWith('ok ')->and($issuer->line())->toBe('refused ATTEMPT_NOT_ACTIVE')
        ->and(DB::table('local_authorizations')->count())->toBe(1);
});

it('holds the keyring fence through the commit against rotation and revocation', function (array $command, string $status): void {
    $arguments = array_map(fn (string $argument): string => $argument === '{kid}' ? $this->kid : $argument, $command);
    if ($command[0] === 'signport:keys:rotate') {
        $arguments[] = Hub::generate(); // before the fence is held
    }
    $first = held();
    $administration = $this->hub->artisan(...$arguments);
    usleep(700_000);
    expect($administration->isRunning())->toBeTrue()->and($this->hub->status($this->kid))->toBe('active');
    $first->send('go');

    expect($first->line())->toStartWith('ok ')->and($administration->wait())->toBe(0)
        ->and($this->hub->status($this->kid))->toBe($status)->and(outcome())->toBe(['consumed', 1]);
})->with([
    'rotation' => [['signport:keys:rotate'], 'verify_only'],
    'revocation' => [['signport:keys:revoke', '{kid}', '--reason=compromise', '--force'], 'revoked'],
]);

it('still consumes under a superseded key inside its window', function (): void {
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);

    expect(consumer()->line())->toStartWith('ok ')->and(outcome())->toBe(['consumed', 1]);
});

it('materializes one expiry between the sweeper and a consumption', function (): void {
    DB::unprepared('ALTER TABLE local_authorizations DISABLE TRIGGER USER');
    DB::update("UPDATE local_authorizations SET issued_at = clock_timestamp() - interval '200 seconds', not_before = clock_timestamp() - interval '200 seconds', "
        ."expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$this->issued->authorization]);
    DB::unprepared('ALTER TABLE local_authorizations ENABLE TRIGGER USER');

    DB::beginTransaction();
    DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR NO KEY UPDATE', [$this->issued->attempt]);
    $late = consumer();
    untilBlocked();
    DB::rollBack();
    app(ExpireAuthorizations::class)->run();

    expect($late->line())->toStartWith('refused AUTHORIZATION_EXPIRED')->and(outcome())->toBe(['expired', 0])
        ->and(DB::table('audit_events')->where('event_type', 'authorization.expired')->count())->toBe(1);
});

it('orders a global incident after or before a consumption, never between', function (): void {
    $later = Consumption::issued(Domain::tenant('after-the-incident'));
    $record = fn () => Locks::decision(DB::connection(), fn () => app(IntegrityIncidents::class)
        ->record('global_divergence', 'synthetic', null, null, [], []), writeInstallation: true);
    $first = held();
    expect($record)->toThrow(Exception::class); // L1: waits for the consumption
    $first->send('go');
    expect($first->line())->toStartWith('ok ');
    $record();

    expect(contender(['body' => $later->body()])->line())->toBe('refused SERVICE_UNAVAILABLE service_gate')->and(outcome())->toBe(['consumed', 1]);
});

it('answers 503 and changes nothing when a row lock or the keyring fence cannot be taken in time', function (): void {
    DB::beginTransaction();
    DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR NO KEY UPDATE', [$this->issued->attempt]);
    expect(consumer()->line())->toBe('refused SERVICE_UNAVAILABLE database');
    DB::rollBack();

    $lock = fopen($this->hub->keyring('.lock'), 'r+');
    flock($lock, LOCK_EX);
    expect(consumer()->line())->toBe('error App\Infrastructure\Cryptography\Keyring\KeyringUnavailable');
    flock($lock, LOCK_UN);

    expect(outcome())->toBe(['issued', 0]);
});

it('rolls a revocation back as a deadlock victim or on a lock timeout, and answers unavailable', function (bool $deadlock): void {
    DB::beginTransaction();
    $deadlock
        ? DB::select('SELECT 1 FROM local_authorizations WHERE id = ? FOR UPDATE', [$this->issued->authorization])
        : DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$this->issued->attempt]);
    $revocation = revoker(null);
    untilBlocked();
    if ($deadlock) {
        // Each waiter checks for a deadlock once, 1 s into its own wait: keep the two checks well apart.
        usleep(500_000);
        DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$this->issued->attempt]);
        DB::rollBack();
    }

    expect($revocation->line())->toBe('refused unavailable');
    if (! $deadlock) {
        DB::rollBack();
    }
    expect(outcome())->toBe(['issued', 0])->and(DB::table('audit_events')->where('event_type', 'authorization.revoked')->count())->toBe(0);
})->with(['deadlock' => [true], 'lock timeout' => [false]]);

it('commits nothing when the worker dies or fails before the commit', function (): void {
    expect(consumer(['consume:decided' => 'abort'])->line())->toBe('error RuntimeException')->and(outcome())->toBe(['issued', 0]);

    $dying = held();
    $dying->kill();
    $dying->wait();

    expect(consumer()->line())->toStartWith('ok ')->and(outcome())->toBe(['consumed', 1]);
});

// ---- commit outcomes (plan §12.2, AC-10) ----

it('recovers its own success when the COMMIT reply is lost', function (): void {
    expect(consumer(['consume:committed' => 'lost'])->line())->toStartWith('ok ')->and(outcome())->toBe(['consumed', 1]);
});

it('recovers its own success through a proxy that swallows the COMMIT reply', function (): void {
    $settings = DB::connection()->getConfig();
    $proxy = new Child([(string) (getenv('SIGNPORT_ENGINE_PYTHON') ?: 'python3'), base_path('tests/Support/commit_proxy.py'),
        (string) $settings['host'], (string) $settings['port']], ['PATH' => (string) getenv('PATH')]);
    $port = $proxy->line();

    $child = consumer(environment: ['DB_HOST' => '127.0.0.1', 'DB_PORT' => $port, 'DB_SSLMODE' => 'disable']);
    $line = $child->line();
    $proxy->kill();

    expect($line)->toStartWith('ok ')->and(outcome())->toBe(['consumed', 1]);
});

it('reports not consumed when the session ends before the COMMIT', function (): void {
    $first = held();
    DB::select("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'consumer'");
    $first->send('go');

    expect($first->line())->toBe('refused SERVICE_UNAVAILABLE consume_not_committed')->and(outcome())->toBe(['issued', 0]);
});

it('answers REPLAY when another execution consumed it while the outcome was unknown', function (): void {
    $first = held(['consume:decided' => 'pause', 'consume:resolving' => 'pause']);
    DB::select("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'consumer'");
    $first->send('go');
    expect($first->line())->toBe('reached consume:resolving')->and(consumer()->line())->toStartWith('ok ');
    $first->send('go');

    expect($first->line())->toBe('refused REPLAY consumed_by_another')->and(outcome())->toBe(['consumed', 1]);
});

it('does not claim success when the database history cannot be matched', function (string $change): void {
    $first = held(['consume:committed' => 'lost', 'consume:resolving' => 'pause']);
    // Order of the checkpoints: the reply is lost after the commit, then the resolution pauses.
    DB::unprepared('SET session_replication_role = replica');
    DB::unprepared($change);
    DB::unprepared('SET session_replication_role = origin');
    $first->send('go');

    expect($first->line())->toBe('refused SERVICE_UNAVAILABLE consume_outcome_unknown')
        ->and(DB::selectOne("SELECT result FROM audit_events WHERE event_type = 'authorization.consume_outcome_unknown'")?->result)->toBe('unknown');
})->with([
    'another recovery identity' => ['UPDATE installation SET recovery_id = uuidv7()'],
    'another restore epoch' => ['UPDATE installation SET restore_epoch = restore_epoch + 1, recovery_id = uuidv7()'],
    'the row is missing' => ['DELETE FROM local_authorizations'],
]);

it('answers 503 for a success that arrives after the response deadline', function (array $faults): void {
    $first = consumer($faults, seconds: 1);
    expect($first->line())->toStartWith('reached ');
    usleep(1_100_000);
    $first->send('go');

    expect($first->line())->toBe('refused SERVICE_UNAVAILABLE consume_response_late')->and(outcome()[0])->toBe('consumed');
})->with([
    'confirmed commit' => [['consume:committed' => 'pause']],
]);

// ---- revocation under HMAC rotation (R4-01, AC-48) ----

it('holds F0 through a keyed revocation, so secret administration waits and no second record appears', function (Closure $command): void {
    $arguments = $command();
    $first = revoker(RECORD_KEY, ['revoke:decided' => 'pause']);
    expect($first->line())->toBe('reached revoke:decided');
    $administration = $this->hub->artisan(...$arguments);
    usleep(700_000);
    expect($administration->isRunning())->toBeTrue();
    $first->send('go');
    $body = $first->line();
    expect($body)->toStartWith('ok ')->and($administration->wait())->toBe(0);

    expect(revoker(RECORD_KEY)->line())->toBe($body)
        ->and(DB::table('idempotency_records')->where('scope', 'revoke')->count())->toBeLessThanOrEqual(1);
})->with([
    'rotation' => [fn () => ['signport:secrets:rotate', 'hmac']],
    'destruction' => [function () {
        $old = DB::scalar("SELECT id FROM idempotency_hmac_keys WHERE status = 'active'");
        app(SecretAdministration::class)->rotate(SecretKind::Hmac);

        return ['signport:secrets:destroy', 'hmac', $old];
    }],
    'compromise purge' => [fn () => ['signport:secrets:compromise', '--force']],
]);

it('answers 503 and changes nothing when a keyed revocation cannot take F0', function (): void {
    $lock = fopen($this->hub->keyring('.lock'), 'r+');
    flock($lock, LOCK_EX);

    expect(revoker(RECORD_KEY)->line())->toBe('error App\Infrastructure\Cryptography\Keyring\KeyringUnavailable')
        ->and(outcome())->toBe(['issued', 0]);
    // Without a key there is no HMAC lookup, so no F0.
    expect(revoker(null)->line())->toStartWith('ok ');
    flock($lock, LOCK_UN);
});
