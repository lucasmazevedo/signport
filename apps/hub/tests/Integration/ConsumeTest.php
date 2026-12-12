<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\LocalAuthorization\ConsumeRefusal;
use App\Domain\LocalAuthorization\DecisionClock;
use App\Domain\LocalAuthorization\ExpireAuthorizations;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Refusal;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Jws\JwsSigner;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

/** A6a: atomic consumption, its classification and revocation (plan §9.3, §12, §13). PostgreSQL, scripted Engine. */
const CLIENT_KEY = 'synthetic-revocation-key-0001';

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('consume');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** A state no code path produces, to prove that a decision does not rely on it being impossible. */
function force(string $table, string $sql, array $bindings = []): void
{
    DB::unprepared("ALTER TABLE $table DISABLE TRIGGER USER");
    DB::statement($sql, $bindings);
    DB::unprepared("ALTER TABLE $table ENABLE TRIGGER USER");
}

function state(Consumption $issued): string
{
    return DB::table('local_authorizations')->where('id', $issued->authorization)->value('status');
}

function count_events(string $type): int
{
    return DB::table('audit_events')->where('event_type', $type)->count();
}

/** A token the active key signs over these claims: another signature, the same or altered content. */
function resign(array $claims): string
{
    $object = StrictJson::decode((string) json_encode($claims, JSON_UNESCAPED_SLASHES), JsonProfile::generic(1 << 16));

    return app(SigningKeyring::class)->decide(fn (SigningKeyring $keys): string => app(JwsSigner::class)->sign($object, $keys->signingKey()));
}

/** The other valid ECDSA signature of the same signing input: (r, n − s). */
function mirrored(string $jws): string
{
    [$header, $payload, $signature] = explode('.', $jws);
    $bytes = (string) base64_decode(strtr($signature, '-_', '+/'), true);
    $order = (string) hex2bin('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    $s = substr($bytes, 32);
    $difference = '';
    $borrow = 0;
    for ($i = 31; $i >= 0; $i--) {
        $value = ord($order[$i]) - ord($s[$i]) - $borrow;
        $borrow = $value < 0 ? 1 : 0;
        $difference = chr($value + 256 * $borrow).$difference;
    }

    return "$header.$payload.".rtrim(strtr(base64_encode(substr($bytes, 0, 32).$difference), '+/', '-_'), '=');
}

it('consumes once: the response, the attempt, the sealed response and one audit event', function (): void {
    $issued = Consumption::issued($this->domain, 'synthetic-issuance-key-0001');
    expect(DB::table('local_authorizations')->value('sealed_response'))->not->toBeNull();

    $body = json_decode($issued->consume(), true);

    expect($body)->toBe(['attempt_id' => $issued->attempt, 'authorization_id' => $issued->authorization,
        'consumed_at' => $body['consumed_at'], 'jti' => $issued->claims()['jti'], 'status' => 'consumed'])
        ->and(app(SchemaValidator::class)->accepts('authorization/api.schema.json#/$defs/ConsumeAuthorizationResponse',
            StrictJson::decode((string) json_encode($body), JsonProfile::generic(4096))))->toBeTrue();
    $row = DB::table('local_authorizations')->where('id', $issued->authorization)->first();
    expect($row->status)->toBe('consumed')->and($row->consumed_at)->not->toBeNull()->and($row->consume_request_id)->not->toBeNull()
        ->and($row->sealed_response)->toBeNull()->and(Domain::status('signing_attempts', $issued->attempt))->toBe('signing')
        ->and(Domain::events($issued->authorization))->toBe(['authorization.issued', 'authorization.consumed']);
    $event = DB::selectOne("SELECT actor_type, actor_id, details->>'source_prefix' AS source FROM audit_events WHERE event_type = 'authorization.consumed'");
    expect([$event->actor_type, $event->actor_id, $event->source])->toBe(['capability', null, '192.0.2.0/24']);
});

it('answers REPLAY to every later execution and never records a second success', function (): void {
    $issued = Consumption::issued($this->domain);
    $issued->consume();

    expect($issued->refusal()->refusal)->toBe(ConsumeRefusal::Replay)
        ->and($issued->refusal()->phase)->toBe('2a')
        ->and(count_events('authorization.consumed'))->toBe(1)
        ->and(count_events('authorization.consume_refused'))->toBe(2);
    // A consumed attempt never receives another usable authorization (I-4).
    expect(fn () => app(IssueAuthorization::class)->issue($this->domain->user, $issued->attempt, null))->toThrow(Exception::class)
        ->and(DB::table('local_authorizations')->count())->toBe(1);
});

it('identifies the authorization by its claims, not by the signature (RS-08, AC-47)', function (string $variant): void {
    $issued = Consumption::issued($this->domain);
    $other = $issued->with($variant === 'mirrored' ? mirrored($issued->jws) : resign($issued->claims()));
    expect($other->jws)->not->toBe($issued->jws)->and($other->claims())->toBe($issued->claims());

    $body = json_decode($other->consume(), true);

    expect($body['authorization_id'])->toBe($issued->authorization)->and($issued->refusal()->refusal)->toBe(ConsumeRefusal::Replay)
        ->and(count_events('authorization.consumed'))->toBe(1)->and(DB::table('local_authorizations')->count())->toBe(1);
})->with(['mirrored', 'signed again']);

it('answers the same 401 for every failure before the persisted lookup, changing nothing', function (Closure $damage, string $phase): void {
    $issued = Consumption::issued($this->domain);
    [$token, $override] = $damage($issued, $this);

    $refused = $token->refusal($override);

    expect($refused->refusal)->toBe(ConsumeRefusal::Invalid)->and($refused->phase)->toBe($phase)
        ->and($refused->authorizationId)->toBeNull()->and(state($issued))->toBe('issued');
})->with([
    'not a token' => [fn (Consumption $c) => [$c, ['authorization' => 'aaaaaaaa.bbbbbbbb.cccccccc']], '1a'],
    'altered signature' => [fn (Consumption $c) => [$c, ['authorization' => substr_replace($c->jws, $c->jws[-20] === 'A' ? 'B' : 'A', -20, 1)]], '1d'],
    'another attempt echoed' => [fn (Consumption $c) => [$c, ['attempt_id' => (string) Str::uuid()]], '1e'],
    'another certificate echoed' => [fn (Consumption $c) => [$c, ['certificate_sha256' => str_repeat('0', 64)]], '1e'],
    'another digest echoed' => [fn (Consumption $c) => [$c, ['signed_attributes_digest_b64' => base64_encode(hash('sha256', 'x', true))]], '1e'],
    'signed for another issuer' => [fn (Consumption $c) => [$c->with(resign([...$c->claims(), 'iss' => 'https://other.example.test'])), []], '1e'],
    'signed, never persisted' => [fn (Consumption $c) => [$c->with(resign([...$c->claims(), 'jti' => (string) Str::uuid()])), []], '1f'],
    'same jti, other claims' => [fn (Consumption $c) => [$c->with(resign([...$c->claims(), 'exp' => $c->claims()['exp'] - 1])), []], '1f'],
    // AC-17: the command died after the tombstone and before the database commit; the key still reads active.
    'tombstoned key' => [function (Consumption $c, $test) {
        $test->hub->killedAt('revoke:tombstone', 'signport:keys:revoke', $test->kid, '--reason=compromise', '--force')->wait();
        expect($test->hub->status($test->kid))->toBe('active');

        return [$c, []];
    }, '1c'],
    'key past its verification window' => [function (Consumption $c, $test) {
        Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
        Hub::endVerification($test->kid);

        return [$c, []];
    }, '1c'],
]);

it('refuses a revoked key at 1c, before any state', function (): void {
    $issued = Consumption::issued($this->domain);
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);

    expect($issued->refusal()->refusal)->toBe(ConsumeRefusal::Invalid)->and($issued->refusal()->phase)->toBe('1c');
});

it('classifies every ineligibility after proof of possession (plan §12.1)', function (
    Closure $damage,
    ConsumeRefusal $expected,
    string $phase,
    string $after,
): void {
    $issued = Consumption::issued($this->domain);
    $damage($issued, $this);

    $refused = $issued->refusal();

    expect([$refused->refusal, $refused->phase])->toBe([$expected, $phase])->and($refused->authorizationId)->toBe($issued->authorization)
        ->and(state($issued))->toBe($after)->and(count_events('authorization.consumed'))->toBe(0)
        ->and(DB::table('local_authorizations')->whereNotNull('consume_request_id')->count())->toBe(0);
})->with([
    'revoked, then expired too' => [fn (Consumption $c) => force('local_authorizations',
        "UPDATE local_authorizations SET status = 'revoked', revoked_at = clock_timestamp(), revocation_reason = 'security', sealed_response = NULL, "
        ."sealed_response_key_id = NULL, issued_at = clock_timestamp() - interval '200 seconds', not_before = clock_timestamp() - interval '200 seconds', "
        ."expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$c->authorization]), ConsumeRefusal::Revoked, '2b', 'revoked'],
    'database clock behind the issuance' => [fn (Consumption $c) => force('local_authorizations',
        "UPDATE local_authorizations SET issued_at = clock_timestamp() + interval '30 seconds', expires_at = clock_timestamp() + interval '90 seconds' WHERE id = ?",
        [$c->authorization]), ConsumeRefusal::Unavailable, '2c', 'issued'],
    'at or past exp' => [fn (Consumption $c) => force('local_authorizations',
        "UPDATE local_authorizations SET issued_at = clock_timestamp() - interval '200 seconds', not_before = clock_timestamp() - interval '200 seconds', "
        .'expires_at = clock_timestamp() WHERE id = ?', [$c->authorization]), ConsumeRefusal::Expired, '2d', 'expired'],
    'before nbf' => [fn (Consumption $c) => force('local_authorizations',
        "UPDATE local_authorizations SET not_before = clock_timestamp() + interval '60 seconds' WHERE id = ?", [$c->authorization]),
        ConsumeRefusal::Expired, '2d', 'issued'],
    'suspended user' => [fn (Consumption $c, $t) => force('users', "UPDATE users SET status = 'suspended' WHERE id = ?", [$t->domain->user]),
        ConsumeRefusal::Revoked, '2e', 'revoked'],
    'suspended tenant' => [fn (Consumption $c, $t) => force('tenants', "UPDATE tenants SET status = 'suspended' WHERE id = ?", [$t->domain->tenant]),
        ConsumeRefusal::Revoked, '2e', 'revoked'],
    'revoked membership' => [fn (Consumption $c, $t) => force('tenant_memberships', "UPDATE tenant_memberships SET status = 'revoked' WHERE id = ?",
        [$t->domain->membership]), ConsumeRefusal::Revoked, '2e', 'revoked'],
    // The foreign keys are suspended: no statement of this build can produce such a row.
    'another restore epoch' => [function (Consumption $c): void {
        DB::unprepared('SET session_replication_role = replica');
        DB::update('UPDATE local_authorizations SET restore_epoch = restore_epoch + 1 WHERE id = ?', [$c->authorization]);
        DB::unprepared('SET session_replication_role = origin');
    }, ConsumeRefusal::AttemptNotActive, '2f', 'revoked'],
    'cancelled attempt' => [fn (Consumption $c) => force('signing_attempts',
        "UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp() WHERE id = ?", [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2g', 'issued'],
    'held attempt' => [fn (Consumption $c) => force('signing_attempts', 'UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2g', 'issued'],
    'expired attempt' => [fn (Consumption $c) => force('signing_attempts',
        "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2g', 'issued'],
    'other integrity generation' => [fn () => DB::update('UPDATE installation SET integrity_generation = integrity_generation + 1'),
        ConsumeRefusal::AttemptNotActive, '2g', 'issued'],
    'uncleared attempt incident' => [fn (Consumption $c, $t) => DB::transaction(fn () => app(AttemptOutcomes::class)
        ->openIncident($t->domain->tenant, $c->attempt, 'immutable_divergence')), ConsumeRefusal::AttemptNotActive, '2g', 'issued'],
    'request no longer open' => [fn (Consumption $c) => force('signing_requests',
        "UPDATE signing_requests SET status = 'cancelled' WHERE id = (SELECT signing_request_id FROM signing_attempts WHERE id = ?)", [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2h', 'issued'],
    'withdrawn consent' => [fn (Consumption $c) => force('consents', 'UPDATE consents SET withdrawn_at = clock_timestamp() WHERE attempt_id = ?', [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2i', 'issued'],
    'expired preparation' => [fn (Consumption $c) => force('engine_preparations',
        "UPDATE engine_preparations SET expires_at = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$c->attempt]),
        ConsumeRefusal::AttemptNotActive, '2j', 'issued'],
]);

it('audits damaged consent as an integrity failure and opens an incident', function (): void {
    $issued = Consumption::issued($this->domain);
    force('consents', "UPDATE consents SET manifest_enc = convert_to('damaged', 'UTF8') WHERE attempt_id = ?", [$issued->attempt]);

    expect($issued->refusal()->reason)->toBe('consent_damaged')
        ->and(DB::table('engine_integrity_incidents')->where('attempt_id', $issued->attempt)->value('kind'))->toBe('consent_integrity')
        ->and(count_events('authorization.integrity_failed'))->toBe(1)
        ->and($issued->refusal()->phase)->toBe('2g');
});

it('is unavailable while the service cannot decide, revealing nothing', function (Closure $damage): void {
    $issued = Consumption::issued($this->domain);
    $damage($this);

    try {
        $issued->consume();
        $this->fail('consumed');
    } catch (Exception $refused) {
        expect($refused)->toBeInstanceOf(ActionRefused::class);
    }
    expect(state($issued))->toBe('issued');
})->with([
    'recovering' => [fn () => DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7(), restore_epoch = 1")],
    'missing journal' => [fn ($t) => unlink($t->hub->path('recovery/journal.json'))],
]);

it('is unavailable under a global incident or unreadable keyring metadata (AC-18)', function (Closure $damage): void {
    $issued = Consumption::issued($this->domain);
    $damage($this);

    expect(fn () => $issued->consume())->toThrow(Exception::class)->and(state($issued))->toBe('issued')
        ->and(count_events('authorization.consumed'))->toBe(0);
})->with([
    'global incident' => [fn () => DB::insert('INSERT INTO engine_integrity_incidents (incident_key, scope, kind, status, opened_integrity_generation, detected_at) '
        ."VALUES (repeat('a', 64), 'global', 'global_divergence', 'open', 0, clock_timestamp())")],
    'generation file' => [fn ($t) => file_put_contents($t->hub->keyring('generation'), '{}')],
    'replaced lock file' => [function ($t): void {
        rename($t->hub->keyring('.lock'), $t->hub->keyring('.lock.old'));
    }],
]);

it('materializes expiry once and keeps it terminal', function (): void {
    $issued = Consumption::issued($this->domain);
    force('local_authorizations', "UPDATE local_authorizations SET issued_at = clock_timestamp() - interval '200 seconds', "
        ."not_before = clock_timestamp() - interval '200 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$issued->authorization]);

    expect($issued->refusal()->refusal)->toBe(ConsumeRefusal::Expired)->and($issued->refusal()->refusal)->toBe(ConsumeRefusal::Expired)
        ->and(app(ExpireAuthorizations::class)->run())->toBe(0)->and(count_events('authorization.expired'))->toBe(1);
});

it('keeps the token and the claims out of logs and audit details (AC-24)', function (): void {
    $logged = '';
    Event::listen(MessageLogged::class, function (MessageLogged $event) use (&$logged): void {
        $logged .= $event->message.json_encode($event->context);
    });
    $issued = Consumption::issued($this->domain);
    $issued->refusal(['attempt_id' => (string) Str::uuid()]);
    $issued->consume();
    $issued->refusal();

    $audit = json_encode(DB::select('SELECT details::text FROM audit_events'));
    foreach ([...explode('.', $issued->jws), $issued->claims()['signed_attributes_digest_b64']] as $secret) {
        expect($logged)->not->toContain($secret)->and($audit)->not->toContain($secret);
    }
});

it('advances the clock mark after a commit without reading the database', function (): void {
    $clock = new DecisionClock(DB::connection());
    DB::enableQueryLog();
    $clock->advance(1);

    expect(DB::getQueryLog())->toBe([])->and($clock->regressed(0))->toBeFalse();
});

it('leaves no resolution session holding locks when the row cannot be locked', function (): void {
    $issued = Consumption::issued($this->domain);
    config()->set('database.connections.blocker', config('database.connections.'.config('database.default')));
    app()->instance(Checkpoints::class, new class($issued->authorization) implements Checkpoints
    {
        public function __construct(private readonly string $authorization) {}

        public function reached(string $point): void
        {
            if ($point === 'consume:committed') {
                throw new PDOException('the connection was lost');
            }
            if ($point === 'consume:resolving') {
                DB::connection('blocker')->beginTransaction();
                DB::connection('blocker')->select('SELECT 1 FROM local_authorizations WHERE id = ? FOR NO KEY UPDATE', [$this->authorization]);
            }
        }
    });

    expect($issued->refusal()->reason)->toBe('consume_outcome_unknown');
    DB::select('SELECT pg_stat_clear_snapshot()');
    expect(DB::scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle in transaction (aborted)'"))->toBe(0);
    DB::connection('blocker')->rollBack();
});

// ---- revocation (plan §13, AC-14) ----

function revoke(Consumption $issued, ?string $key = null, string $label = 'user_cancelled', ?string $user = null): array
{
    return json_decode(app(RevokeAuthorization::class)->revoke($user ?? test()->domain->user, $issued->authorization, $label, $key), true);
}

it('revokes an issued authorization once and repeats the status afterwards', function (): void {
    $issued = Consumption::issued($this->domain);

    $first = revoke($issued, label: 'security');
    $second = revoke($issued);

    expect($first)->toBe($second)->and($first['status'])->toBe('revoked')->and($first['revoked_at'])->not->toBeNull()
        ->and($first['consumed_at'])->toBeNull()->and(array_keys($first))->toBe(['attempt_id', 'authorization_id', 'consumed_at',
            'expires_at', 'issued_at', 'revoked_at', 'status'])
        ->and(DB::table('local_authorizations')->value('revocation_reason'))->toBe('user_cancelled')
        ->and(DB::table('local_authorizations')->value('sealed_response'))->toBeNull()
        ->and(count_events('authorization.revoked'))->toBe(1)
        ->and(DB::selectOne("SELECT details->>'reason' AS reason, actor_type FROM audit_events WHERE event_type = 'authorization.revoked'"))
        ->toEqual((object) ['reason' => 'security', 'actor_type' => 'user'])
        ->and($issued->refusal()->refusal)->toBe(ConsumeRefusal::Revoked);
});

it('answers expired with 200 and refuses to revoke a consumed authorization', function (): void {
    $expired = Consumption::issued($this->domain);
    force('local_authorizations', "UPDATE local_authorizations SET issued_at = clock_timestamp() - interval '200 seconds', "
        ."not_before = clock_timestamp() - interval '200 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$expired->authorization]);
    expect(revoke($expired)['status'])->toBe('expired')->and(count_events('authorization.revoked'))->toBe(0);

    $consumed = Consumption::issued($this->domain);
    $consumed->consume();
    try {
        revoke($consumed, CLIENT_KEY);
        $this->fail('revoked');
    } catch (DomainRefused $refused) {
        expect($refused->refusal)->toBe(Refusal::Conflict);
    }
    expect(state($consumed))->toBe('consumed')->and(DB::table('idempotency_records')->count())->toBe(0);
});

it('shows an authorization only to its signer', function (): void {
    $issued = Consumption::issued($this->domain);
    $other = Domain::user('other@example.test');
    Domain::member($this->domain->tenant, $other, 'admin');

    expect(fn () => revoke($issued, user: $other))->toThrow(DomainRefused::class, 'not found')->and(state($issued))->toBe('issued');
});

it('keeps one record per client key and refuses another request under it', function (): void {
    $issued = Consumption::issued($this->domain);
    expect(revoke($issued, CLIENT_KEY))->toBe(revoke($issued, CLIENT_KEY))
        ->and(DB::table('idempotency_records')->where('scope', 'revoke')->count())->toBe(1);

    foreach ([[$issued, 'security'], [Consumption::issued($this->domain), 'user_cancelled']] as [$target, $label]) {
        try {
            revoke($target, CLIENT_KEY, $label);
            $this->fail('accepted');
        } catch (DomainRefused $refused) {
            expect($refused->refusal)->toBe(Refusal::IdempotencyConflict);
        }
    }
});
