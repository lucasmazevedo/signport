<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Audit\AuditRetention;
use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Storage\OriginalStorage;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Postgres;

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
});

afterEach(function (): void {
    $this->hub->destroy();
});

function domainRefusal(Closure $action): ?Refusal
{
    try {
        $action();
    } catch (DomainRefused $e) {
        return $e->refusal;
    }

    return null;
}

function consents(): Consents
{
    return app(Consents::class);
}

function workflow(): SigningWorkflow
{
    return app(SigningWorkflow::class);
}

it('stores the exact bytes of a version once and shows them only to the signer of the attempt', function (): void {
    $a = $this->a;
    $version = app(Documents::class)->addVersion($a->actor(), $a->document, Domain::PDF);
    $path = $this->hub->path("documents/$version->storageRef");
    expect($version->versionNumber)->toBe(1)->and($version->sha256)->toBe(hash('sha256', Domain::PDF))
        ->and(file_get_contents($path))->toBe(Domain::PDF)->and(fileperms($path) & 0o777)->toBe(0o640)
        ->and(glob(dirname($path).'/.*.tmp'))->toBe([])
        ->and(app(Documents::class)->addVersion($a->actor(), $a->document, Domain::PDF.'2')->versionNumber)->toBe(2)
        ->and(domainRefusal(fn () => app(Documents::class)->addVersion($a->actor(), $a->document, 'not a pdf')))->toBe(Refusal::Conflict);

    $attempt = $a->prepared($a->request($version->id));
    [$shown, $bytes] = app(Documents::class)->forAttempt($a->actor(), $attempt);
    expect($shown->id)->toBe($version->id)->and($bytes)->toBe(Domain::PDF);

    // Write-once: the same name is never replaced.
    expect(fn () => app(OriginalStorage::class)->write($version->storageRef, '%PDF-other'))->toThrow(StorageProblem::class)
        ->and(file_get_contents($path))->toBe(Domain::PDF);

    // Same size, other bytes: never served.
    file_put_contents($path, str_replace('synthetic', 'tampered!', Domain::PDF));
    expect(fn () => app(Documents::class)->forAttempt($a->actor(), $attempt))->toThrow(StorageProblem::class);
    unlink($path);
    symlink('/etc/hostname', $path);
    expect(fn () => app(Documents::class)->forAttempt($a->actor(), $attempt))->toThrow(StorageProblem::class);
});

it('refuses to store originals without a private directory', function (?string $directory): void {
    config()->set('signport.document_storage_dir', $directory);
    expect(fn () => app(Documents::class)->addVersion($this->a->actor(), $this->a->document, Domain::PDF))->toThrow(StorageProblem::class)
        ->and(DB::table('document_versions')->count())->toBe(0);
})->with([null, 'relative/path', fn () => base_path('storage'), '/nonexistent/signport']);

it('tells another tenant and a member who is not the signer nothing', function (): void {
    $a = $this->a;
    $request = $a->request();
    $attempt = $a->prepared($request);
    $version = DB::table('signing_requests')->where('id', $request)->value('document_version_id');
    $colleague = Domain::user('colleague@example.test');
    Domain::member($a->tenant, $colleague);
    $outsiders = [
        $this->b->actor(),
        new Actor($this->b->tenant, $a->user),
        new Actor($a->tenant, $this->b->user),
        new Actor($a->tenant, $colleague),
    ];
    foreach ($outsiders as $actor) {
        expect(domainRefusal(fn () => consents()->preview($actor, $attempt)))->toBe(Refusal::NotFound)
            ->and(domainRefusal(fn () => consents()->record($actor, $attempt, str_repeat('0', 64))))->toBe(Refusal::NotFound)
            ->and(domainRefusal(fn () => consents()->withdraw($actor, $attempt)))->toBe(Refusal::NotFound)
            ->and(domainRefusal(fn () => workflow()->cancelAttempt($actor, $attempt)))->toBe(Refusal::NotFound)
            ->and(domainRefusal(fn () => workflow()->cancelRequest($actor, $request)))->toBe(Refusal::NotFound)
            ->and(domainRefusal(fn () => app(Documents::class)->forAttempt($actor, $attempt)))->toBe(Refusal::NotFound);
    }
    $b = $this->b;
    expect(domainRefusal(fn () => app(Documents::class)->addVersion($b->actor(), $a->document, Domain::PDF)))->toBe(Refusal::NotFound)
        ->and(domainRefusal(fn () => workflow()->createRequest($b->actor(), $version, $b->membership, Purpose::ReportSignature)))->toBe(Refusal::NotFound)
        ->and(domainRefusal(fn () => workflow()->createRequest($a->actor(), $version, $b->membership, Purpose::ReportSignature)))->toBe(Refusal::NotFound)
        ->and(Domain::status('signing_attempts', $attempt))->toBe('awaiting_consent')
        ->and(Domain::events($attempt))->toBe([]);
});

it('stops at once when the user, the membership or the tenant stops being active', function (string $table, string $value): void {
    $a = $this->a;
    $attempt = $a->prepared();
    DB::table($table)->where('id', match ($table) {
        'users' => $a->user, 'tenants' => $a->tenant, default => $a->membership,
    })->update(['status' => $value]);
    expect(domainRefusal(fn () => consents()->preview($a->actor(), $attempt)))->toBe(Refusal::NotFound)
        ->and(domainRefusal(fn () => workflow()->cancelAttempt($a->actor(), $attempt)))->toBe(Refusal::NotFound);
})->with([['users', 'suspended'], ['tenant_memberships', 'revoked'], ['tenants', 'suspended']]);

it('records consent to exactly the manifest that was shown', function (): void {
    $a = $this->a;
    $attempt = $a->prepared();
    $manifest = consents()->preview($a->actor(), $attempt);
    expect(app(SchemaValidator::class)->accepts('authorization/consent-manifest.schema.json', StrictJson::decode($manifest->canonical, JsonProfile::generic(65536))))->toBeTrue()
        ->and(Jcs::canonicalizeText($manifest->canonical))->toBe($manifest->canonical)
        ->and($manifest->sha256)->toBe(hash('sha256', $manifest->canonical))
        ->and(json_decode($manifest->canonical, true))->toMatchArray([
            'manifest_version' => 1, 'item_count' => 1, 'purpose' => 'Assinatura de laudo',
            'signer' => ['display_name' => 'Synthetic Signer'],
            'document' => ['document_sha256' => hash('sha256', Domain::PDF), 'title' => 'Laudo', 'version_number' => 1],
        ]);

    expect(domainRefusal(fn () => consents()->record($a->actor(), $attempt, str_repeat('0', 64))))->toBe(Refusal::Conflict);
    // What the signer saw is what is recorded: a later change of what it shows refuses the old hash.
    DB::table('users')->where('id', $a->user)->update(['display_name' => 'Another Name']);
    expect(domainRefusal(fn () => consents()->record($a->actor(), $attempt, $manifest->sha256)))->toBe(Refusal::Conflict)
        ->and(DB::table('consents')->count())->toBe(0);
    DB::table('users')->where('id', $a->user)->update(['display_name' => 'Synthetic Signer']);

    consents()->record($a->actor(), $attempt, $manifest->sha256);
    $row = DB::selectOne("SELECT manifest_sha256, convert_from(manifest_enc, 'UTF8') AS manifest_enc FROM consents");
    expect($row->manifest_sha256)->toBe($manifest->sha256)
        ->and($row->manifest_enc)->not->toContain('Synthetic')
        ->and(Crypt::decryptString($row->manifest_enc))->toBe($manifest->canonical)
        ->and(Domain::status('signing_attempts', $attempt))->toBe('awaiting_signature')
        ->and(Domain::events($attempt))->toBe(['consent.recorded'])
        ->and(DB::table('audit_events')->where('target_id', $attempt)->first())->toMatchObject([
            'tenant_id' => $a->tenant, 'actor_id' => $a->user, 'actor_type' => 'user',
        ])
        ->and(domainRefusal(fn () => consents()->record($a->actor(), $attempt, $manifest->sha256)))->toBe(Refusal::Conflict);
});

it('takes no consent for an attempt that is no longer eligible', function (Closure $spoil): void {
    $a = $this->a;
    $attempt = $a->prepared();
    $spoil($attempt);
    expect(domainRefusal(fn () => consents()->preview($a->actor(), $attempt)))->toBe(Refusal::Conflict)
        ->and(domainRefusal(fn () => consents()->record($a->actor(), $attempt, str_repeat('0', 64))))->toBe(Refusal::Conflict);
})->with([
    'integrity hold' => [fn (string $attempt) => DB::table('signing_attempts')->where('id', $attempt)->update(['integrity_hold' => true])],
    'restore epoch' => [fn () => DB::update('UPDATE installation SET restore_epoch = restore_epoch + 1')],
    'integrity generation' => [fn () => DB::update('UPDATE installation SET integrity_generation = integrity_generation + 1')],
    'cancelled' => [fn (string $attempt) => DB::update("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = 2 WHERE id = ?", [$attempt])],
    'expired preparation' => [function (string $attempt): void {
        DB::unprepared('ALTER TABLE engine_preparations DISABLE TRIGGER USER');
        DB::update("UPDATE engine_preparations SET expires_at = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$attempt]);
        DB::unprepared('ALTER TABLE engine_preparations ENABLE TRIGGER USER');
    }],
]);

it('creates and consents nothing while the installation may not add trust, and still cancels', function (string $mode): void {
    $a = $this->a;
    $version = $a->version();
    $attempt = $a->prepared($a->request($version));
    config()->set('signport.operating_mode', $mode);
    expect(domainRefusal(fn () => workflow()->createRequest($a->actor(), $version, $a->membership, Purpose::ReportSignature)))->toBe(Refusal::Unavailable)
        ->and(domainRefusal(fn () => consents()->preview($a->actor(), $attempt)))->toBe(Refusal::Unavailable)
        ->and(domainRefusal(fn () => consents()->record($a->actor(), $attempt, str_repeat('0', 64))))->toBe(Refusal::Unavailable)
        ->and(domainRefusal(fn () => workflow()->cancelAttempt($a->actor(), $attempt)))->toBeNull();
})->with(['', 'production']);

it('withdraws consent finally, cancelling the attempt and revoking its authorization', function (): void {
    $a = $this->a;
    $attempt = $a->consented();
    $sealing = Domain::insert('response_sealing_keys', ['status' => 'active']);
    $authorization = $a->authorize($attempt, ['sealed_response' => 'sealed', 'sealed_response_key_id' => $sealing]);

    consents()->withdraw($a->actor(), $attempt);
    $row = DB::table('local_authorizations')->where('id', $authorization)->first();
    expect([$row->status, $row->revocation_reason, $row->sealed_response, $row->sealed_response_key_id])
        ->toBe(['revoked', 'attempt_cancelled', null, null])
        ->and(Domain::status('signing_attempts', $attempt))->toBe('cancelled')
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('failure_code'))->toBe('consent_withdrawn')
        ->and(DB::table('consents')->where('attempt_id', $attempt)->value('withdrawn_at'))->not->toBeNull()
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('cancel_requested_at'))->not->toBeNull()
        ->and(Domain::events($attempt))->toBe(['consent.recorded', 'attempt.cancelled', 'consent.withdrawn'])
        ->and(Domain::events($authorization))->toBe(['authorization.revoked'])
        ->and(domainRefusal(fn () => consents()->withdraw($a->actor(), $attempt)))->toBe(Refusal::Conflict);
});

it('cancels a consumed attempt without rewriting its consumed authorization', function (): void {
    $a = $this->a;
    $attempt = $a->consented();
    $authorization = $a->authorize($attempt);
    DB::table('local_authorizations')->where('id', $authorization)->update([
        'status' => 'consumed', 'consumed_at' => Domain::in('0 seconds'), 'consume_request_id' => $authorization,
    ]);
    DB::update("UPDATE signing_attempts SET status = 'signing', state_version = state_version + 1 WHERE id = ?", [$attempt]);
    expect(domainRefusal(fn () => consents()->withdraw($a->actor(), $attempt)))->toBe(Refusal::Conflict);
    workflow()->cancelAttempt($a->actor(), $attempt);
    expect(Domain::status('signing_attempts', $attempt))->toBe('cancelled')
        ->and(Domain::status('local_authorizations', $authorization))->toBe('consumed')
        ->and(domainRefusal(fn () => workflow()->cancelAttempt($a->actor(), $attempt)))->toBe(Refusal::Conflict);
});

it('cancels a request with every attempt that is still open', function (): void {
    $a = $this->a;
    $request = $a->request();
    $first = $a->attempt($request);
    workflow()->cancelAttempt($a->actor(), $first);
    $second = $a->consented($request);
    workflow()->cancelRequest($a->actor(), $request);
    expect(Domain::status('signing_requests', $request))->toBe('cancelled')
        ->and(Domain::status('signing_attempts', $second))->toBe('cancelled')
        ->and(Domain::events($first))->toBe(['attempt.cancelled'])
        ->and(domainRefusal(fn () => workflow()->cancelRequest($a->actor(), $request)))->toBe(Refusal::Conflict);
});

it('changes nothing when the audit event cannot be written', function (): void {
    $a = $this->a;
    $attempt = $a->consented();
    $authorization = $a->authorize($attempt);
    $pending = Hub::generate();
    DB::unprepared('CREATE TRIGGER audit_events_broken BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION signport_refuse()');

    expect(fn () => consents()->withdraw($a->actor(), $attempt))->toThrow(QueryException::class)
        ->and(Domain::status('signing_attempts', $attempt))->toBe('awaiting_signature')
        ->and(Domain::status('local_authorizations', $authorization))->toBe('issued')
        ->and(DB::table('consents')->value('withdrawn_at'))->toBeNull()
        ->and(Artisan::call('signport:keys:rotate', ['kid' => $pending]))->not->toBe(0)
        ->and($this->hub->status($this->kid))->toBe('active')
        ->and($this->hub->status($pending))->toBe('pending');
});

it('writes audit events only inside a transaction, with closed details and a known tenant', function (): void {
    $recorder = app(AuditRecorder::class);
    $record = fn (array $details, ?string $tenant = null) => DB::transaction(
        fn () => $recorder->record(AuditEvent::KeyGenerated, ActorType::System, null, $details, tenantId: $tenant));
    expect(fn () => $recorder->record(AuditEvent::KeyGenerated, ActorType::System))->toThrow(LogicException::class)
        ->and(fn () => $record(['token' => 'x']))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $record(['reason' => 'eyJhbGciOiJFUzI1NiJ9.'.str_repeat('a', 80)]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $record([], $this->a->user))->toThrow(InvalidArgumentException::class);
});

it('audits installation and key changes without key material', function (): void {
    Hub::must('signport:keys:rotate', ['kid' => $new = Hub::generate()]);
    expect(Domain::events($this->kid))->toBe(['key.generated', 'key.activated'])
        ->and(Domain::events($new))->toBe(['key.generated', 'key.rotated'])
        ->and(DB::table('audit_events')->where('event_type', 'installation.provisioned')->count())->toBe(1);
    $everything = DB::selectOne("SELECT string_agg(a::text, ' ') AS text FROM audit_events a")->text;
    expect($everything)->not->toContain('PRIVATE')->not->toContain('BEGIN')->not->toContain('"x"')
        ->and($everything)->not->toContain((string) config('app.key'));
});

it('refuses a retention shorter than the floor before it reaches the database', function (): void {
    expect(fn () => (new AuditRetention(DB::connection()))->prune(10))->toThrow(InvalidArgumentException::class);
});

it('removes audit rows only as the retention role, only old ones, and audits the run', function (): void {
    DB::unprepared(<<<'SQL'
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'signport_audit_retention') THEN
                CREATE ROLE signport_audit_retention LOGIN PASSWORD 'ephemeral-retention';
            END IF;
        END $$;
        GRANT USAGE ON SCHEMA public TO signport_audit_retention;
        GRANT SELECT, INSERT, DELETE ON audit_events TO signport_audit_retention;
        ALTER TABLE audit_events DISABLE TRIGGER USER;
        UPDATE audit_events SET occurred_at = clock_timestamp() - interval '100 days' WHERE event_type = 'key.generated';
        ALTER TABLE audit_events ENABLE TRIGGER USER;
        SQL);
    $kept = DB::table('audit_events')->where('event_type', '<>', 'key.generated')->count();
    expect(Artisan::call('signport:audit:prune'))->not->toBe(0);
    config()->set('database.connections.audit_retention.username', 'signport_audit_retention');
    config()->set('database.connections.audit_retention.password', 'ephemeral-retention');
    DB::purge('audit_retention');
    expect(Artisan::call('signport:audit:prune', ['--days' => '10']))->not->toBe(0)
        ->and(DB::table('audit_events')->count())->toBe($kept + 1);

    $retention = Postgres::connect('signport_audit_retention', 'ephemeral-retention');
    expect(Postgres::sqlState($retention, 'DELETE FROM audit_events'))->toBe('23001')
        ->and(Postgres::sqlState($retention, "UPDATE audit_events SET result = 'refused'"))->toBe('42501')
        ->and(Postgres::sqlState($retention, 'SELECT 1 FROM installation'))->toBe('42501');

    Hub::must('signport:audit:prune');
    expect(DB::table('audit_events')->where('event_type', 'key.generated')->count())->toBe(0)
        ->and(DB::table('audit_events')->where('event_type', 'audit.retention_run')->count())->toBe(1)
        ->and(DB::table('audit_events')->count())->toBe($kept + 1);
    DB::purge('audit_retention');
});
