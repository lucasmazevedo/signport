<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Engine\StartAttempt;
use App\Domain\Finalization\CompletionResult;
use App\Domain\Finalization\ContextualFinalizationEngine;
use App\Domain\Finalization\EngineCallContext;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\Finalizer;
use App\Domain\Finalization\HolderPolicy;
use App\Domain\Finalization\HolderVerdict;
use App\Domain\Finalization\Publication;
use App\Domain\Finalization\UnimplementedHolderPolicy;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\PublicApi\Entitlements;
use App\Domain\PublicApi\RequestStatus;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\ResultAdmission;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Storage\SignedArtifactStorage;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Dispatch;
use Tests\Support\FinalizationFake;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/**
 * Finalization with the real P1.5 and MVP-4a services and a SCRIPTED Engine. What this covers is the Hub's own
 * discipline: leases, ordering, idempotent repeats, the refusals of the database, usage capture, and what each outcome
 * leaves behind. A scripted `valid` is a fixture: it is never evidence that the real Engine decides `valid`.
 */
beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
    $this->p = Invited::people();
    [$this->request, $token] = $this->p->invite(days: 1);
    app(HostedInvitation::class)->claim($this->p->bia, $this->request, hash('sha256', $token));
    $this->signer = new Actor($this->p->owner->tenantId, $this->p->bia);
    $this->fake = new FinalizationFake;
    app()->instance(FinalizationEngine::class, $this->fake);
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** An attempt that consumed its authorization, with its result admitted: the work item of a finalization. */
function fzAdmitted(string $signature = 'sig'): string
{
    $test = test();
    $test->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $attempt = app(StartAttempt::class)->start($test->signer, $test->request, Dispatch::certificate(), [Dispatch::certificate()], Hub::ORIGIN);
    $test->engine->script('POST', '/v1/pdf/preparations', [['status' => 201, 'body' => Dispatch::created($attempt, (string) Str::uuid7())]]);
    Dispatch::dispatcher()->create($test->signer->tenantId, $attempt);
    Issuance::answer($attempt);
    $consents = app(Consents::class);
    $consents->record($test->signer, $attempt, $consents->preview($test->signer, $attempt)->sha256);
    $body = json_decode(app(IssueAuthorization::class)->issue($test->signer->userId, $attempt, null), true, 512, JSON_THROW_ON_ERROR);
    $claims = json_decode((string) base64_decode(strtr(explode('.', $body['jws'])[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR);
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($body['jws'], $attempt, $claims['certificate_sha256'], $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));
    app(ResultAdmission::class)->admit($test->signer, $attempt, str_pad($signature, 256, 's'));

    return $attempt;
}

/** The artifact the scripted Engine "exported": a file under its directory and the completion that names it. */
function fzArtifact(string $attempt, string $content = "%PDF-1.7\nsynthetic signed artifact\n"): CompletionResult
{
    $preparation = (string) DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id');
    $sha = hash('sha256', $content);
    $directory = test()->hub->path('engine')."/artifacts/$preparation";
    @mkdir($directory, 0700, true);
    file_put_contents("$directory/$sha.bin", $content);

    return CompletionResult::completed("artifacts/$preparation/$sha.bin", $sha, strlen($content));
}

function fzValid(): ValidationRead
{
    return ValidationRead::decided('valid', true, true, true, ['integrity' => 'passed', 'policy' => 'passed'], []);
}

function fzRun(string $attempt, int $times = 12): void
{
    for ($i = 0; $i < $times; $i++) {
        DB::update("UPDATE signing_finalizations SET next_run_at = clock_timestamp() - interval '1 second', lease_until = CASE WHEN lease_token IS NULL THEN NULL ELSE clock_timestamp() - interval '1 second' END WHERE attempt_id = ? AND state IN ('admitted', 'completed', 'validating')", [$attempt]);
        if (! app(Finalizer::class)->runOne($attempt)) {
            return;
        }
    }
}

function fzState(string $attempt): array
{
    $f = DB::table('signing_finalizations')->where('attempt_id', $attempt)->first();

    return [
        'finalization' => $f->state, 'failure' => $f->failure_code,
        'attempt' => DB::table('signing_attempts')->where('id', $attempt)->value('status'),
        'request' => DB::table('signing_requests')->where('id', test()->request)->value('status'),
        'usage' => DB::table('signing_usage')->where('request_id', test()->request)->value('state'),
        'published' => DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('published_at') !== null,
    ];
}

it('admits a result into a durable finalization with a sealed signature and its own deadline', function (): void {
    $attempt = fzAdmitted();
    $row = DB::table('signing_results')->where('attempt_id', $attempt)->first();
    $f = DB::table('signing_finalizations')->where('attempt_id', $attempt)->first();

    expect($row->signature_enc)->not->toBeNull()->and($row->wiped_at)->toBeNull()
        ->and(str_contains((string) $row->signature_enc, base64_encode(str_pad('sig', 256, 's'))))->toBeFalse()
        ->and($f->state)->toBe('admitted')->and($f->complete_key)->toBe('fin-'.str_replace('-', '', $attempt))
        ->and(strtotime($f->finalization_deadline))->toBeGreaterThan(time() + 60)
        ->and(strtotime($f->finalization_deadline))->toBeLessThanOrEqual(time() + 3601);
});

it('completes, copies, validates and publishes once: one artifact, one capture, one event', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());

    fzRun($attempt);

    $sha = DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('sha256');
    expect(fzState($attempt))->toBe(['finalization' => 'published', 'failure' => null, 'attempt' => 'signed', 'request' => 'closed', 'usage' => 'captured', 'published' => true])
        ->and($this->fake->count('complete'))->toBe(1)->and($this->fake->count('start'))->toBe(1)
        ->and(app(SignedArtifactStorage::class)->read('signed/'.$this->p->owner->tenantId."/$attempt.pdf", $sha, (int) DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('size_bytes')))
        ->toStartWith('%PDF-')
        ->and(DB::table('signing_results')->where('attempt_id', $attempt)->value('signature_enc'))->toBeNull()
        ->and(DB::table('signing_results')->where('attempt_id', $attempt)->value('wiped_at'))->not->toBeNull()
        ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->count())->toBe(1)
        ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->value('available_at'))->toContain('infinity')
        ->and(DB::table('audit_events')->whereIn('event_type', ['signature.completed', 'signature.validated', 'signature.published'])->pluck('event_type')->all())
        ->toContain('signature.completed', 'signature.validated', 'signature.published')
        ->and(app(Finalizer::class)->runOne($attempt))->toBeFalse();
    // The started validation names this attempt's own policy and certificate, not anything echoed back.
    $call = collect($this->fake->calls)->firstWhere(0, 'start')[1];
    expect($call['policy'])->toBe('icpbr-pades-rb')
        ->and($call['certificate'])->toBe(DB::table('signing_attempts')->where('id', $attempt)->value('certificate_sha256'));
});

it('publishes nothing that is invalid and keeps the artifact private', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('invalid', false, true, true, ['integrity' => 'failed'], ['INTEGRITY']));

    fzRun($attempt);

    expect(fzState($attempt))->toBe(['finalization' => 'failed', 'failure' => 'validation_invalid', 'attempt' => 'failed', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(DB::table('signed_artifacts')->where('attempt_id', $attempt)->exists())->toBeTrue()
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->value('decision'))->toBe('invalid');
});

it('revalidates an indeterminate result within bounds, then says it was not confirmed', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('indeterminate', true, true, false, ['revocation' => 'indeterminate'], ['REVOCATION_SOURCE_UNAVAILABLE']));

    fzRun($attempt, 30);

    expect(fzState($attempt))->toBe(['finalization' => 'failed', 'failure' => 'validation_indeterminate', 'attempt' => 'failed', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->count())->toBe(3)
        ->and($this->fake->count('start'))->toBe(3)
        ->and(collect($this->fake->calls)->where(0, 'start')->pluck(1)->pluck('key')->unique()->count())->toBe(3);
});

it('publishes after an indeterminate round when the next one is valid', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('indeterminate', true, true, false, [], []), fzValid());

    fzRun($attempt, 30);

    expect(fzState($attempt)['attempt'])->toBe('signed')->and(DB::table('validation_reports')->where('attempt_id', $attempt)->count())->toBe(2);
});

/** @return array<string, mixed> */
function fzReceipt(string $attempt): array
{
    return (array) DB::table('signing_results')->where('attempt_id', $attempt)->first();
}

/** Ends an attempt through the real triggers, as any owner of that transition would. */
function fzEnd(string $attempt, string $status): void
{
    DB::update(
        'UPDATE signing_attempts SET status = ?, cancelled_at = CASE WHEN ?::text = \'cancelled\' THEN clock_timestamp() END, '
        .'failure_code = \'synthetic_end\', state_version = state_version + 1 WHERE id = ?',
        [$status, $status, $attempt],
    );
}

/** A direct wipe, in its own transaction so that a refusal leaves the connection usable. */
function fzWipe(string $attempt): Closure
{
    return fn () => DB::transaction(fn () => DB::update('UPDATE signing_results SET signature_enc = NULL, wiped_at = clock_timestamp() WHERE attempt_id = ?', [$attempt]));
}

it('wipes the sealed signature with the end of an attempt, once, and nothing else', function (string $status): void {
    $attempt = fzAdmitted();
    $before = fzReceipt($attempt);

    fzEnd($attempt, $status);

    $after = fzReceipt($attempt);
    $moved = ['signature_enc' => 1, 'wiped_at' => 1];
    expect($before['signature_enc'])->not->toBeNull()->and($after['signature_enc'])->toBeNull()->and($after['wiped_at'])->not->toBeNull()
        ->and(array_diff_key($after, $moved))->toBe(array_diff_key($before, $moved))
        ->and(fzWipe($attempt))->toThrow(QueryException::class)
        ->and(fn () => DB::transaction(fn () => fzEnd($attempt, $status)))->toThrow(QueryException::class)
        ->and(fzReceipt($attempt))->toBe($after);
})->with(['failed', 'cancelled', 'expired']);

it('keeps the signature when the transaction that ends the attempt rolls back', function (): void {
    $attempt = fzAdmitted();
    $before = fzReceipt($attempt);
    $inside = 'not read';

    try {
        DB::transaction(function () use ($attempt, &$inside): void {
            fzEnd($attempt, 'cancelled');
            $inside = fzReceipt($attempt)['signature_enc'];
            throw new LogicException('synthetic rollback');
        });
    } catch (LogicException) {
    }

    expect($inside)->toBeNull()->and(fzReceipt($attempt))->toBe($before)
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signing');
});

it('keeps the signature while the outcome is open and wipes it when reconciliation ends the attempt', function (): void {
    $attempt = fzAdmitted();
    expect(fzWipe($attempt))->toThrow(QueryException::class);
    $this->fake->script('complete', CompletionResult::contradiction('CONFLICT'));
    fzRun($attempt);

    expect(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('reconciliation_required')
        ->and(fzReceipt($attempt)['signature_enc'])->not->toBeNull()
        ->and(fzWipe($attempt))->toThrow(QueryException::class);

    $close = fn (): bool => DB::transaction(fn (): bool => app(AttemptOutcomes::class)->closeReconciliation($this->p->owner->tenantId, $attempt));
    expect($close())->toBeTrue()->and(fzReceipt($attempt)['signature_enc'])->toBeNull()->and($close())->toBeFalse();
});

it('settles an attempt cancelled while its completion was in flight and publishes nothing', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->after('complete', fn () => fzEnd($attempt, 'cancelled'));

    fzRun($attempt);

    expect(fzState($attempt))->toBe(['finalization' => 'failed', 'failure' => 'attempt_ended', 'attempt' => 'cancelled', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(fzReceipt($attempt)['signature_enc'])->toBeNull();
});

it('fails the attempt for a definitive refusal and holds it for a contradiction', function (): void {
    $refused = fzAdmitted();
    $this->fake->script('complete', CompletionResult::refused('SIGNATURE_INVALID'));
    fzRun($refused);

    expect(fzState($refused))->toBe(['finalization' => 'failed', 'failure' => 'completion_refused', 'attempt' => 'failed', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(fzReceipt($refused)['signature_enc'])->toBeNull();
});

it('holds a contradiction for reconciliation and never publishes from a held attempt', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', CompletionResult::contradiction('CONFLICT'));

    fzRun($attempt);

    expect(fzState($attempt))->toBe(['finalization' => 'held', 'failure' => 'completion_contradiction', 'attempt' => 'reconciliation_required', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('integrity_hold'))->toBeTrue();
});

it('repeats the same operation after a lost completion answer and creates no second artifact or capture', function (): void {
    $attempt = fzAdmitted();
    $first = true;
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('complete', function () use (&$first): void {
            if ($first) {
                $first = false;
                throw new RuntimeException('the process died after the Engine answered');
            }
        });

    try {
        fzRun($attempt, 1);
    } catch (RuntimeException) {
    }
    expect(DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('state'))->toBe('admitted');
    fzRun($attempt);

    $keys = collect($this->fake->calls)->where(0, 'complete')->pluck(1);
    expect($keys->pluck('key')->unique()->count())->toBe(1)->and($keys->pluck('signature_sha256')->unique()->count())->toBe(1)
        ->and(fzState($attempt)['attempt'])->toBe('signed')
        ->and(DB::table('signed_artifacts')->count())->toBe(1)
        ->and(DB::table('signing_usage')->where('state', 'captured')->count())->toBe(1);
});

it('retries an unknown completion with the same key and holds the attempt when the window is gone', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', CompletionResult::unknown());
    fzRun($attempt, 3);
    expect(DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('state'))->toBe('admitted');

    DB::unprepared('ALTER TABLE signing_finalizations DISABLE TRIGGER USER');
    DB::update("UPDATE signing_finalizations SET finalization_deadline = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$attempt]);
    DB::unprepared('ALTER TABLE signing_finalizations ENABLE TRIGGER USER');
    fzRun($attempt);

    expect(fzState($attempt)['attempt'])->toBe('reconciliation_required')->and(fzState($attempt)['finalization'])->toBe('held')
        ->and(collect($this->fake->calls)->where(0, 'complete')->pluck(1)->pluck('key')->unique()->count())->toBe(1);
});

it('adopts a copy that was made before a crash and refuses another file under the same name', function (): void {
    $attempt = fzAdmitted();
    $completion = fzArtifact($attempt);
    $this->fake->script('complete', $completion)->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());
    // The copy of an earlier run: the same bytes already under the private name, with no row.
    $tenant = $this->p->owner->tenantId;
    app(SignedArtifactStorage::class)->copyFromEngine($completion->artifactRef, "signed/$tenant/$attempt.pdf", $completion->sha256, $completion->size);

    fzRun($attempt);

    expect(fzState($attempt)['attempt'])->toBe('signed');
});

it('does not publish when the attempt was held while the Engine worked', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('read', function () use ($attempt): void {
            DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, state_version = state_version + 1 WHERE id = ?", [$attempt]);
        });

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'attempt' => 'reconciliation_required', 'request' => 'open', 'usage' => 'reserved', 'published' => false]);
});

it('does not publish when an incident opened while the Engine worked', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('read', function () use ($attempt): void {
            DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->p->owner->tenantId, $attempt, 'test_incident'));
        });

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'attempt' => 'reconciliation_required', 'published' => false, 'usage' => 'reserved']);
});

it('leaves one worker to a finalization at a time', function (): void {
    $attempt = fzAdmitted();
    $other = null;
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('complete', function () use ($attempt, &$other): void {
            $other = app(Finalizer::class)->runOne($attempt);
        });

    fzRun($attempt);

    expect($other)->toBeFalse()->and(fzState($attempt)['attempt'])->toBe('signed');
});

it('is refused by the database without a valid report, a published artifact or a signed request', function (): void {
    $attempt = fzAdmitted();
    $completion = fzArtifact($attempt);
    $this->fake->script('complete', $completion)->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('indeterminate', true, true, false, [], []));
    fzRun($attempt, 4);
    $refusal = function (string $sql, array $bindings = []): ?string {
        try {
            DB::transaction(fn () => DB::update($sql, $bindings));
        } catch (QueryException $e) {
            return (string) $e->getCode();
        }

        return null;
    };

    expect($refusal('UPDATE signed_artifacts SET published_at = clock_timestamp(), validation_report_id = (SELECT id FROM validation_reports WHERE attempt_id = ? ORDER BY round DESC LIMIT 1) WHERE attempt_id = ?', [$attempt, $attempt]))->toBe('23001')
        ->and($refusal("UPDATE signing_attempts SET status = 'signed', state_version = state_version + 1 WHERE id = ?", [$attempt]))->toBe('23001')
        ->and($refusal("UPDATE signing_requests SET status = 'closed' WHERE id = ?", [$this->request]))->toBe('23001')
        ->and($refusal("UPDATE signing_usage SET state = 'captured', settled_at = clock_timestamp() WHERE request_id = ?", [$this->request]))->toBe('23001')
        ->and($refusal("UPDATE signing_usage SET state = 'released', settled_at = clock_timestamp() WHERE request_id = ?", [$this->request]))->toBe('23001')
        ->and(fzState($attempt)['published'])->toBeFalse();
});

it('refuses a result after the attempt ended and keeps the expiry from abandoning a live finalization', function (): void {
    $attempt = fzAdmitted();
    DB::unprepared('ALTER TABLE signing_attempts DISABLE TRIGGER USER');
    DB::update("UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$attempt]);
    DB::unprepared('ALTER TABLE signing_attempts ENABLE TRIGGER USER');

    $expired = DB::transaction(fn () => app(AttemptOutcomes::class)->expireDue($this->p->owner->tenantId, $attempt));

    expect($expired)->toBeFalse()->and(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signing');
});

it('ends an expired request and lets the database release its use, once', function (): void {
    [$request] = $this->p->invite(days: 1, email: 'cai@example.test');
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET created_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE request_id = ?", [$request]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');

    expect(app(Entitlements::class)->releaseExpired())->toBe(1)
        ->and(app(Entitlements::class)->releaseExpired())->toBe(0)
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe('expired')
        ->and(DB::table('signing_usage')->where('request_id', $request)->value('state'))->toBe('released')
        ->and(DB::table('audit_events')->where('event_type', 'signing_request.expired')->where('target_id', $request)->count())->toBe(1);
    // Nothing else may release: an application cannot, and a live request is not expired by hand.
    $refusal = function (string $sql, array $bindings): ?string {
        try {
            DB::transaction(fn () => DB::update($sql, $bindings));
        } catch (QueryException $e) {
            return (string) $e->getCode();
        }

        return null;
    };
    expect($refusal("UPDATE signing_requests SET status = 'expired' WHERE id = ?", [$this->request]))->toBe('23001')
        ->and($refusal("UPDATE signing_usage SET state = 'captured', settled_at = clock_timestamp() WHERE request_id = ?", [$request]))->toBe('23001');
});

it('keeps the use of an expired request that still has an attempt in flight', function (): void {
    $attempt = fzAdmitted();
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET created_at = clock_timestamp() - interval '2 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE request_id = ?", [$this->request]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');

    expect(app(Entitlements::class)->releaseExpired())->toBe(0)
        ->and(fzState($attempt))->toMatchArray(['request' => 'open', 'usage' => 'reserved']);
});

it('records that the holder check did not run when a sandbox result is published', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());

    fzRun($attempt);

    $details = DB::table('audit_events')->where('event_type', 'signature.published')->where('target_id', $attempt)->value('details');
    expect(fzState($attempt)['attempt'])->toBe('signed')
        ->and(json_decode((string) $details, true)['reason'])->toBe('holder_sandbox_not_enforced');
});

it('does not publish without holder evidence when the policy applies, and ends the attempt on a mismatch', function (HolderVerdict $verdict, string $finalization, string $attemptStatus): void {
    app()->instance(HolderPolicy::class, new class($verdict) implements HolderPolicy
    {
        public function __construct(private HolderVerdict $verdict) {}

        public function evaluate(string $tenantId, string $attemptId): HolderVerdict
        {
            return $this->verdict;
        }
    });
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => $finalization, 'attempt' => $attemptStatus, 'published' => false, 'request' => 'open', 'usage' => 'reserved']);
})->with([
    'evidence missing' => [HolderVerdict::Missing, 'held', 'reconciliation_required'],
    'mismatch' => [HolderVerdict::Mismatch, 'failed', 'failed'],
]);

it('answers missing outside development and testing, whatever the configuration', function (): void {
    config(['signport.operating_mode' => 'production']);

    expect(app(UnimplementedHolderPolicy::class)->evaluate($this->p->owner->tenantId, 'x'))->toBe(HolderVerdict::Missing);
});

it('lets the terminal cleanup reach a signed attempt and no other', function (): void {
    $attempt = fzAdmitted();
    $clean = function () use ($attempt): ?string {
        try {
            DB::transaction(fn () => DB::select('SELECT signport_cleanup_request_material(?)', [$attempt]));
        } catch (QueryException $e) {
            return (string) $e->getCode();
        }

        return null;
    };
    expect($clean())->toBe('23001')
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('request_material_enc'))->not->toBeNull();

    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());
    fzRun($attempt);

    expect(fzState($attempt)['attempt'])->toBe('signed')->and($clean())->toBeNull()
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('request_material_enc'))->toBeNull()
        ->and(DB::table('engine_preparations')->where('attempt_id', $attempt)->value('preparation_id'))->not->toBeNull();
});

function fzAgeDeadline(string $attempt): void
{
    DB::unprepared('ALTER TABLE signing_finalizations DISABLE TRIGGER USER');
    DB::update("UPDATE signing_finalizations SET finalization_deadline = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$attempt]);
    DB::unprepared('ALTER TABLE signing_finalizations ENABLE TRIGGER USER');
}

it('holds an admitted result past its window without asking the Engine anything', function (): void {
    $attempt = fzAdmitted();
    fzAgeDeadline($attempt);

    fzRun($attempt);

    expect($this->fake->count('complete'))->toBe(0)
        ->and(fzState($attempt))->toMatchArray(['finalization' => 'held', 'attempt' => 'reconciliation_required', 'published' => false]);
});

it('stops asking for another validation round once the window is gone', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', ValidationRead::decided('indeterminate', false, true, true, [], []))
        ->after('start', fn () => fzAgeDeadline($attempt));

    // The second pass reads the report and must hold immediately.
    fzRun($attempt, 2);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'finalization_deadline', 'attempt' => 'reconciliation_required', 'published' => false, 'usage' => 'reserved'])
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->count())->toBeLessThanOrEqual(1)
        ->and($this->fake->count('start'))->toBe(1);
});

it('keeps a valid result that arrives after the window, without publishing, capturing or signing again', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('read', fn () => fzAgeDeadline($attempt));

    fzRun($attempt);
    fzRun($attempt);

    expect(fzState($attempt))->toBe(['finalization' => 'held', 'failure' => 'finalization_deadline', 'attempt' => 'reconciliation_required', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->value('decision'))->toBe('valid')
        ->and(DB::table('signed_artifacts')->where('attempt_id', $attempt)->exists())->toBeTrue()
        ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->count())->toBe(0)
        ->and($this->fake->count('complete'))->toBe(1);
});

it('holds a validation still running when the window closes', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', ValidationRead::running())
        ->after('read', fn () => fzAgeDeadline($attempt));

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'finalization_deadline', 'attempt' => 'reconciliation_required', 'usage' => 'reserved']);
});

/** A short window from admission on, with every guard trigger enabled. */
function fzShortWindow(): void
{
    DB::unprepared(<<<'SQL'
        CREATE OR REPLACE FUNCTION fz_short() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.finalization_deadline := clock_timestamp() + interval '5 seconds';
            RETURN NEW;
        END $$;
        CREATE TRIGGER fz_short BEFORE INSERT ON signing_finalizations FOR EACH ROW EXECUTE FUNCTION fz_short();
        SQL);
}

/** Scripts the Engine so that the named call, and only it, answers Unknown. */
function fzUnknownAt(string $attempt, string $call): void
{
    $fake = test()->fake;
    if ($call === 'complete') {
        $fake->script('complete', CompletionResult::unknown());

        return;
    }
    $fake->script('complete', fzArtifact($attempt));
    if ($call === 'start') {
        $fake->script('start', ValidationStart::unknown());

        return;
    }
    $fake->script('start', ValidationStart::accepted('val_1'))->script('read', ValidationRead::unknown());
}

it('holds in the same pass an unknown answer that arrives after the window', function (string $call, string $code): void {
    fzShortWindow();
    try {
        $attempt = fzAdmitted();
        fzUnknownAt($attempt, $call);
        $openWhenAsked = null;
        $this->fake->after($call, function () use ($attempt, &$openWhenAsked): void {
            $openWhenAsked = DB::selectOne('SELECT clock_timestamp() < finalization_deadline AS open FROM signing_finalizations WHERE attempt_id = ?', [$attempt])->open;
            DB::select('SELECT pg_sleep_until(finalization_deadline) FROM signing_finalizations WHERE attempt_id = ?', [$attempt]);
        });
        // A validation is read one pass after it was asked.
        if ($call === 'read') {
            fzRun($attempt, 1);
            expect($this->fake->count('read'))->toBe(0);
        }

        fzRun($attempt, 1);

        expect($openWhenAsked)->toBeTrue()
            ->and($this->fake->count($call))->toBe(1)
            ->and(fzState($attempt))->toBe(['finalization' => 'held', 'failure' => $code, 'attempt' => 'reconciliation_required', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
            ->and(DB::table('outbox_events')->where('kind', 'signature.signed')->count())->toBe(0)
            ->and(app(Finalizer::class)->runOne($attempt))->toBeFalse();
    } finally {
        DB::unprepared('DROP TRIGGER fz_short ON signing_finalizations; DROP FUNCTION fz_short()');
    }
})->with([['complete', 'completion_unknown'], ['start', 'validation_unknown'], ['read', 'validation_unknown']]);

it('repeats later an unknown answer that arrives inside the window', function (string $call, string $finalization): void {
    $attempt = fzAdmitted();
    fzUnknownAt($attempt, $call);
    if ($call === 'read') {
        fzRun($attempt, 1);
    }

    fzRun($attempt, 1);

    $row = DB::table('signing_finalizations')->where('attempt_id', $attempt)->first();
    expect($this->fake->count($call))->toBe(1)
        ->and(fzState($attempt))->toBe(['finalization' => $finalization, 'failure' => null, 'attempt' => 'signing', 'request' => 'open', 'usage' => 'reserved', 'published' => false])
        ->and((int) $row->attempts)->toBe(1)
        ->and($row->lease_token)->toBeNull();
})->with([['complete', 'admitted'], ['start', 'validating'], ['read', 'validating']]);

it('refuses in the publication itself once the window is closed', function (): void {
    [$result, $state] = fzPublishUnder(fn (string $attempt) => fzAgeDeadline($attempt));

    expect($result)->toBeFalse()->and($state)->toMatchArray(['published' => false, 'attempt' => 'signing', 'usage' => 'reserved']);
});

it('undoes a publication whose window closes before its transaction ends', function (): void {
    // Give the fixture a short, initially valid window. All guard triggers stay enabled.
    DB::unprepared(<<<'SQL'
        CREATE OR REPLACE FUNCTION fz_window() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.finalization_deadline := clock_timestamp() + interval '3 seconds';
            RETURN NEW;
        END $$;
        CREATE TRIGGER fz_window BEFORE INSERT ON signing_finalizations FOR EACH ROW EXECUTE FUNCTION fz_window();
        CREATE TEMP SEQUENCE fz_seen;
        SQL);
    try {
        [$result, $state] = fzPublishUnder(function (): void {
            DB::unprepared(<<<'SQL'
                CREATE FUNCTION fz_slow() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    PERFORM nextval('fz_seen');
                    PERFORM pg_sleep_until((SELECT finalization_deadline FROM signing_finalizations LIMIT 1));
                    RETURN NEW;
                END $$;
                CREATE TRIGGER fz_slow AFTER INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION fz_slow();
                SQL);
        });
        expect(DB::selectOne('SELECT is_called FROM fz_seen')->is_called)->toBeTrue();
        expect($result)->toBeFalse()->and($state)->toMatchArray(['published' => false, 'attempt' => 'signing', 'request' => 'open', 'usage' => 'reserved']);
    } finally {
        DB::unprepared('DROP TRIGGER fz_window ON signing_finalizations; DROP FUNCTION fz_window(); DROP SEQUENCE pg_temp.fz_seen');
    }
});

function fzFailReports(string $sqlstate): void
{
    DB::unprepared("CREATE FUNCTION fz_fail() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN RAISE EXCEPTION 'injected' USING ERRCODE = '$sqlstate'; END \$\$");
    DB::unprepared('CREATE TRIGGER fz_fail BEFORE INSERT ON validation_reports FOR EACH ROW EXECUTE FUNCTION fz_fail()');
}

it('repeats a step after a transient database failure and decides nothing from it', function (string $sqlstate): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());
    fzFailReports($sqlstate);

    try {
        fzRun($attempt, 4);
        expect(fzState($attempt))->toMatchArray(['finalization' => 'validating', 'failure' => null, 'attempt' => 'signing', 'usage' => 'reserved', 'published' => false]);
    } finally {
        DB::unprepared('DROP TRIGGER fz_fail ON validation_reports; DROP FUNCTION fz_fail()');
    }
    fzRun($attempt);

    expect(fzState($attempt)['attempt'])->toBe('signed')->and($this->fake->count('complete'))->toBe(1)->and($this->fake->count('start'))->toBe(1);
})->with(['40001', '40P01', '55P03', '57014']);

it('does not swallow a database failure that is not transient', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());
    fzFailReports('XX000');

    try {
        expect(fn () => fzRun($attempt, 4))->toThrow(QueryException::class);
    } finally {
        DB::unprepared('DROP TRIGGER fz_fail ON validation_reports; DROP FUNCTION fz_fail()');
    }
});

it('holds the attempt when the stored copy is not the bytes the Engine reported', function (): void {
    $attempt = fzAdmitted();
    $tenant = $this->p->owner->tenantId;
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('read', function () use ($tenant, $attempt): void {
            $path = $this->hub->path('signed')."/signed/$tenant/$attempt.pdf";
            chmod($path, 0600);
            file_put_contents($path, "%PDF-1.7\nTAMPERED synthetic signed artifa\n");
        });

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'attempt' => 'reconciliation_required', 'published' => false, 'usage' => 'reserved']);
});

it('answers missing for a mode that is neither development nor testing, even when the mode itself is usable', function (): void {
    foreach (['prealpha', 'production'] as $mode) {
        config(['signport.operating_mode' => $mode]);
        expect(app(UnimplementedHolderPolicy::class)->evaluate($this->p->owner->tenantId, 'x'))->toBe(HolderVerdict::Missing, $mode);
    }
});

it('maps a closed request to the public status signed and nothing else to it', function (): void {
    expect(RequestStatus::of('closed', false, null))->toBe('signed')
        ->and(RequestStatus::of('open', false, 'signing', 'validating'))->toBe('validating')
        ->and(RequestStatus::of('open', false, null, null, 'validation_indeterminate'))->toBe('validation_indeterminate')
        ->and(RequestStatus::of('open', false, null, null, 'validation_invalid'))->toBe('failed');
});

function fzDecided(?string $sha256, ?string $bundle): ValidationRead
{
    return ValidationRead::decided('valid', true, true, true, [], [], $sha256, $bundle);
}

it('stores the expectations of a round before asking and repeats the same request', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::unknown(), ValidationStart::accepted('val_1'))->script('read', ValidationRead::running());

    fzRun($attempt, 5);

    $stored = DB::table('validation_requests')->where('attempt_id', $attempt)->get();
    $starts = collect($this->fake->calls)->where(0, 'start')->pluck(1);
    expect($stored)->toHaveCount(1)->and($starts)->toHaveCount(2)->and($starts->unique()->count())->toBe(1)
        ->and($stored[0]->expected_certificate_sha256)->toBe($starts[0]['certificate'])
        ->and($stored[0]->expected_policy)->toBe($starts[0]['policy'])
        ->and(fn () => DB::table('validation_requests')->where('attempt_id', $attempt)->update(['expected_certificate_sha256' => str_repeat('0', 64)]))->toThrow(QueryException::class);
});

it('holds a validating state that has no stored expectations', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', ValidationRead::running());
    fzRun($attempt, 3);
    // Model an in-flight legacy round without deleting evidence or disabling guards.
    DB::update('UPDATE signing_finalizations SET validation_round = validation_round + 1, validation_key = ? WHERE attempt_id = ?', ['val-'.str_replace('-', '', $attempt).'-2', $attempt]);

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'validation_request_mismatch', 'published' => false, 'usage' => 'reserved']);
});

it('holds a decision whose report does not name these bytes and a trust bundle', function (?string $sha256, ?string $bundle): void {
    $attempt = fzAdmitted();
    $this->fake->stampsEvidence = false;
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzDecided($sha256, $bundle));

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'report_mismatch', 'published' => false, 'usage' => 'reserved'])
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->count())->toBe(0);
})->with([
    'no digest' => [null, 'synthetic-1'],
    'other bytes' => [str_repeat('0', 64), 'synthetic-1'],
    'no bundle' => [hash('sha256', "%PDF-1.7\nsynthetic signed artifact\n"), null],
]);

it('records the trust bundle of the report and accepts a laboratory one in testing', function (): void {
    $attempt = fzAdmitted();
    $sha = hash('sha256', "%PDF-1.7\nsynthetic signed artifact\n");
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzDecided($sha, 'lab-synthetic'));

    fzRun($attempt);

    expect(fzState($attempt)['published'])->toBeTrue()
        ->and(DB::table('validation_reports')->where('attempt_id', $attempt)->value('trust_bundle_version'))->toBe('lab-synthetic');
});

// Keep the test installation in testing mode. Inject a stricter mode only into the decision under test.
function fzRestrictLab(string $consumer): void
{
    config(['signport.operating_mode' => 'prealpha']);
    try {
        $restricted = app(OperatingMode::class);
    } finally {
        config(['signport.operating_mode' => 'testing']);
    }
    app()->when($consumer)->needs(OperatingMode::class)->give(fn () => $restricted);
}

it('holds a laboratory report outside development and testing', function (): void {
    $attempt = fzAdmitted();
    $sha = hash('sha256', "%PDF-1.7\nsynthetic signed artifact\n");
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzDecided($sha, 'lab-synthetic'));
    fzRestrictLab(Finalizer::class);

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'laboratory_report', 'published' => false, 'usage' => 'reserved']);
});

it('refuses a laboratory report at publication itself outside development and testing', function (): void {
    [$result, $state] = fzPublishUnder(function (): void {
        fzRestrictLab(Publication::class);
    }, 'lab-synthetic');

    expect($result)->toBeFalse()->and($state['published'])->toBeFalse()->and($state['usage'])->toBe('reserved');
});

it('holds a completion that names the artifact of another preparation and keeps the signature', function (): void {
    $attempt = fzAdmitted();
    $sha = str_repeat('a', 64);
    $this->fake->script('complete', CompletionResult::completed('artifacts/'.Str::uuid7()."/$sha.bin", $sha, 10));

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'failure' => 'artifact_mismatch', 'published' => false])
        ->and(DB::table('signing_results')->where('attempt_id', $attempt)->value('signature_enc'))->not->toBeNull();
});

it('binds every call of a contextual Engine to the time left and to the stored expectations', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid());
    $engine = new class($this->fake) implements ContextualFinalizationEngine
    {
        /** @var list<EngineCallContext> */
        public array $contexts = [];

        public function __construct(private FinalizationFake $fake) {}

        public function within(EngineCallContext $context): FinalizationEngine
        {
            $this->contexts[] = $context;

            return $this->fake;
        }

        public function complete(string $preparationId, string $attemptId, string $signature, string $certificateSha256, string $key): CompletionResult
        {
            throw new LogicException('a contextual Engine is only called bound');
        }

        public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart
        {
            throw new LogicException('a contextual Engine is only called bound');
        }

        public function readValidation(string $validationId, string $sha256): ValidationRead
        {
            throw new LogicException('a contextual Engine is only called bound');
        }
    };
    app()->instance(FinalizationEngine::class, $engine);

    fzRun($attempt);

    expect(fzState($attempt)['published'])->toBeTrue()->and($engine->contexts)->toHaveCount(3)
        ->and($engine->contexts[0]->expectedPolicy)->toBeNull()
        ->and($engine->contexts[1]->expectedCertificateSha256)->not->toBeNull()
        ->and($engine->contexts[2]->expectedPolicy)->toBe('icpbr-pades-rb');
    foreach ($engine->contexts as $context) {
        expect($context->windowSeconds)->toBeGreaterThan(0.0)->toBeLessThanOrEqual(3600.0)
            ->and($context->leaseSeconds)->toBeGreaterThan(0.0)
            ->and($context->budgetSeconds())->toBeLessThanOrEqual($context->leaseSeconds - EngineCallContext::LEASE_MARGIN_SECONDS);
    }
});

/** Brings an attempt to a leased, validated-as-valid state and calls the publication itself, as a worker that lost a race would. */
function fzPublishUnder(callable $violate, string $bundle = 'synthetic-1'): array
{
    $test = test();
    $attempt = fzAdmitted();
    $test->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', ValidationRead::running());
    fzRun($attempt, 4);
    $tenant = $test->p->owner->tenantId;
    $token = (string) Str::uuid7();
    DB::update("UPDATE signing_finalizations SET lease_token = ?, lease_until = clock_timestamp() + interval '60 seconds' WHERE attempt_id = ?", [$token, $attempt]);
    $installation = DB::selectOne('SELECT restore_epoch FROM installation');
    DB::table('validation_reports')->insert([
        'tenant_id' => $tenant, 'attempt_id' => $attempt, 'round' => 1, 'validation_id' => 'val_1', 'artifact_sha256' => (string) DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('artifact_sha256'),
        'expected_policy' => (string) DB::table('signing_requests')->value('policy'), 'expected_certificate_sha256' => (string) DB::table('signing_attempts')->where('id', $attempt)->value('certificate_sha256'),
        'execution_status' => 'completed', 'decision' => 'valid', 'signature_valid' => true, 'certificate_bound' => true, 'policy_passed' => true, 'dimensions' => '{}', 'reason_codes' => '{}',
        'trust_bundle_version' => $bundle,
    ]);
    unset($installation);
    DB::beginTransaction();
    try {
        $violate($attempt, $tenant);
        $result = app(Publication::class)->publish($tenant, $attempt, $token, 'sandbox_not_enforced');
        $state = fzState($attempt);
    } finally {
        DB::rollBack();
    }

    return [$result, $state];
}

it('refuses at publication itself each condition that stopped holding, changing nothing', function (string $name, Closure $violate): void {
    [$result, $state] = fzPublishUnder($violate);

    expect($result)->toBeFalse($name)->and($state['published'])->toBeFalse()->and($state['attempt'])->toBe('signing')->and($state['usage'])->toBe('reserved');
})->with([
    'integrity hold' => ['hold', fn (string $a) => DB::update('UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', [$a])],
    'request not open' => ['cancelled', function (string $a): void {
        DB::unprepared('ALTER TABLE signing_requests DISABLE TRIGGER USER');
        DB::update("UPDATE signing_requests SET status = 'cancelled'");
    }],
    'open incident' => ['incident', fn (string $a, string $t) => app(AttemptOutcomes::class)->openIncident($t, $a, 'test_incident')],
    'report not valid' => ['report', function (): void {
        DB::unprepared('ALTER TABLE validation_reports DISABLE TRIGGER USER');
        DB::update("UPDATE validation_reports SET decision = 'invalid'");
    }],
    'restore epoch moved' => ['epoch', function (string $a): void {
        DB::unprepared('SET LOCAL session_replication_role = replica');
        DB::update('UPDATE signing_attempts SET restore_epoch = restore_epoch + 1 WHERE id = ?', [$a]);
        DB::update('UPDATE engine_preparations SET restore_epoch = restore_epoch + 1 WHERE attempt_id = ?', [$a]);
    }],
    'installation recovering' => ['recovering', function (): void {
        DB::unprepared('SET LOCAL session_replication_role = replica');
        DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7()");
    }],
]);

it('treats a use that is not reserved at publication as a broken invariant, not as a capture', function (): void {
    expect(fn () => fzPublishUnder(function (): void {
        DB::unprepared('SET LOCAL session_replication_role = replica');
        DB::update("UPDATE signing_usage SET state = 'captured', settled_at = clock_timestamp()");
    }))->toThrow(LogicException::class);
});

it('does not fail a valid result when its lease ran out during the step', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))->script('read', fzValid())
        ->after('read', function () use ($attempt, &$expire): void {
            if ($expire) {
                DB::update("UPDATE signing_finalizations SET lease_until = clock_timestamp() - interval '1 second' WHERE attempt_id = ?", [$attempt]);
            }
        });
    $expire = true;

    fzRun($attempt, 1);

    expect(fzState($attempt))->toMatchArray(['published' => false, 'usage' => 'reserved'])
        ->and(DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('state'))->toBe('validating')
        ->and(DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('failure_code'))->toBeNull();

    $expire = false;
    DB::update('UPDATE signing_finalizations SET lease_until = NULL, lease_token = NULL, next_run_at = clock_timestamp() WHERE attempt_id = ?', [$attempt]);
    fzRun($attempt, 3);

    expect(fzState($attempt)['published'])->toBeTrue();
});

it('holds the attempt, and keeps the worker alive, when a value the Engine reported breaks a database rule', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('valid', true, false, true, [], []));

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['finalization' => 'held', 'attempt' => 'reconciliation_required', 'published' => false, 'usage' => 'reserved']);
});

it('settles nothing as failed when the attempt was held while an invalid answer came in', function (): void {
    $attempt = fzAdmitted();
    $this->fake->script('complete', fzArtifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('invalid', false, true, true, [], []))
        ->after('read', function () use ($attempt): void {
            DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, state_version = state_version + 1 WHERE id = ?", [$attempt]);
        });

    fzRun($attempt);

    expect(fzState($attempt))->toMatchArray(['attempt' => 'reconciliation_required', 'published' => false])
        ->and(DB::table('signing_finalizations')->where('attempt_id', $attempt)->value('state'))->not->toBe('failed')
        ->and(DB::table('outbox_events')->where('kind', 'signature.failed')->count())->toBe(0);
});
