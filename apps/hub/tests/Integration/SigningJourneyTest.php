<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\DomainRefused;
use App\Domain\Engine\StartAttempt;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\PublicApi\Entitlements;
use App\Domain\Refusal;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\ResultAdmission;
use App\Domain\Signatures\SentRequests;
use App\Domain\Signatures\SignerAccess;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/**
 * The server side of one invited signature, with the real P1.5 services and a scripted Engine: invitation, attempt,
 * preparation, consent, authorization, consumption and admission of a synthetic result (the second half of HUB-13).
 * The "signature" is random bytes: nothing here signs, completes or validates anything.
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
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** StartAttempt and the dispatched create, as the desktop path will do with the person's certificate. */
function prepared(): string
{
    $test = test();
    $test->engine->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => Dispatch::inspectAnswer()]]);
    $attempt = app(StartAttempt::class)->start($test->signer, $test->request, Dispatch::certificate(), [Dispatch::certificate()], Hub::ORIGIN);
    $test->engine->script('POST', '/v1/pdf/preparations', [['status' => 201, 'body' => Dispatch::created($attempt, (string) Str::uuid7())]]);
    Dispatch::dispatcher()->create($test->signer->tenantId, $attempt);
    Issuance::answer($attempt);

    return $attempt;
}

function consented(): string
{
    $attempt = prepared();
    $consents = app(Consents::class);
    $consents->record(test()->signer, $attempt, $consents->preview(test()->signer, $attempt)->sha256);

    return $attempt;
}

/** @return array{string, array<string, mixed>} the token and its claims */
function issued(string $attempt): array
{
    $body = json_decode(app(IssueAuthorization::class)->issue(test()->signer->userId, $attempt, null), true, 512, JSON_THROW_ON_ERROR);

    return [$body['jws'], json_decode((string) base64_decode(strtr(explode('.', $body['jws'])[1], '-_', '+/'), true), true, 512, JSON_THROW_ON_ERROR)];
}

function consumed(): string
{
    $attempt = consented();
    [$jws, $claims] = issued($attempt);
    app(ConsumeAuthorization::class)->consume(new ConsumeRequest($jws, $attempt, $claims['certificate_sha256'], $claims['signed_attributes_digest_b64'], '192.0.2.0/24'), new MonotonicDeadline(8));

    return $attempt;
}

function admit(string $attempt, ?string $signature = null, ?Actor $actor = null): bool|Refusal
{
    try {
        return app(ResultAdmission::class)->admit($actor ?? test()->signer, $attempt, $signature ?? str_repeat('s', 256));
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }
}

function refusedReason(string $attempt): ?string
{
    $details = DB::table('audit_events')->where(['event_type' => 'signature.result_refused', 'target_id' => $attempt])->orderByDesc('id')->value('details');

    return $details === null ? null : json_decode((string) $details, true)['reason'];
}

it('admits one result of a consumed authorization, once, and calls nothing signed', function (): void {
    $attempt = consumed();
    $view = fn () => app(SignerAccess::class)->find($this->p->bia, $this->request);

    expect([$view()->attempt, $view()->resultReceived])->toBe(['signing', false])
        ->and(admit($attempt))->toBeTrue()
        ->and(admit($attempt))->toBeFalse()
        ->and(admit($attempt, str_repeat('t', 256)))->toBe(Refusal::Conflict)
        ->and(refusedReason($attempt))->toBe('another_result')
        ->and(DB::table('signing_results')->count())->toBe(1)
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signing')
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('open')
        ->and(DB::table('signing_usage')->where('request_id', $this->request)->value('state'))->toBe('reserved')
        ->and([$view()->attempt, $view()->resultReceived])->toBe(['signing', true])
        ->and(Domain::events($attempt))->toContain('signature.result_received')
        ->and(json_encode(DB::table('audit_events')->get()))->not->toContain(base64_encode(str_repeat('s', 256)));
});

it('admits nothing from anyone but the bound signer, or of a wrong size', function (): void {
    $attempt = consumed();

    expect(admit($attempt, actor: $this->p->owner))->toBe(Refusal::NotFound)
        ->and(admit((string) Str::uuid7()))->toBe(Refusal::NotFound)
        ->and(admit($attempt, str_repeat('s', 255)))->toBe(Refusal::Conflict)
        ->and(admit($attempt, str_repeat('s', 513)))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_results')->count())->toBe(0);
});

it('admits no result of an attempt that did not consume its authorization', function (string $stage): void {
    $attempt = $stage === 'prepared' ? prepared() : consented();
    if ($stage === 'issued') {
        issued($attempt);
    }

    expect(admit($attempt))->toBe(Refusal::Conflict)
        ->and(refusedReason($attempt))->toBe('attempt_not_signing')
        ->and(DB::table('signing_results')->count())->toBe(0);
})->with(['prepared', 'consented', 'issued']);

it('refuses a result once its attempt or request is no longer eligible', function (string $change, string $reason): void {
    $attempt = consumed();
    match ($change) {
        'cancelled' => DB::update("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = state_version + 1 WHERE id = ?", [$attempt]),
        'held' => DB::update('UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', [$attempt]),
        'restored' => DB::unprepared('ALTER TABLE installation DISABLE TRIGGER USER; UPDATE installation SET restore_epoch = restore_epoch + 1; ALTER TABLE installation ENABLE TRIGGER USER'),
        'deadline' => Invited::expire($this->request),
        'archived' => DB::update('UPDATE documents SET archived_at = clock_timestamp() WHERE id = ?', [$this->p->document]),
        'expired' => DB::unprepared("ALTER TABLE signing_attempts DISABLE TRIGGER USER; UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = '$attempt'; ALTER TABLE signing_attempts ENABLE TRIGGER USER"),
    };

    expect(admit($attempt))->toBe(Refusal::Conflict)
        ->and(refusedReason($attempt))->toBe($reason)
        ->and(DB::table('signing_results')->count())->toBe(0);
})->with([
    ['cancelled', 'attempt_not_signing'], ['held', 'integrity_hold'], ['restored', 'restore_epoch'], ['deadline', 'request_expired'],
    ['archived', 'document_not_eligible'], ['expired', 'attempt_expired'],
]);

it('admits no result for a revoked membership or a suspended person', function (string $change): void {
    $attempt = consumed();
    $change === 'membership'
        ? DB::update("UPDATE tenant_memberships SET status = 'revoked' WHERE tenant_id = ? AND user_id = ?", [$this->signer->tenantId, $this->p->bia])
        : DB::update("UPDATE users SET status = 'suspended' WHERE id = ?", [$this->p->bia]);

    expect(admit($attempt))->toBe(Refusal::NotFound)->and(DB::table('signing_results')->count())->toBe(0);
})->with(['membership', 'person']);

it('lets the database refuse a result without a consumed authorization, and never change one', function (): void {
    $attempt = consumed();
    admit($attempt);
    expect(fn () => DB::transaction(fn () => DB::update('UPDATE signing_results SET signature_sha256 = ?', [str_repeat('0', 64)])))->toThrow(QueryException::class)
        ->and(fn () => DB::transaction(fn () => DB::delete('DELETE FROM signing_results')))->toThrow(QueryException::class);
});

it('bounds an attempt by the deadline of its invitation', function (): void {
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET expires_at = date_trunc('second', clock_timestamp()) + interval '5 minutes' WHERE request_id = ?", [$this->request]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');
    $attempt = prepared();

    expect(DB::selectOne('SELECT a.expires_at = i.expires_at AS same FROM signing_attempts a JOIN application_signing_requests i ON i.request_id = a.signing_request_id WHERE a.id = ?', [$attempt])->same)->toBeTrue();
});

it('starts no attempt that has no time left', function (): void {
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET expires_at = clock_timestamp() + interval '30 seconds' WHERE request_id = ?", [$this->request]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');

    expect(fn () => prepared())->toThrow(DomainRefused::class)->and(DB::table('signing_attempts')->count())->toBe(0);
});

it('does not release the use of a request whose outcome is unknown, and does not let it be cancelled', function (): void {
    $attempt = consumed();
    DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, state_version = state_version + 1 WHERE id = ?", [$attempt]);
    Invited::expire($this->request);

    expect(app(Entitlements::class)->releaseExpired())->toBe(0)
        ->and(DB::table('signing_usage')->where('request_id', $this->request)->value('state'))->toBe('reserved')
        ->and(app(SignerAccess::class)->find($this->p->bia, $this->request)->status)->toBe('open')
        ->and(fn () => app(SignerAccess::class)->cancel($this->p->bia, $this->request))->toThrow(DomainRefused::class)
        ->and(fn () => app(SentRequests::class)->cancel($this->p->owner, $this->request))->toThrow(DomainRefused::class)
        ->and(admit($attempt))->toBe(Refusal::Conflict);
});

it('does not let the sender cancel while the signer is at work', function (): void {
    $attempt = prepared();

    expect(fn () => app(SentRequests::class)->cancel($this->p->owner, $this->request))->toThrow(DomainRefused::class)
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('awaiting_consent');
});

it('does not let the signer cancel, and release the use, while a consumed authorization has no outcome', function (bool $received): void {
    $attempt = consumed();
    if ($received) {
        admit($attempt);
    }

    expect(fn () => app(SignerAccess::class)->cancel($this->p->bia, $this->request))->toThrow(DomainRefused::class)
        ->and(DB::table('signing_usage')->where('request_id', $this->request)->value('state'))->toBe('reserved')
        ->and(DB::table('signing_attempts')->where('id', $attempt)->value('status'))->toBe('signing');
    Invited::expire($this->request);
    expect(fn () => app(SignerAccess::class)->cancel($this->p->bia, $this->request))->toThrow(DomainRefused::class)
        ->and(app(Entitlements::class)->releaseExpired())->toBe(0);
})->with(['before the result' => false, 'after the result' => true]);
