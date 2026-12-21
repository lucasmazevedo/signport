<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\Scope;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\PublicApi\ApiDocuments;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Signatures\HostedInvitation;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Developers;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\Postgres;
use Tests\Support\Streams;

/**
 * Accepting an invitation against whatever can happen at the same moment. Real processes and database sessions; no
 * sleep decides anything. A second session holds the row of the request, so the contenders queue behind it in the order
 * they arrive (each is started only after the one before is seen waiting), and are released together.
 */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->p = Invited::people();
    [$this->request, $token] = $this->p->invite();
    $this->hash = hash('sha256', $token);
    $this->other = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function invitationRival(string $action, string $id, string $user, string ...$rest): Child
{
    return test()->hub->child([], base_path('tests/Support/domain-child.php'), $action, test()->p->owner->tenantId, $user, $id, ...$rest);
}

function claimant(): Child
{
    return invitationRival('claim', test()->request, test()->p->bia, test()->hash);
}

function queued(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    // The test's own connection only watches: the lock is held by the other session.
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

function holdRequest(): void
{
    test()->other->exec('BEGIN');
    test()->other->query("SELECT 1 FROM signing_requests WHERE id = '".test()->request."' FOR NO KEY UPDATE");
}

/** @return array{string, ?string} the state of the request and its signer's role */
function ended(): array
{
    $request = DB::table('signing_requests')->where('id', test()->request)->first();
    $role = DB::table('tenant_memberships')->where(['tenant_id' => test()->p->owner->tenantId, 'user_id' => test()->p->bia])->value('role');

    return [$request->status, $role];
}

function claimEvents(): int
{
    return DB::table('audit_events')->where('event_type', 'signing_request.signer_claimed')->count();
}

it('binds once when the same person accepts twice at the same moment', function (): void {
    holdRequest();
    $one = claimant();
    queued(1);
    $two = claimant();
    queued(2);
    $this->other->exec('COMMIT');

    expect([$one->line(), $two->line()])->toBe(['ok ', 'ok '])
        ->and(ended())->toBe(['open', 'signer'])->and(claimEvents())->toBe(1)
        ->and(DB::table('tenant_memberships')->where('user_id', $this->p->bia)->where('tenant_id', $this->p->owner->tenantId)->count())->toBe(1);
});

it('orders acceptance against replacement and cancellation, leaving nothing half done', function (string $rival, bool $rivalFirst): void {
    holdRequest();
    $start = fn (): Child => invitationRival($rival, $this->request, $this->p->ana);
    $first = $rivalFirst ? $start() : claimant();
    queued(1);
    $second = $rivalFirst ? claimant() : $start();
    queued(2);
    $this->other->exec('COMMIT');
    [$rivalAnswer, $claimAnswer] = $rivalFirst ? [$first->line(), $second->line()] : [$second->line(), $first->line()];

    if ($rivalFirst) {
        // The link was replaced, or the request cancelled, before the acceptance read it again.
        expect($claimAnswer)->toBe('refused not_found')->and(ended()[1])->toBeNull()->and(claimEvents())->toBe(0)
            ->and(ended()[0])->toBe($rival === 'sent-cancel' ? 'cancelled' : 'awaiting_signer');
    } else {
        expect($claimAnswer)->toBe('ok ')->and(claimEvents())->toBe(1)
            ->and($rivalAnswer)->toBe($rival === 'sent-cancel' ? 'ok ' : 'ok nothing')
            ->and(ended()[0])->toBe($rival === 'sent-cancel' ? 'cancelled' : 'open');
    }
    expect(DB::table('signing_usage')->where('request_id', $this->request)->value('state'))
        ->toBe($rival === 'sent-cancel' ? 'released' : 'reserved');
})->with(['sent-replace', 'sent-cancel'])->with(['rival first' => true, 'claim first' => false]);

it('refuses an acceptance that was waiting while its ground was taken away', function (string $change): void {
    // The change is made by the session the acceptance waits for, and commits before it goes on.
    $this->other->exec('BEGIN');
    match ($change) {
        'suspended workspace' => $this->other->exec("UPDATE tenants SET status = 'suspended' WHERE id = '{$this->p->owner->tenantId}'"),
        'archived document' => $this->other->exec("UPDATE documents SET archived_at = clock_timestamp() WHERE id = '{$this->p->document}'"),
        'revoked membership' => null,
        'expired' => $this->other->query("SELECT 1 FROM signing_requests WHERE id = '{$this->request}' FOR NO KEY UPDATE"),
    };
    if ($change === 'revoked membership') {
        $this->other->exec("INSERT INTO tenant_memberships (id, tenant_id, user_id, role, status) VALUES (uuidv7(), '{$this->p->owner->tenantId}', '{$this->p->bia}', 'signer', 'revoked')");
    }
    $claim = claimant();
    queued(1);
    if ($change === 'expired') {
        // Committed on the watching connection: the deadline passes while the acceptance waits for the request.
        Invited::expire($this->request);
    }
    $this->other->exec('COMMIT');

    expect($claim->line())->toBe('refused not_found')
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('awaiting_signer')
        ->and(claimEvents())->toBe(0)
        ->and(DB::table('tenant_memberships')->where(['tenant_id' => $this->p->owner->tenantId, 'user_id' => $this->p->bia, 'status' => 'active'])->count())->toBe(0);
})->with(['suspended workspace', 'archived document', 'revoked membership', 'expired']);

it('accepts an application\'s invitation only while the application is active', function (bool $disableFirst): void {
    $context = Developers::context('dev@example.test');
    $application = Developers::application($context, 'Sistema A');
    $credential = Developers::credential($context, $application, Scope::cases());
    $who = new ApplicationIdentity($context->tenantId, $application, $credential->credential['id']);
    $bytes = Streams::pdf(1_500, 'api');
    $uploaded = app(ApiDocuments::class)->create($who, str_repeat('k', 24), Streams::of($bytes), hash('sha256', $bytes), null, 'api.pdf');
    $created = app(SigningRequests::class)->create($who, str_repeat('r', 24), [
        'document_version_id' => $uploaded['body']['latest_version']['id'], 'signer_email' => 'bia@example.test',
        'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb',
    ])['body'];
    [$request, $hash] = [$created['id'], hash('sha256', Invited::token($created['signing_url']))];

    // The application row is held, which both the acceptance and the deactivation need.
    $this->other->exec('BEGIN');
    $this->other->query("SELECT 1 FROM applications WHERE id = '$application' FOR NO KEY UPDATE");
    $disable = fn (): Child => $this->hub->child([], base_path('tests/Support/domain-child.php'), 'disable-application', $context->tenantId, $context->userId, $application);
    $claim = fn (): Child => $this->hub->child([], base_path('tests/Support/domain-child.php'), 'claim', $context->tenantId, $this->p->bia, $request, $hash);
    $first = $disableFirst ? $disable() : $claim();
    queued(1);
    $second = $disableFirst ? $claim() : $disable();
    queued(2);
    $this->other->exec('COMMIT');
    [$disabled, $claimed] = $disableFirst ? [$first->line(), $second->line()] : [$second->line(), $first->line()];

    expect($disabled)->toBe('ok ')->and($claimed)->toBe($disableFirst ? 'refused not_found' : 'ok ')
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe($disableFirst ? 'awaiting_signer' : 'open');
})->with(['disable first' => true, 'claim first' => false]);

it('releases nothing when an attempt is committed while the expiry release waits for the request', function (): void {
    app(HostedInvitation::class)->claim($this->p->bia, $this->request, $this->hash);
    DB::unprepared('ALTER TABLE application_signing_requests DISABLE TRIGGER USER');
    DB::update("UPDATE application_signing_requests SET expires_at = clock_timestamp() + interval '3 seconds' WHERE request_id = ?", [$this->request]);
    DB::unprepared('ALTER TABLE application_signing_requests ENABLE TRIGGER USER');
    // An attempt created before the deadline, on this connection, not yet committed.
    DB::beginTransaction();
    DB::select('SELECT 1 FROM signing_requests WHERE id = ? FOR NO KEY UPDATE', [$this->request]);
    DB::insert(
        'INSERT INTO signing_attempts (id, tenant_id, signing_request_id, document_version_id, restore_epoch, integrity_generation, status, origin, expires_at) '
        ."SELECT uuidv7(), r.tenant_id, r.id, r.document_version_id, i.restore_epoch, i.integrity_generation, 'preparing', ?, clock_timestamp() + interval '1 second' "
        .'FROM signing_requests r CROSS JOIN installation i WHERE r.id = ?',
        [Hub::ORIGIN, $this->request],
    );
    DB::select('SELECT pg_sleep(3.2)');
    $release = invitationRival('release-expired', $this->request, $this->p->ana);
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) $this->other->query("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->fetchColumn() < 1) {
        expect(hrtime(true))->toBeLessThan($deadline, 'the release should wait for the request');
        usleep(2_000);
    }
    DB::commit();

    expect($release->line())->toBe('ok 0')
        ->and(DB::table('signing_usage')->where('request_id', $this->request)->value('state'))->toBe('reserved');
});
