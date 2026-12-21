<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountInvalid;
use App\Domain\Accounts\AccountService;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\DomainRefused;
use App\Domain\PublicApi\Entitlements;
use App\Domain\PublicApi\SigningRequests;
use App\Domain\Refusal;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\InvitationDelivery;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SentRequests;
use App\Domain\Signatures\SignerAccess;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Outbox\OutboxWorker;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Invited;

/** MVP-4a: the invitation a person sends and accepts, on a real PostgreSQL. Synthetic data only. */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->p = Invited::people();
    $this->invitations = app(HostedInvitation::class);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function refusalOf(Closure $work): ?Refusal
{
    try {
        $work();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

function role(string $tenant, string $user): ?string
{
    return DB::table('tenant_memberships')->where(['tenant_id' => $tenant, 'user_id' => $user])->value('role');
}

function usageState(string $requestId): ?string
{
    return DB::table('signing_usage')->where('request_id', $requestId)->value('state');
}

it('creates one waiting request per submission of the form, reserves its use once and keeps no token', function (): void {
    $sent = app(SentRequests::class);
    $first = $sent->invite($this->p->owner, $this->p->document, 1, 'BIA@example.test', Purpose::DocumentSignature, 7);
    $second = $sent->invite($this->p->owner, $this->p->document, 1, 'bia@example.test', Purpose::DocumentSignature, 7);
    $other = $sent->invite($this->p->owner, $this->p->document, 2, 'bia@example.test', Purpose::DocumentSignature, 7);

    expect($second)->toBe($first)->and($other)->not->toBe($first)
        ->and(DB::table('signing_requests')->where('status', 'awaiting_signer')->count())->toBe(2)
        ->and(DB::table('signing_usage')->where('state', 'reserved')->count())->toBe(2)
        ->and(DB::table('signing_invitations')->count())->toBe(0)
        ->and(Domain::events($first))->toBe(['signing_request.created']);
    $token = $this->p->link($first);
    $stored = json_encode([DB::table('outbox_events')->get(), DB::table('audit_events')->get(), DB::table('signing_invitations')->get(['tenant_id'])]);
    expect($token)->toMatch('/\A[A-Za-z0-9_-]{43}\z/')->and($stored)->not->toContain($token)->not->toContain('bia@example.test');
});

it('sends the e-mail through the outbox with the link, and a repeated delivery replaces the link', function (): void {
    config()->set('mail.default', 'array');
    $id = app(SentRequests::class)->invite($this->p->owner, $this->p->document, 1, 'bia@example.test', Purpose::DocumentSignature, 7);
    expect(app(OutboxWorker::class)->runOnce()['sent'])->toBe(1);
    $mail = app('mail.manager')->mailer('array')->getSymfonyTransport()->messages();
    $text = $mail->first()->getOriginalMessage()->getTextBody();
    expect($mail)->toHaveCount(1)->and($text)->toContain("/sign/$id#t=")->not->toContain('Contrato')->not->toContain('Ana Teste');
    preg_match('/#t=([A-Za-z0-9_-]{43})/', $text, $found);
    expect($this->invitations->state($id, hash('sha256', $found[1])))->toBe('usable');
    $delivery = app(InvitationDelivery::class)->deliver($this->p->owner->tenantId, $id);
    $again = app(InvitationDelivery::class)->deliver($this->p->owner->tenantId, $id);

    expect($delivery['email'])->toBe('bia@example.test')
        ->and($delivery['url'])->toStartWith(Hub::ORIGIN."/sign/$id#t=")
        ->and($this->invitations->state($id, hash('sha256', Invited::token($delivery['url']))))->toBe('invalid')
        ->and($this->invitations->state($id, hash('sha256', Invited::token($again['url']))))->toBe('usable')
        ->and($this->invitations->state($id, hash('sha256', $found[1])))->toBe('invalid')
        ->and(DB::table('signing_invitations')->whereNull('revoked_at')->count())->toBe(1);
});

it('refuses to invite oneself, another tenant\'s document, an archived one or an unknown deadline', function (): void {
    $sent = app(SentRequests::class);
    $bia = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->p->bia)->value('id'), $this->p->bia);
    expect(fn () => $sent->invite($this->p->owner, $this->p->document, 1, 'ana@example.test', Purpose::DocumentSignature, 7))->toThrow(AccountInvalid::class)
        ->and(fn () => $sent->invite($this->p->owner, $this->p->document, 1, 'bia@example.test', Purpose::DocumentSignature, 365))->toThrow(AccountInvalid::class)
        ->and(refusalOf(fn () => $sent->invite($bia, $this->p->document, 1, 'c@example.test', Purpose::DocumentSignature, 7)))->toBe(Refusal::NotFound);
    app(DocumentLibrary::class)->archive($this->p->owner, $this->p->document);
    expect(refusalOf(fn () => $sent->invite($this->p->owner, $this->p->document, 1, 'bia@example.test', Purpose::DocumentSignature, 7)))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_requests')->count())->toBe(0);
});

it('binds only the intended verified account, once, with a seat that only signs', function (): void {
    [$id, $token] = $this->p->invite();
    $hash = hash('sha256', $token);
    $carla = app(AccountService::class)->createVerified('Carla', 'carla@example.test', Invited::PASSWORD);

    expect($this->invitations->preview($carla, $id, $hash))->toBe(['state' => 'usable', 'forYou' => false, 'purpose' => null, 'expiresAt' => null])
        ->and(refusalOf(fn () => $this->invitations->claim($carla, $id, $hash)))->toBe(Refusal::NotFound)
        ->and(role($this->p->owner->tenantId, $carla))->toBeNull()
        ->and($this->invitations->preview($this->p->bia, $id, $hash)['forYou'])->toBeTrue()
        // A wrong token binds nobody, whoever holds the account.
        ->and(refusalOf(fn () => $this->invitations->claim($this->p->bia, $id, str_repeat('0', 64))))->toBe(Refusal::NotFound)
        ->and(role($this->p->owner->tenantId, $this->p->bia))->toBeNull();

    $this->invitations->claim($this->p->bia, $id, $hash);
    $this->invitations->claim($this->p->bia, $id, $hash);

    expect(DB::table('signing_requests')->where('id', $id)->value('status'))->toBe('open')
        ->and(role($this->p->owner->tenantId, $this->p->bia))->toBe('signer')
        ->and(Domain::events($id))->toBe(['signing_request.created', 'signing_request.signer_claimed'])
        ->and($this->invitations->state($id, $hash))->toBe('invalid')
        // Only the assigned version of the assigned request: no library.
        ->and(app(SignerAccess::class)->find($this->p->bia, $id)->versionNumber)->toBe(1)
        ->and(refusalOf(fn () => app(DocumentLibrary::class)->find(new Actor($this->p->owner->tenantId, $this->p->bia), $this->p->document)))->toBe(Refusal::NotFound)
        ->and(refusalOf(fn () => app(SentRequests::class)->find(new Actor($this->p->owner->tenantId, $this->p->bia), $id)))->toBe(Refusal::NotFound);
});

it('does not accept for an unverified address, a revoked membership, or keeps an administrator\'s role', function (): void {
    [$id, $token] = $this->p->invite();
    DB::update('UPDATE users SET email_verified_at = NULL WHERE id = ?', [$this->p->bia]);
    expect(refusalOf(fn () => $this->invitations->claim($this->p->bia, $id, hash('sha256', $token))))->toBe(Refusal::NotFound);
    DB::update('UPDATE users SET email_verified_at = now() WHERE id = ?', [$this->p->bia]);

    $membership = Domain::member($this->p->owner->tenantId, $this->p->bia, 'admin');
    DB::update("UPDATE tenant_memberships SET status = 'revoked' WHERE id = ?", [$membership]);
    expect(refusalOf(fn () => $this->invitations->claim($this->p->bia, $id, hash('sha256', $token))))->toBe(Refusal::NotFound)
        ->and(DB::table('tenant_memberships')->where('id', $membership)->value('status'))->toBe('revoked');
    DB::update("UPDATE tenant_memberships SET status = 'active' WHERE id = ?", [$membership]);
    $this->invitations->claim($this->p->bia, $id, hash('sha256', $token));
    expect(role($this->p->owner->tenantId, $this->p->bia))->toBe('admin');
});

it('ends at the deadline, before and after acceptance, and gives the use back once', function (): void {
    [$waiting, $waitingToken] = $this->p->invite();
    [$accepted, $acceptedToken] = $this->p->invite('carla@example.test');
    $carla = app(AccountService::class)->createVerified('Carla', 'carla@example.test', Invited::PASSWORD);
    $this->invitations->claim($carla, $accepted, hash('sha256', $acceptedToken));
    Invited::expire($waiting);
    Invited::expire($accepted);
    $signer = app(SignerAccess::class);

    expect($this->invitations->state($waiting, hash('sha256', $waitingToken)))->toBe('expired')
        ->and(refusalOf(fn () => $this->invitations->claim($this->p->bia, $waiting, hash('sha256', $waitingToken))))->toBe(Refusal::NotFound)
        ->and($signer->find($carla, $accepted)->status)->toBe('expired')
        ->and($signer->pendingCount($carla))->toBe(0)
        ->and(refusalOf(fn () => $signer->content($carla, $accepted)))->toBe(Refusal::NotFound)
        ->and(refusalOf(fn () => $signer->cancel($carla, $accepted)))->toBe(Refusal::Conflict)
        ->and(refusalOf(fn () => app(SentRequests::class)->resend($this->p->owner, $waiting)))->toBe(Refusal::Conflict)
        ->and(app(InvitationDelivery::class)->deliver($this->p->owner->tenantId, $waiting))->toBeNull()
        ->and(app(Entitlements::class)->releaseExpired())->toBe(2)
        ->and(app(Entitlements::class)->releaseExpired())->toBe(0)
        ->and([usageState($waiting), usageState($accepted)])->toBe(['released', 'released']);
});

it('records one cancellation and one release, by the sender or by the signer', function (string $who): void {
    [$id, $token] = $this->p->invite();
    $this->invitations->claim($this->p->bia, $id, hash('sha256', $token));
    $sent = app(SentRequests::class);
    $cancel = $who === 'sender' ? fn () => $sent->cancel($this->p->owner, $id) : fn () => app(SignerAccess::class)->cancel($this->p->bia, $id);
    $cancel();
    $again = refusalOf($cancel);
    $row = DB::table('application_signing_requests')->where('request_id', $id)->first();
    $usage = DB::table('signing_usage')->where('request_id', $id)->value('settled_at');

    expect($again)->toBe($who === 'sender' ? null : Refusal::Conflict)
        ->and($row->cancelled_at)->not->toBeNull()->and($row->cancelled_by)->toBe('user')
        ->and(usageState($id))->toBe('released')->and($usage)->not->toBeNull()
        ->and(DB::table('audit_events')->where(['event_type' => 'signing_request.cancelled', 'target_id' => $id])->pluck('actor_id')->all())
        ->toBe([$who === 'sender' ? $this->p->ana : $this->p->bia]);
})->with(['sender', 'signer']);

it('lets only the sender see, resend or cancel a sent request', function (): void {
    [$id] = $this->p->invite();
    $sent = app(SentRequests::class);
    $bia = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->p->bia)->value('id'), $this->p->bia);

    expect($sent->find($this->p->owner, $id)->signerEmail)->toBe('bia@example.test')
        ->and($sent->all($bia))->toBe([])
        ->and(refusalOf(fn () => $sent->find($bia, $id)))->toBe(Refusal::NotFound)
        ->and(refusalOf(fn () => $sent->cancel($bia, $id)))->toBe(Refusal::NotFound)
        ->and(refusalOf(fn () => $sent->resend($bia, $id)))->toBe(Refusal::NotFound)
        ->and(DB::table('signing_requests')->where('id', $id)->value('status'))->toBe('awaiting_signer');
});

it('refuses an invitation that can no longer be claimed', function (string $change): void {
    [$id, $token] = $this->p->invite();
    $hash = hash('sha256', $token);
    match ($change) {
        'suspended workspace' => DB::update("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$this->p->owner->tenantId]),
        'suspended person' => DB::update("UPDATE users SET status = 'suspended' WHERE id = ?", [$this->p->bia]),
        'cancelled' => app(SentRequests::class)->cancel($this->p->owner, $id),
        'replaced' => $this->p->link($id),
    };

    expect(refusalOf(fn () => $this->invitations->claim($this->p->bia, $id, $hash)))->toBe(Refusal::NotFound)
        ->and(role($this->p->owner->tenantId, $this->p->bia))->toBeNull()
        ->and(DB::table('signing_requests')->where('id', $id)->value('signer_membership_id'))->toBeNull();
})->with(['suspended workspace', 'suspended person', 'cancelled', 'replaced']);

it('lets the signer who already holds the request accept again, whatever the link now is, changing nothing', function (): void {
    [$id, $token] = $this->p->invite();
    $this->invitations->claim($this->p->bia, $id, hash('sha256', $token));
    $this->invitations->claim($this->p->bia, $id, str_repeat('0', 64));

    expect(Domain::events($id))->toBe(['signing_request.created', 'signing_request.signer_claimed'])
        ->and(refusalOf(fn () => $this->invitations->claim($this->p->ana, $id, hash('sha256', $token))))->toBe(Refusal::NotFound);
});

it('keeps a person\'s invitation out of the Console', function (): void {
    [$id] = $this->p->invite();
    app(DeveloperAccess::class)->activate($this->p->ana);

    expect(refusalOf(fn () => app(SigningRequests::class)->cancelFromConsole(
        new DeveloperContext($this->p->owner->tenantId, $this->p->ana), $id)))->toBe(Refusal::NotFound)
        ->and(DB::table('signing_requests')->where('id', $id)->value('status'))->toBe('awaiting_signer');
});

it('sends again when asked right after the invitation, and once for a double click', function (): void {
    $sent = app(SentRequests::class);
    $id = $sent->invite($this->p->owner, $this->p->document, 1, 'bia@example.test', Purpose::DocumentSignature, 7);
    DB::select('SELECT pg_sleep(greatest(0, 3 - (60 - extract(second FROM clock_timestamp()))::double precision))');
    $sent->resend($this->p->owner, $id);
    $sent->resend($this->p->owner, $id);

    expect(DB::table('outbox_events')->where('kind', SentRequests::MAIL_INVITATION)->count())->toBe(2);
});
