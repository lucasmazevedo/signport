<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SignerAccess;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Streams;

/**
 * MVP-4a signer isolation: a person bound to one request of someone else's tenant reaches that request and the exact
 * version bound to it, and nothing else.
 */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->signer = Domain::user('invited@example.test');
    $this->signerMembership = Domain::member($this->a->tenant, $this->signer, 'signer');
    $intake = app(DocumentIntake::class);
    $this->doc = $intake->createDocument($this->a->actor(), Streams::of(Streams::pdf(2_000, 'v1')), 'contrato.pdf');
    $this->v2 = $intake->addVersion($this->a->actor(), $this->doc->documentId, Streams::of(Streams::pdf(2_000, 'v2')));
    $this->other = $intake->createDocument($this->a->actor(), Streams::of(Streams::pdf(2_000, 'other')), 'outro.pdf');
    $this->request = app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->doc->version->id, $this->signerMembership, Purpose::DocumentSignature);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function sigRefusal(callable $work): ?Refusal
{
    try {
        $work();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

function sigAccess(): SignerAccess
{
    return app(SignerAccess::class);
}

it('gives the invited signer its request and the exact bound version, and only those', function (): void {
    $assigned = sigAccess()->assigned($this->signer);
    expect($assigned)->toHaveCount(1)
        ->and($assigned[0]->id)->toBe($this->request)
        ->and($assigned[0]->fileName)->toBe('contrato.pdf')
        ->and($assigned[0]->versionNumber)->toBe(1)
        ->and($assigned[0]->status)->toBe('open')
        ->and($assigned[0]->ownDocument)->toBeFalse()
        ->and(sigAccess()->content($this->signer, $this->request)->bytes)->toBe(Streams::pdf(2_000, 'v1'));
});

it('refuses the signer everything else of the tenant, directly', function (): void {
    $actor = new Actor($this->a->tenant, $this->signer);
    $library = app(DocumentLibrary::class);
    expect(sigRefusal(fn () => $library->list($actor)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => $library->counts($actor)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => $library->find($actor, $this->other->documentId)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => $library->content($actor, $this->doc->documentId, 2)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => $library->content($actor, $this->doc->documentId, 1)))->toBe(Refusal::NotFound)
        // The signer path names a request, never a document or a version: another person's request is not found.
        ->and(sigRefusal(fn () => sigAccess()->content($this->b->user, $this->request)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => sigAccess()->find($this->b->user, $this->request)))->toBe(Refusal::NotFound)
        ->and(sigAccess()->assigned($this->b->user))->toBe([]);
});

it('does not bind a later version to the request', function (): void {
    expect(sigAccess()->content($this->signer, $this->request)->versionNumber)->toBe(1)
        ->and(app(DocumentLibrary::class)->content($this->a->actor(), $this->doc->documentId, 2)->bytes)->toBe(Streams::pdf(2_000, 'v2'));
});

it('stops when the request is no longer open, or the membership, user or tenant stops being active', function (string $table, string $column, string $value): void {
    $ids = ['signing_requests' => $this->request, 'tenant_memberships' => $this->signerMembership, 'users' => $this->signer, 'tenants' => $this->a->tenant];
    DB::table($table)->where('id', $ids[$table])->update([$column => $value]);
    expect(sigRefusal(fn () => sigAccess()->content($this->signer, $this->request)))->toBe(Refusal::NotFound);
    if ($table !== 'signing_requests') {
        expect(sigRefusal(fn () => sigAccess()->find($this->signer, $this->request)))->toBe(Refusal::NotFound);
        // A suspended user has no list at all; for the others the request simply is not listed any more.
        $listed = $table === 'users' ? sigRefusal(fn () => sigAccess()->assigned($this->signer)) : sigAccess()->assigned($this->signer);
        expect($listed)->toBe($table === 'users' ? Refusal::NotFound : []);
    }
})->with([
    ['signing_requests', 'status', 'cancelled'],
    ['tenant_memberships', 'status', 'revoked'],
    ['users', 'status', 'suspended'],
    ['tenants', 'status', 'suspended'],
]);

it('treats a malformed or unknown request id as not found', function (string $id): void {
    expect(sigRefusal(fn () => sigAccess()->find($this->signer, $id)))->toBe(Refusal::NotFound)
        ->and(sigRefusal(fn () => sigAccess()->content($this->signer, $id)))->toBe(Refusal::NotFound);
})->with(['not-a-uuid', '01A29147-FC86-7D78-B43C-1AECBF552072', '01a29147-fc86-7d78-b43c-1aecbf552072', "'; DROP TABLE users; --"]);

it('does not call a request of an administrator in a tenant that is not theirs their own', function (): void {
    $admin = Domain::user('other-admin@example.test');
    $membership = Domain::member($this->a->tenant, $admin, 'admin');
    $request = app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->other->version->id, $membership, Purpose::DocumentSignature);
    expect(sigAccess()->find($admin, $request)->ownDocument)->toBeFalse();
});

it('lists the person own signing of their own document as their own', function (): void {
    DB::table('tenants')->where('id', $this->a->tenant)->update(['kind' => 'personal', 'owner_user_id' => $this->a->user]);
    $own = app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->other->version->id, $this->a->membership, Purpose::ReportSignature);
    $mine = sigAccess()->assigned($this->a->user);
    expect($mine)->toHaveCount(1)
        ->and($mine[0]->id)->toBe($own)
        ->and($mine[0]->ownDocument)->toBeTrue()
        // The administrator is not shown the request that is bound to the invited signer.
        ->and(array_map(fn ($r) => $r->id, $mine))->not->toContain($this->request);
});

it('records the preview of the bound version in the audit without a file name, as the signer', function (): void {
    sigAccess()->content($this->signer, $this->request, 'preview');
    $event = DB::table('audit_events')->where('event_type', 'document.downloaded')->orderByDesc('id')->first();
    expect($event->actor_id)->toBe($this->signer)
        ->and($event->actor_type)->toBe('user')
        ->and($event->tenant_id)->toBe($this->a->tenant)
        ->and($event->target_id)->toBe($this->doc->version->id)
        ->and(json_decode((string) $event->details, true)['kind'])->toBe('preview')
        ->and(json_encode($event))->not->toContain('contrato');
});
