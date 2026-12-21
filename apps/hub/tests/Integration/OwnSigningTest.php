<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\DocumentIntake;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Signatures\OwnSigning;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Streams;

beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->doc = app(DocumentIntake::class)->createDocument($this->a->actor(), Streams::of(Streams::pdf(2_000, 'v1')), 'contrato.pdf');
});

afterEach(function (): void {
    $this->hub->destroy();
});

function ownRefusal(callable $work): ?Refusal
{
    try {
        $work();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

it('creates one open request for the exact version and finds it again', function (): void {
    $first = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    $second = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    $row = DB::table('signing_requests')->where('id', $first)->first();
    expect($second)->toBe($first)
        ->and(DB::table('signing_requests')->count())->toBe(1)
        ->and($row->status)->toBe('open')
        ->and($row->document_version_id)->toBe($this->doc->version->id)
        ->and($row->signer_membership_id)->toBe($this->a->membership)
        ->and(DB::table('audit_events')->where('event_type', 'signing_request.created')->count())->toBe(1);
});

it('asks again for a new version, and again after the first request is cancelled', function (): void {
    $one = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    $v2 = app(DocumentIntake::class)->addVersion($this->a->actor(), $this->doc->documentId, Streams::of(Streams::pdf(2_000, 'v2')));
    $two = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 2);
    app(SigningWorkflow::class)->cancelRequest($this->a->actor(), $one);
    $again = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    expect([$one, $two, $again])->each->toBeString()
        ->and(count(array_unique([$one, $two, $again])))->toBe(3)
        ->and(DB::table('signing_requests')->where('id', $two)->value('document_version_id'))->toBe($v2->version->id);
});

it('refuses a version that does not exist, another tenant document, an archived one and a signer-only member', function (): void {
    $archived = app(DocumentIntake::class)->createDocument($this->a->actor(), Streams::of(Streams::pdf(2_000, 'arc')), 'velho.pdf');
    DB::table('documents')->where('id', $archived->documentId)->update(['archived_at' => DB::raw('clock_timestamp()')]);
    $invited = Domain::user('invited@example.test');
    Domain::member($this->a->tenant, $invited, 'signer');
    $own = app(OwnSigning::class);
    expect(ownRefusal(fn () => $own->start($this->a->actor(), $this->doc->documentId, 9)))->toBe(Refusal::NotFound)
        ->and(ownRefusal(fn () => $own->start($this->a->actor(), 'not-a-uuid', 1)))->toBe(Refusal::NotFound)
        ->and(ownRefusal(fn () => $own->start($this->b->actor(), $this->doc->documentId, 1)))->toBe(Refusal::NotFound)
        ->and(ownRefusal(fn () => $own->start($this->a->actor(), $archived->documentId, 1)))->toBe(Refusal::Conflict)
        ->and(ownRefusal(fn () => $own->start(new Actor($this->a->tenant, $invited), $this->doc->documentId, 1)))->toBe(Refusal::Forbidden)
        ->and(DB::table('signing_requests')->count())->toBe(0);
});

it('lets the database refuse a second open request of the same version and signer', function (): void {
    app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    try {
        DB::table('signing_requests')->insert([
            'tenant_id' => $this->a->tenant, 'document_version_id' => $this->doc->version->id, 'signer_membership_id' => $this->a->membership,
            'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb', 'status' => 'open', 'self_requested' => true,
        ]);
        $state = 'inserted';
    } catch (QueryException $problem) {
        $state = $problem->errorInfo[0].' '.(int) str_contains($problem->getMessage(), 'signing_requests_one_open_own_per_signer');
    }
    expect($state)->toBe('23505 1');
});

it('refuses a second open request for the same version and signer, whatever the purpose, as a conflict', function (): void {
    $workflow = app(SigningWorkflow::class);
    $workflow->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::DocumentSignature, selfRequested: true);
    expect(ownRefusal(fn () => $workflow->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::ReportSignature, selfRequested: true)))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_requests')->count())->toBe(1);
});

it('refuses a request on an archived document inside the request transaction', function (): void {
    DB::table('documents')->where('id', $this->doc->documentId)->update(['archived_at' => DB::raw('clock_timestamp()')]);
    expect(ownRefusal(fn () => app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::DocumentSignature)))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_requests')->count())->toBe(0);
});

it('does not hand back an open request made for another purpose', function (): void {
    app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::ReportSignature, selfRequested: true);
    expect(ownRefusal(fn () => app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1)))->toBe(Refusal::Conflict)
        ->and(DB::table('signing_requests')->count())->toBe(1);
});

it('limits only the requests of the person\'s own: another creator may hold several, and none is handed back', function (): void {
    $workflow = app(SigningWorkflow::class);
    $first = $workflow->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::DocumentSignature);
    $second = $workflow->createRequest($this->a->actor(), $this->doc->version->id, $this->a->membership, Purpose::DocumentSignature);
    $own = app(OwnSigning::class)->start($this->a->actor(), $this->doc->documentId, 1);
    expect([$first, $second])->not->toContain($own)->and(DB::table('signing_requests')->count())->toBe(3);
    expect(fn () => DB::table('signing_requests')->where('id', $own)->update(['self_requested' => false]))->toThrow(QueryException::class);
});
