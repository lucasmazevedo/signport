<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\DocumentIntake;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Postgres;
use Tests\Support\Streams;

/**
 * "Assinar este documento" submitted twice at the same moment. Real processes and database sessions; no sleep decides
 * anything. A second session holds the signing_requests table in EXCLUSIVE mode (reads still pass), so every process
 * has read "no open request yet" and then waits at its INSERT. The lock is released only after all of them wait.
 */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $intake = app(DocumentIntake::class);
    $this->docA = $intake->createDocument($this->a->actor(), Streams::of(Streams::pdf(2_000, 'a1')), 'a.pdf');
    $intake->addVersion($this->a->actor(), $this->docA->documentId, Streams::of(Streams::pdf(2_000, 'a2')));
    $this->docB = $intake->createDocument($this->b->actor(), Streams::of(Streams::pdf(2_000, 'b1')), 'b.pdf');
    $this->other = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function raceSign(Hub $hub, Domain $domain, string $document, int $version): Child
{
    return $hub->child([], base_path('tests/Support/domain-child.php'), 'own-sign', $domain->tenant, $domain->user, $document, (string) $version);
}

function raceWaiting(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

function raceId(string $line): string
{
    expect($line)->toStartWith('ok ');

    return substr($line, 3);
}

it('gives two simultaneous submissions the same single open request', function (): void {
    $this->other->exec('BEGIN; LOCK TABLE signing_requests IN EXCLUSIVE MODE');
    $one = raceSign($this->hub, $this->a, $this->docA->documentId, 1);
    $two = raceSign($this->hub, $this->a, $this->docA->documentId, 1);
    raceWaiting(2);
    $this->other->exec('COMMIT');
    $first = raceId($one->line());
    $second = raceId($two->line());
    expect($first)->toBe($second)
        ->and(DB::table('signing_requests')->count())->toBe(1)
        ->and(DB::table('signing_requests')->where('id', $first)->value('status'))->toBe('open')
        ->and(DB::table('audit_events')->where('event_type', 'signing_request.created')->count())->toBe(1);
});

it('does not merge requests of another version or of another tenant', function (): void {
    $this->other->exec('BEGIN; LOCK TABLE signing_requests IN EXCLUSIVE MODE');
    $children = [
        raceSign($this->hub, $this->a, $this->docA->documentId, 1),
        raceSign($this->hub, $this->a, $this->docA->documentId, 1),
        raceSign($this->hub, $this->a, $this->docA->documentId, 2),
        raceSign($this->hub, $this->b, $this->docB->documentId, 1),
    ];
    raceWaiting(4);
    $this->other->exec('COMMIT');
    [$a1, $a1b, $a2, $b1] = array_map(fn (Child $child): string => raceId($child->line()), $children);
    expect($a1)->toBe($a1b)
        ->and(count(array_unique([$a1, $a2, $b1])))->toBe(3)
        ->and(DB::table('signing_requests')->count())->toBe(3)
        ->and(DB::table('signing_requests')->where('id', $b1)->value('tenant_id'))->toBe($this->b->tenant)
        ->and(DB::table('signing_requests')->where('id', $a2)->value('document_version_id'))->not->toBe(DB::table('signing_requests')->where('id', $a1)->value('document_version_id'));
});

it('does not give a caller the request of another signer, and does not hide a real refusal', function (): void {
    // Another signer's open request for the same version exists first: it is not this caller's request.
    $invited = Domain::user('invited@example.test');
    $membership = Domain::member($this->a->tenant, $invited, 'admin');
    $foreign = app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->docA->version->id, $membership, Purpose::DocumentSignature);
    $mine = raceId(raceSign($this->hub, $this->a, $this->docA->documentId, 1)->line());
    expect($mine)->not->toBe($foreign)->and(DB::table('signing_requests')->count())->toBe(2);
    // A document archived in the meantime is a refusal of the business, not a recovered request.
    DB::table('documents')->where('id', $this->docA->documentId)->update(['archived_at' => DB::raw('clock_timestamp()')]);
    expect(raceSign($this->hub, $this->a, $this->docA->documentId, 2)->line())->toBe('refused conflict')
        ->and(DB::table('signing_requests')->count())->toBe(2);
});

it('passes on the refusal of a document archived after it was first read', function (): void {
    $this->other->beginTransaction();
    $this->other->prepare('UPDATE documents SET archived_at = clock_timestamp() WHERE id = ?')->execute([$this->docA->documentId]);
    $child = raceSign($this->hub, $this->a, $this->docA->documentId, 1);
    raceWaiting(1);
    $this->other->commit();
    expect($child->line())->toBe('refused conflict')
        ->and(DB::table('signing_requests')->count())->toBe(0)
        ->and(DB::table('audit_events')->where('event_type', 'signing_request.created')->count())->toBe(0);
});
