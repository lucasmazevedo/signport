<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Postgres;

// Competing transactions in separate database sessions. A third session holds what the first one needs next, until
// the server shows both waiting.

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->a = Domain::tenant('a');
    $this->other = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function competitor(Hub $hub, Domain $domain, string $action, string $id): Child
{
    return $hub->child([], base_path('tests/Support/domain-child.php'), $action, $domain->tenant, $domain->user, $id);
}

function waiting(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

it('lets consent and cancellation of one attempt happen only one after the other', function (): void {
    $attempt = $this->a->prepared();
    $this->other->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    $consent = competitor($this->hub, $this->a, 'consent', $attempt);
    waiting(1);
    $cancel = competitor($this->hub, $this->a, 'cancel-attempt', $attempt);
    waiting(2);
    $this->other->exec('COMMIT');
    expect($consent->line())->toBe('ok ')->and($cancel->line())->toBe('ok ')
        ->and(Domain::status('signing_attempts', $attempt))->toBe('cancelled')
        ->and(Domain::events($attempt))->toBe(['consent.recorded', 'attempt.cancelled']);
});

it('takes no consent that comes after a cancellation that is still committing', function (): void {
    $attempt = $this->a->prepared();
    $this->other->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    $cancel = competitor($this->hub, $this->a, 'cancel-attempt', $attempt);
    waiting(1);
    $consent = competitor($this->hub, $this->a, 'consent', $attempt);
    // The consent process previews the committed, still awaiting, attempt and then waits for its row.
    waiting(2);
    $this->other->exec('COMMIT');
    expect($cancel->line())->toBe('ok ')->and($consent->line())->toBe('refused conflict')
        ->and(DB::table('consents')->count())->toBe(0);
});

it('compares an attempt with the installation values read after its locks', function (): void {
    $attempt = $this->a->prepared();
    $shown = app(Consents::class)->preview($this->a->actor(), $attempt)->sha256;
    // The exclusive L0 of a transaction that raises the integrity generation.
    $this->other->exec(sprintf('BEGIN; SELECT pg_advisory_xact_lock(%d)', 0x5349474E504F5254));
    $consent = $this->hub->child([], base_path('tests/Support/domain-child.php'), 'record-shown', $this->a->tenant, $this->a->user, $attempt, $shown);
    waiting(1);
    $this->other->exec('UPDATE installation SET integrity_generation = integrity_generation + 1; COMMIT');
    expect($consent->line())->toBe('refused conflict')->and(DB::table('consents')->count())->toBe(0);
});

it('waits for the row of the attempt before it judges consent', function (): void {
    $attempt = $this->a->prepared();
    $shown = app(Consents::class)->preview($this->a->actor(), $attempt)->sha256;
    $this->other->exec('BEGIN');
    $this->other->prepare("UPDATE signing_attempts SET status = 'cancelled', cancelled_at = clock_timestamp(), state_version = 2 WHERE id = ?")
        ->execute([$attempt]);
    $consent = $this->hub->child([], base_path('tests/Support/domain-child.php'), 'record-shown', $this->a->tenant, $this->a->user, $attempt, $shown);
    waiting(1);
    $this->other->exec('COMMIT');
    expect($consent->line())->toBe('refused conflict')->and(DB::table('consents')->count())->toBe(0);
});

it('cancels an attempt that was starting while its request was cancelled', function (): void {
    $request = $this->a->request();
    $installation = DB::selectOne('SELECT restore_epoch, integrity_generation FROM installation');
    $version = DB::table('signing_requests')->where('id', $request)->value('document_version_id');
    $this->other->exec('BEGIN');
    $this->other->prepare('INSERT INTO signing_attempts (tenant_id, signing_request_id, document_version_id, restore_epoch, '
        ."integrity_generation, status, origin, expires_at) VALUES (?, ?, ?, ?, ?, 'preparing', 'https://system.example.test', clock_timestamp())")
        ->execute([$this->a->tenant, $request, $version, $installation->restore_epoch, $installation->integrity_generation]);
    $cancel = competitor($this->hub, $this->a, 'cancel-request', $request);
    waiting(1);
    $this->other->exec('COMMIT');
    expect($cancel->line())->toBe('ok ')
        ->and(DB::table('signing_attempts')->pluck('status')->all())->toBe(['cancelled']);
});

it('numbers concurrent versions of one document distinctly', function (): void {
    $this->other->exec('BEGIN');
    $this->other->prepare('SELECT 1 FROM documents WHERE id = ? FOR UPDATE')->execute([$this->a->document]);
    $first = competitor($this->hub, $this->a, 'add-version', $this->a->document);
    $second = competitor($this->hub, $this->a, 'add-version', $this->a->document);
    waiting(2);
    $this->other->exec('COMMIT');
    $numbers = [$first->line(), $second->line()];
    sort($numbers);
    expect($numbers)->toBe(['ok 1', 'ok 2']);
});

it('revokes an authorization whose insert was still open when its key was revoked', function (): void {
    $attempt = $this->a->consented();
    $row = $this->a->authorizationRow($attempt);
    $this->other->exec('BEGIN');
    $this->other->prepare('INSERT INTO local_authorizations ('.implode(', ', array_keys($row)).') VALUES ('
        .implode(', ', array_fill(0, count($row), '?')).')')->execute(array_values($row));
    $revoke = $this->hub->artisan('signport:keys:revoke', $this->kid, '--force');
    waiting(1);
    $this->other->exec('COMMIT');
    expect($revoke->wait())->toBe(0, $revoke->output())
        ->and(Domain::status('local_authorizations', $row['id']))->toBe('revoked');
});

it('gives concurrent versions of one document different numbers and leaves no gap', function (): void {
    $document = $this->a->document;
    $this->other->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    $children = [];
    // All six start together: the lock timeout (2 s) runs from the first one's wait, so they must not start one by one.
    foreach (range(1, 6) as $i) {
        $children[] = competitor($this->hub, $this->a, 'intake-version', $document);
    }
    waiting(6);
    $this->other->exec('COMMIT');
    $numbers = array_map(fn (Child $child): string => $child->line(), $children);
    sort($numbers);
    expect($numbers)->toBe(['ok 1', 'ok 2', 'ok 3', 'ok 4', 'ok 5', 'ok 6'])
        ->and(DB::table('document_versions')->where('document_id', $document)->orderBy('version_number')->pluck('version_number')->all())->toBe([1, 2, 3, 4, 5, 6])
        ->and(count(glob($this->hub->path('documents/originals/*/*.pdf')) ?: []))->toBe(6);
});

it('orders an archive against a concurrent version: the version is either stored or refused, never both archived and extended', function (): void {
    $document = $this->a->document;
    $this->other->exec('BEGIN; LOCK TABLE audit_events IN EXCLUSIVE MODE');
    $version = competitor($this->hub, $this->a, 'intake-version', $document);
    waiting(1);
    $archive = competitor($this->hub, $this->a, 'archive-document', $document);
    waiting(2);
    $this->other->exec('COMMIT');
    $outcomes = [$version->line(), $archive->line()];
    expect($outcomes[1])->toBe('ok ')
        ->and($outcomes[0])->toBeIn(['ok 1', 'refused conflict'])
        ->and(DB::table('documents')->where('id', $document)->value('archived_at'))->not->toBeNull()
        ->and(DB::table('document_versions')->where('document_id', $document)->count())->toBe($outcomes[0] === 'ok 1' ? 1 : 0)
        // Whatever the order, a file exists only for a version that has a row.
        ->and(count(glob($this->hub->path('documents/originals/*/*.pdf')) ?: []))->toBe($outcomes[0] === 'ok 1' ? 1 : 0);
});
