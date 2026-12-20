<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\ApplicationDocumentPolicy;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\DenyApplicationDocuments;
use App\Domain\Documents\DocumentAccess;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\DocumentOperation;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Tenancy\Actor;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Domain;
use Tests\Support\FakeApplicationDocumentPolicy;
use Tests\Support\Hub;
use Tests\Support\Streams;

/**
 * The identity of the writer: an application is its own principal, never a user, and nothing is allowed to it unless the
 * policy that MVP-3 supplies says so; its real policy is exercised in PublicApiSigningTest (README, "Documentos").
 */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
    $this->app1 = new ApplicationIdentity($this->a->tenant, (string) Str::uuid7(), (string) Str::uuid7());
    $this->app2 = new ApplicationIdentity($this->a->tenant, (string) Str::uuid7(), (string) Str::uuid7());
});

afterEach(function (): void {
    $this->hub->destroy();
});

function appIntake(): DocumentIntake
{
    return app(DocumentIntake::class);
}

function appLibrary(): DocumentLibrary
{
    return app(DocumentLibrary::class);
}

function appPolicy(bool $ownership = true, bool $failOnCreated = false, ?string $linkTable = null): FakeApplicationDocumentPolicy
{
    $policy = new FakeApplicationDocumentPolicy($ownership, $failOnCreated, $linkTable);
    app()->instance(ApplicationDocumentPolicy::class, $policy);
    // The services are rebuilt from the container with this policy.
    app()->forgetInstance(DocumentIntake::class);
    app()->forgetInstance(DocumentLibrary::class);

    return $policy;
}

/** @return list<string> every file under the storage directory */
function appFiles(Hub $hub): array
{
    $found = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($hub->path('documents'), FilesystemIterator::SKIP_DOTS)) as $file) {
        $found[] = (string) $file;
    }
    sort($found);

    return $found;
}

function appRefusal(callable $work): ?Refusal
{
    try {
        $work();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

function appPdf(string $marker = 'app'): string
{
    return Streams::pdf(2_000, $marker);
}

it('refuses every application operation under the denying policy, and writes nothing', function (): void {
    app()->instance(ApplicationDocumentPolicy::class, new DenyApplicationDocuments);
    app()->forgetInstance(DocumentIntake::class);
    app()->forgetInstance(DocumentLibrary::class);
    $person = appIntake()->createDocument($this->a->actor(), Streams::of(appPdf('user')), 'a.pdf');
    $files = appFiles($this->hub);
    $documents = DB::table('documents')->count();
    $audits = DB::table('audit_events')->count();
    $create = appRefusal(fn () => appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'x.pdf'));
    $version = appRefusal(fn () => appIntake()->addVersion($this->app1, $person->documentId, Streams::of(appPdf())));
    $find = appRefusal(fn () => appLibrary()->find($this->app1, $person->documentId));
    $content = appRefusal(fn () => appLibrary()->content($this->app1, $person->documentId, 1));
    expect([$create, $version, $find, $content])->each->toBe(Refusal::Forbidden)
        ->and(appFiles($this->hub))->toBe($files)
        ->and(DB::table('documents')->count())->toBe($documents)
        ->and(DB::table('audit_events')->count())->toBe($audits)
        ->and(DB::table('document_versions')->count())->toBe(1);
});

it('stores the same bytes for an application as for a person, audited as an application and not as a user', function (): void {
    appPolicy();
    $bytes = appPdf('same');
    $viaPerson = appIntake()->createDocument($this->a->actor(), Streams::of($bytes), 'a.pdf');
    $viaApp = appIntake()->createDocument($this->app1, Streams::of($bytes), 'b.pdf');
    $row = DB::table('documents')->where('id', $viaApp->documentId)->first();
    $audit = DB::table('audit_events')->where('target_id', $viaApp->documentId)->orWhere('target_id', $viaApp->version->id)->get();
    expect($viaApp->version->sha256)->toBe($viaPerson->version->sha256)->toBe(hash('sha256', $bytes))
        ->and(file_get_contents($this->hub->path("documents/{$viaApp->version->storageRef}")))->toBe($bytes)
        ->and($viaApp->version->versionNumber)->toBe(1)
        ->and($row->created_by_user_id)->toBeNull()
        ->and($row->tenant_id)->toBe($this->a->tenant)
        ->and($audit)->toHaveCount(2)
        ->and($audit->pluck('actor_type')->unique()->all())->toBe(['application'])
        ->and($audit->pluck('actor_id')->unique()->all())->toBe([$this->app1->applicationId])
        ->and(DB::table('audit_events')->where('actor_id', $this->a->user)->where('actor_type', 'application')->count())->toBe(0);
});

it('runs the policy inside the transaction of each operation, with the document it concerns', function (): void {
    $policy = appPolicy();
    $stored = appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf');
    appIntake()->addVersion($this->app1, $stored->documentId, Streams::of(appPdf('v2')));
    appLibrary()->find($this->app1, $stored->documentId);
    appLibrary()->content($this->app1, $stored->documentId, 2);
    $levels = array_map(fn (array $call): bool => $call[3] > 0, $policy->calls);
    expect(array_unique($levels))->toBe([true])
        ->and(array_map(fn (array $call): string => $call[0], $policy->calls))->toContain('create', 'add_version', 'read')
        ->and(array_values(array_filter($policy->calls, fn (array $call): bool => $call[0] === 'add_version'))[0][2])->toBe($stored->documentId);
    // Every call named the application, never a user.
    expect(array_unique(array_map(fn (array $call): string => $call[1], $policy->calls)))->toBe([$this->app1->applicationId]);
});

it('numbers versions and keeps the audit of an application the same as for a person', function (): void {
    appPolicy();
    $first = appIntake()->createDocument($this->app1, Streams::of(appPdf('1')), 'a.pdf');
    $second = appIntake()->addVersion($this->app1, $first->documentId, Streams::of(appPdf('2')));
    expect($second->version->versionNumber)->toBe(2)
        ->and(DB::table('audit_events')->where('actor_type', 'application')->where('event_type', 'document.version_added')->count())->toBe(2);
    $read = appLibrary()->content($this->app1, $first->documentId, 2);
    expect($read->sha256)->toBe(hash('sha256', appPdf('2')))
        ->and(DB::table('audit_events')->where('event_type', 'document.downloaded')->value('actor_type'))->toBe('application');
});

it('does not let one application read or change what another application created', function (): void {
    appPolicy();
    $mine = appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf');
    $files = appFiles($this->hub);
    $versions = DB::table('document_versions')->count();
    $refusals = [
        appRefusal(fn () => appIntake()->addVersion($this->app2, $mine->documentId, Streams::of(appPdf('x')))),
        appRefusal(fn () => appLibrary()->find($this->app2, $mine->documentId)),
        appRefusal(fn () => appLibrary()->content($this->app2, $mine->documentId, 1)),
        // A document that a person uploaded in the App is not available to an application either.
        appRefusal(fn () => appLibrary()->find($this->app1, $this->a->document)),
        appRefusal(fn () => appIntake()->addVersion($this->app1, $this->a->document, Streams::of(appPdf('y')))),
    ];
    expect($refusals)->each->toBe(Refusal::NotFound)
        ->and(appFiles($this->hub))->toBe($files)
        ->and(DB::table('document_versions')->count())->toBe($versions);
});

it('keeps the tenant of the caller even when the policy allows everything', function (): void {
    appPolicy(ownership: false);
    $foreign = new ApplicationIdentity($this->b->tenant, (string) Str::uuid7(), (string) Str::uuid7());
    $files = appFiles($this->hub);
    $refusals = [
        appRefusal(fn () => appIntake()->addVersion($foreign, $this->a->document, Streams::of(appPdf()))),
        appRefusal(fn () => appLibrary()->find($foreign, $this->a->document)),
        appRefusal(fn () => appLibrary()->content($foreign, $this->a->document, 1)),
    ];
    $own = appIntake()->createDocument($foreign, Streams::of(appPdf()), 'b.pdf');
    expect($refusals)->each->toBe(Refusal::NotFound)
        ->and(DB::table('documents')->where('id', $own->documentId)->value('tenant_id'))->toBe($this->b->tenant)
        ->and(appFiles($this->hub))->toHaveCount(count($files) + 1);
});

it('rolls back the document, its audit and the file when the policy cannot write its link', function (): void {
    appPolicy(failOnCreated: true);
    $files = appFiles($this->hub);
    $documents = DB::table('documents')->count();
    $audits = DB::table('audit_events')->count();
    $refusal = appRefusal(fn () => appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf'));
    expect($refusal)->toBe(Refusal::Conflict)
        ->and(DB::table('documents')->count())->toBe($documents)
        ->and(DB::table('audit_events')->count())->toBe($audits)
        ->and(appFiles($this->hub))->toBe($files);
});

it('does not turn the identity of an application into a person, even when it carries the id of an administrator', function (): void {
    appPolicy();
    // An application whose id is the administrator's user id is still audited as an application, with no user rights.
    $lookalike = new ApplicationIdentity($this->a->tenant, $this->a->user, (string) Str::uuid7());
    $stored = appIntake()->createDocument($lookalike, Streams::of(appPdf()), 'a.pdf');
    expect(DB::table('documents')->where('id', $stored->documentId)->value('created_by_user_id'))->toBeNull()
        ->and(DB::table('audit_events')->where('target_id', $stored->documentId)->value('actor_type'))->toBe('application');
    // And the human path is unchanged: a member who is not an administrator is still refused, a real administrator is not.
    $member = Domain::user('member@example.test');
    Domain::member($this->a->tenant, $member, 'signer');
    expect(appRefusal(fn () => appIntake()->createDocument(new Actor($this->a->tenant, $member), Streams::of(appPdf()), 'm.pdf')))->toBe(Refusal::Forbidden)
        ->and(appRefusal(fn () => appIntake()->createDocument($this->a->actor(), Streams::of(appPdf('h')), 'h.pdf')))->toBeNull()
        ->and(appRefusal(fn () => appLibrary()->find(new Actor($this->a->tenant, $member), $stored->documentId)))->toBe(Refusal::NotFound);
});

it('refuses to authorize an application outside a transaction', function (): void {
    $access = app(DocumentAccess::class);
    expect(fn () => $access->authorize($this->app1, DocumentOperation::Create))->toThrow(LogicException::class)
        ->and(fn () => $access->created($this->app1, (string) Str::uuid7()))->toThrow(LogicException::class);
});

it('refuses by itself, in both of its methods, so a policy called out of order still refuses', function (): void {
    $policy = new DenyApplicationDocuments;
    $db = DB::connection();
    $db->beginTransaction();
    try {
        expect(appRefusal(fn () => $policy->created($db, $this->app1, (string) Str::uuid7())))->toBe(Refusal::Forbidden)
            ->and(appRefusal(fn () => $policy->authorize($db, $this->app1, DocumentOperation::Read, null)))->toBe(Refusal::Forbidden);
    } finally {
        $db->rollBack();
    }
});

it('undoes a link that the policy already wrote when a later step of the same operation fails', function (): void {
    DB::unprepared('CREATE TABLE fake_application_links (document_id uuid NOT NULL, application_id uuid NOT NULL)');
    DB::unprepared("CREATE FUNCTION fake_fail_version() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN RAISE EXCEPTION 'synthetic failure after the link'; END \$\$");
    DB::unprepared('CREATE TRIGGER fake_fail_version BEFORE INSERT ON document_versions FOR EACH ROW EXECUTE FUNCTION fake_fail_version()');
    try {
        appPolicy(linkTable: 'fake_application_links');
        $files = appFiles($this->hub);
        $documents = DB::table('documents')->count();
        $audits = DB::table('audit_events')->count();
        expect(fn () => appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf'))->toThrow(QueryException::class)
            ->and(DB::table('fake_application_links')->count())->toBe(0)
            ->and(DB::table('documents')->count())->toBe($documents)
            ->and(DB::table('audit_events')->count())->toBe($audits)
            ->and(appFiles($this->hub))->toBe($files);
    } finally {
        DB::unprepared('DROP TRIGGER fake_fail_version ON document_versions');
        DB::unprepared('DROP FUNCTION fake_fail_version()');
        DB::unprepared('DROP TABLE fake_application_links');
    }
});

it('hands the policy only a canonical document id and refuses anything else as not found', function (): void {
    $policy = appPolicy();
    $stored = appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf');
    $calls = count($policy->calls);
    $refusals = [
        appRefusal(fn () => appIntake()->addVersion($this->app1, 'not-a-uuid', Streams::of(appPdf('x')))),
        appRefusal(fn () => appIntake()->addVersion($this->app1, strtoupper($stored->documentId), Streams::of(appPdf('x')))),
    ];
    expect($refusals)->each->toBe(Refusal::NotFound)
        ->and(count($policy->calls))->toBe($calls)
        ->and(DB::table('document_versions')->where('document_id', $stored->documentId)->count())->toBe(1);
});

it('carries the credential to the policy, so that it can check the scope of that credential and not another one', function (): void {
    $policy = appPolicy();
    appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf');
    expect($policy->calls[0][4])->toBe($this->app1->credentialId);
});

it('lets the people of the tenant see and archive what an application created, as the README states', function (): void {
    appPolicy();
    $stored = appIntake()->createDocument($this->app1, Streams::of(appPdf()), 'a.pdf');
    expect(array_map(fn ($item): string => $item->id, appLibrary()->list($this->a->actor())->items))->toContain($stored->documentId);
    appLibrary()->archive($this->a->actor(), $stored->documentId);
    expect(appRefusal(fn () => appIntake()->addVersion($this->app1, $stored->documentId, Streams::of(appPdf('late')))))->toBe(Refusal::Conflict);
});
