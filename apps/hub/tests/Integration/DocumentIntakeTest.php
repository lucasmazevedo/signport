<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\Documents;
use App\Domain\Documents\FileName;
use App\Domain\Documents\IntakeProblem;
use App\Domain\Documents\IntakeRefused;
use App\Domain\DomainRefused;
use App\Domain\Refusal;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Storage\StorageProblem;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Streams;

/** MVP-2 part A on a real PostgreSQL and a real directory: intake, reads, download and archive. Synthetic bytes only. */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $this->a = Domain::tenant('a');
    $this->b = Domain::tenant('b');
});

afterEach(function (): void {
    $this->hub->destroy();
});

function docIntake(): DocumentIntake
{
    return app(DocumentIntake::class);
}

function docLibrary(): DocumentLibrary
{
    return app(DocumentLibrary::class);
}

function docProblem(callable $work): ?IntakeProblem
{
    try {
        $work();
    } catch (IntakeRefused $refused) {
        return $refused->problem;
    }

    return null;
}

function docRefusal(callable $work): ?Refusal
{
    try {
        $work();
    } catch (DomainRefused $refused) {
        return $refused->refusal;
    }

    return null;
}

/** @return list<string> every file under the storage directory, with its relative name */
function docFiles(Hub $hub): array
{
    $root = $hub->path('documents');
    $found = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
        $found[] = substr((string) $file, strlen($root) + 1);
    }
    sort($found);

    return $found;
}

function docStore(Actor $actor, string $name = 'contrato.pdf', string $marker = 'one')
{
    return docIntake()->createDocument($actor, Streams::of(Streams::pdf(2_000, $marker)), $name);
}

it('creates a document with its first version and keeps the bytes exactly', function (): void {
    $bytes = Streams::pdf(3_000, 'exact')."\x00\xff\r\n";
    $stored = docIntake()->createDocument($this->a->actor(), Streams::of($bytes), 'Contrato de locação.pdf', strlen($bytes));
    $version = $stored->version;
    $path = $this->hub->path("documents/{$version->storageRef}");
    $row = DB::table('documents')->where('id', $stored->documentId)->first();
    expect($version->versionNumber)->toBe(1)
        ->and($version->sha256)->toBe(hash('sha256', $bytes))
        ->and($version->sizeBytes)->toBe(strlen($bytes))
        ->and(file_get_contents($path))->toBe($bytes)
        ->and(decoct(fileperms($path) & 0o777))->toBe('640')
        ->and($row->file_name)->toBe('Contrato de locação.pdf')
        ->and($row->created_by_user_id)->toBe($this->a->user)
        ->and($row->archived_at)->toBeNull()
        ->and($row->display_label)->toBe('Laudo')
        ->and(DB::table('document_versions')->where('id', $version->id)->value('immutable_at'))->not->toBeNull()
        ->and(Domain::events($stored->documentId))->toBe(['document.created'])
        ->and(Domain::events($version->id))->toBe(['document.version_added'])
        ->and(count(docFiles($this->hub)))->toBe(1);
});

it('keeps a chosen type label and refuses one of another tenant', function (): void {
    $label = Domain::insert('document_type_labels', ['tenant_id' => $this->a->tenant, 'label' => 'Atestado']);
    $stored = docIntake()->createDocument($this->a->actor(), Streams::of(Streams::pdf(500)), 'x.pdf', null, $label);
    expect(DB::table('documents')->where('id', $stored->documentId)->value('display_label'))->toBe('Atestado')
        ->and(docRefusal(fn () => docIntake()->createDocument($this->a->actor(), Streams::of(Streams::pdf(500)), 'x.pdf', null, $this->b->label)))->toBe(Refusal::NotFound)
        ->and(docFiles($this->hub))->toHaveCount(1);
});

it('accepts exactly max_document_bytes and refuses one byte more, leaving nothing behind', function (): void {
    $max = config()->integer('signport.max_document_bytes');
    $stored = docIntake()->createDocument($this->a->actor(), Streams::of(Streams::pdf($max)), 'grande.pdf', $max);
    expect($stored->version->sizeBytes)->toBe($max)
        ->and(filesize($this->hub->path("documents/{$stored->version->storageRef}")))->toBe($max);
    $before = DB::table('documents')->count();
    $files = docFiles($this->hub);
    expect(docProblem(fn () => docIntake()->createDocument($this->a->actor(), Streams::of(Streams::pdf($max + 1)), 'grande.pdf')))->toBe(IntakeProblem::TooLarge)
        ->and(docProblem(fn () => docIntake()->addVersion($this->a->actor(), $stored->documentId, Streams::of(Streams::pdf($max + 1)))))->toBe(IntakeProblem::TooLarge)
        ->and(DB::table('documents')->count())->toBe($before)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(docFiles($this->hub))->toBe($files);
});

it('refuses an empty body and a body that is not a PDF without a trace', function (string $body, IntakeProblem $problem): void {
    expect(docProblem(fn () => docIntake()->createDocument($this->a->actor(), Streams::of($body), 'x.pdf')))->toBe($problem)
        ->and(DB::table('documents')->count())->toBe(2) // the two fixtures'
        ->and(DB::table('document_versions')->count())->toBe(0)
        ->and(docFiles($this->hub))->toBe([]);
})->with([
    'empty' => ['', IntakeProblem::Empty],
    'too short' => ['%PDF', IntakeProblem::NotPdf],
    'text' => ["hello, this is not a pdf\n", IntakeProblem::NotPdf],
    'zip' => ["PK\x03\x04".str_repeat('z', 100), IntakeProblem::NotPdf],
    'space before the header' => [' %PDF-1.7 synthetic', IntakeProblem::NotPdf],
    'html' => ['<!doctype html><script>alert(1)</script>', IntakeProblem::NotPdf],
]);

it('stops reading a body that is not a PDF at its first bytes', function (): void {
    $stream = Streams::broken('GIF89a', 'fail');
    expect(docProblem(fn () => docIntake()->createDocument($this->a->actor(), $stream, 'x.pdf')))->toBe(IntakeProblem::NotPdf);
});

it('does not trust the declared length: a body that is shorter or longer than declared is incomplete', function (int $declared): void {
    $bytes = Streams::pdf(1_000);
    expect(docProblem(fn () => docIntake()->createDocument($this->a->actor(), Streams::of($bytes), 'x.pdf', $declared)))->toBe(IntakeProblem::Incomplete)
        ->and(DB::table('document_versions')->count())->toBe(0)
        ->and(docFiles($this->hub))->toBe([]);
})->with([999, 1_001, 0, 5_000_000]);

it('leaves no document when the upload is interrupted or stalls', function (string $how): void {
    $stream = Streams::broken(Streams::pdf(70_000), $how);
    expect(docProblem(fn () => docIntake()->createDocument($this->a->actor(), $stream, 'x.pdf')))->toBe(IntakeProblem::Incomplete)
        ->and(DB::table('document_versions')->count())->toBe(0)
        ->and(docFiles($this->hub))->toBe([]);
    $existing = docStore($this->a->actor())->documentId;
    $again = Streams::broken(Streams::pdf(70_000), $how);
    expect(docProblem(fn () => docIntake()->addVersion($this->a->actor(), $existing, $again)))->toBe(IntakeProblem::Incomplete)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(count(docFiles($this->hub)))->toBe(1);
})->with(['fail', 'stall']);

it('reports a storage that cannot be used and leaves no row and no file', function (): void {
    config()->set('signport.document_storage_dir', null);
    expect(fn () => docStore($this->a->actor()))->toThrow(StorageProblem::class)
        ->and(DB::table('document_versions')->count())->toBe(0);
    config()->set('signport.document_storage_dir', $this->hub->path('documents'));
    $first = docStore($this->a->actor());
    $tenantDirectory = $this->hub->path("documents/originals/{$this->a->tenant}");
    chmod($tenantDirectory, 0o500);
    try {
        expect(fn () => docIntake()->addVersion($this->a->actor(), $first->documentId, Streams::of(Streams::pdf(500))))->toThrow(StorageProblem::class)
            ->and(DB::table('document_versions')->count())->toBe(1);
    } finally {
        chmod($tenantDirectory, 0o700);
    }
    expect(array_filter(docFiles($this->hub), fn (string $f): bool => str_contains($f, '.tmp')))->toBe([]);
});

it('removes the stored file when the rows cannot be written, and never serves a version without a row', function (): void {
    $audit = DB::connection()->getPdo();
    $audit->exec('CREATE OR REPLACE FUNCTION intake_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION \'synthetic failure\'; END $$');
    $audit->exec('CREATE TRIGGER intake_fail BEFORE INSERT ON document_versions FOR EACH ROW EXECUTE FUNCTION intake_fail()');
    try {
        expect(fn () => docStore($this->a->actor()))->toThrow(Throwable::class)
            ->and(DB::table('document_versions')->count())->toBe(0)
            ->and(DB::table('documents')->where('tenant_id', $this->a->tenant)->count())->toBe(1) // rolled back with it: only the fixture's
            ->and(docFiles($this->hub))->toBe([]);
    } finally {
        $audit->exec('DROP FUNCTION IF EXISTS intake_fail() CASCADE');
    }
});

it('numbers versions one after the other and keeps every version', function (): void {
    $first = docStore($this->a->actor());
    $second = docIntake()->addVersion($this->a->actor(), $first->documentId, Streams::of(Streams::pdf(2_500, 'two')));
    $third = docIntake()->addVersion($this->a->actor(), $first->documentId, Streams::of(Streams::pdf(3_000, 'three')));
    $detail = docLibrary()->find($this->a->actor(), $first->documentId);
    expect([$second->version->versionNumber, $third->version->versionNumber])->toBe([2, 3])
        ->and(array_map(fn ($v) => $v->number, $detail->versions))->toBe([3, 2, 1])
        ->and($detail->document->versionNumber)->toBe(3)
        ->and($detail->document->sizeBytes)->toBe(3_000)
        ->and(file_get_contents($this->hub->path("documents/{$first->version->storageRef}")))->toBe(Streams::pdf(2_000, 'one'));
});

it('never lets a stored version change: the database refuses the update, the delete and a new byte', function (): void {
    $stored = docStore($this->a->actor());
    foreach ([
        "UPDATE document_versions SET sha256 = repeat('0', 64) WHERE id = '{$stored->version->id}'",
        "UPDATE document_versions SET size_bytes = 1 WHERE id = '{$stored->version->id}'",
        "DELETE FROM document_versions WHERE id = '{$stored->version->id}'",
        "UPDATE documents SET file_name = 'outro.pdf' WHERE id = '{$stored->documentId}'",
        "UPDATE documents SET created_by_user_id = '{$this->b->user}' WHERE id = '{$stored->documentId}'",
        "UPDATE documents SET created_at = created_at + interval '1 day' WHERE id = '{$stored->documentId}'",
        "DELETE FROM documents WHERE id = '{$stored->documentId}'",
        'TRUNCATE documents CASCADE',
    ] as $statement) {
        $failed = false;
        try {
            DB::unprepared($statement);
        } catch (Throwable $e) {
            $failed = str_contains($e->getMessage(), 'SQLSTATE[23001]') || str_contains($e->getMessage(), 'restrict');
            expect($failed)->toBeTrue($statement);
        }
        expect($failed)->toBeTrue($statement);
    }
});

it('refuses a file name the database would not hold', function (string $name): void {
    $failed = false;
    try {
        Domain::insert('documents', ['tenant_id' => $this->a->tenant, 'type_label_id' => $this->a->label, 'display_label' => 'Laudo', 'file_name' => $name]);
    } catch (Throwable) {
        $failed = true;
    }
    expect($failed)->toBeTrue();
})->with(["a\nb.pdf", "a\x07b.pdf", "a\u{202E}fdp.exe", "a\u{200B}b.pdf", '', str_repeat('a', 256)]);

it('cleans every hostile file name to one plain private line', function (string $raw, string $clean): void {
    expect(FileName::clean($raw))->toBe($clean);
})->with([
    'path' => ['../../etc/passwd', 'passwd.pdf'],
    'windows path' => ['C:\\Users\\ana\\laudo.pdf', 'laudo.pdf'],
    'crlf injection' => ["laudo.pdf\r\nX-Injected: 1", 'laudo.pdfX-Injected: 1.pdf'],
    'quote' => ['a"b.pdf', 'a"b.pdf'],
    'bidi override' => ["recibo\u{202E}fdp.exe", 'recibofdp.exe.pdf'],
    'zero width' => ["a\u{200B}b.pdf", 'ab.pdf'],
    'null byte' => ["a\x00b.pdf", 'ab.pdf'],
    'only dots' => ['...', 'documento.pdf'],
    'empty' => ['', 'documento.pdf'],
    'hidden' => ['.htaccess', 'htaccess.pdf'],
    'upper extension' => ['LAUDO.PDF', 'LAUDO.pdf'],
    'other extension' => ['planilha.xlsx', 'planilha.xlsx.pdf'],
    'not utf8' => ["laudo\xff\xfe.pdf", 'documento.pdf'],
    'decomposed accent' => ["cafe\u{0301}.pdf", 'café.pdf'],
    'whitespace' => ["  a \t\n b  .pdf", 'a b.pdf'],
]);

it('shortens a very long name and always ends it in .pdf', function (): void {
    $clean = FileName::clean(str_repeat('á', 400).'.pdf');
    expect(mb_strlen($clean))->toBeLessThanOrEqual(200)->and($clean)->toEndWith('.pdf');
});

it('builds a download name from the private name and the version, never a path', function (): void {
    expect(FileName::download('contrato.pdf', 3))->toBe('contrato-v3.pdf');
});

it('lets another tenant see nothing of a document: not found on every operation', function (): void {
    $stored = docStore($this->a->actor());
    $id = $stored->documentId;
    $outsiders = [$this->b->actor(), new Actor($this->b->tenant, $this->a->user), new Actor($this->a->tenant, $this->b->user)];
    foreach ($outsiders as $actor) {
        expect(docRefusal(fn () => docLibrary()->find($actor, $id)))->toBe(Refusal::NotFound)
            ->and(docRefusal(fn () => docLibrary()->content($actor, $id, 1)))->toBe(Refusal::NotFound)
            ->and(docRefusal(fn () => docLibrary()->archive($actor, $id)))->toBe(Refusal::NotFound)
            ->and(docRefusal(fn () => docIntake()->addVersion($actor, $id, Streams::of(Streams::pdf(500)))))->toBe(Refusal::NotFound);
    }
    expect(docLibrary()->list($this->b->actor())->items)->toBe([])
        ->and(docLibrary()->counts($this->b->actor()))->toBe(['open' => 1, 'archived' => 0]) // its own fixture only
        ->and(docRefusal(fn () => docLibrary()->find($this->a->actor(), 'not-a-uuid')))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->find($this->a->actor(), (string) Str::uuid7())))->toBe(Refusal::NotFound)
        ->and(DB::table('document_versions')->count())->toBe(1);
});

it('gives a signer-only member nothing of the library: not a list, a count, a document, a version or a write', function (): void {
    $stored = docStore($this->a->actor());
    $reader = Domain::user('reader@example.test');
    Domain::member($this->a->tenant, $reader, 'signer');
    $actor = new Actor($this->a->tenant, $reader);
    expect(docRefusal(fn () => docLibrary()->list($actor)))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->list($actor, archived: true, search: 'a')))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->counts($actor)))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->find($actor, $stored->documentId)))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->content($actor, $stored->documentId, 1)))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->content($actor, $stored->documentId, 1, 'preview')))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docStore($actor)))->toBe(Refusal::Forbidden)
        ->and(docRefusal(fn () => docIntake()->addVersion($actor, $stored->documentId, Streams::of(Streams::pdf(500)))))->toBe(Refusal::Forbidden)
        ->and(docRefusal(fn () => docLibrary()->archive($actor, $stored->documentId)))->toBe(Refusal::Forbidden)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(DB::table('audit_events')->where('event_type', 'document.downloaded')->count())->toBe(0);
    // The administrator of the same tenant is unaffected.
    expect(docLibrary()->find($this->a->actor(), $stored->documentId)->document->id)->toBe($stored->documentId)
        ->and(docLibrary()->content($this->a->actor(), $stored->documentId, 1)->bytes)->toBe(Streams::pdf(2_000, 'one'));
});

it('stops at once when the user, the membership or the tenant stops being active', function (string $table, string $value): void {
    $stored = docStore($this->a->actor());
    DB::table($table)->where('id', match ($table) {
        'users' => $this->a->user, 'tenants' => $this->a->tenant, default => $this->a->membership,
    })->update(['status' => $value]);
    expect(docRefusal(fn () => docLibrary()->list($this->a->actor())))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docLibrary()->content($this->a->actor(), $stored->documentId, 1)))->toBe(Refusal::NotFound)
        ->and(docRefusal(fn () => docStore($this->a->actor())))->toBe(Refusal::NotFound);
})->with([['users', 'suspended'], ['tenant_memberships', 'revoked'], ['tenants', 'suspended']]);

it('lists newest first with a cursor, filters by state and searches the private name', function (): void {
    $ids = [];
    foreach (['Contrato A.pdf', 'contrato b.pdf', '100% real_1.pdf', 'Laudo.pdf', 'Receita.pdf'] as $i => $name) {
        $ids[] = docStore($this->a->actor(), $name, "n$i")->documentId;
    }
    docStore($this->b->actor(), 'Contrato do outro.pdf');
    $page = docLibrary()->list($this->a->actor(), limit: 2);
    $next = docLibrary()->list($this->a->actor(), cursor: $page->nextCursor, limit: 2);
    $last = docLibrary()->list($this->a->actor(), cursor: $next->nextCursor, limit: 2);
    expect(array_map(fn ($d) => $d->fileName, $page->items))->toBe(['Receita.pdf', 'Laudo.pdf'])
        ->and(array_map(fn ($d) => $d->fileName, $next->items))->toBe(['100% real_1.pdf', 'contrato b.pdf'])
        ->and(array_map(fn ($d) => $d->fileName, $last->items))->toBe(['Contrato A.pdf'])
        ->and($last->nextCursor)->toBeNull()
        ->and(array_map(fn ($d) => $d->fileName, docLibrary()->list($this->a->actor(), search: 'CONTRATO')->items))->toBe(['contrato b.pdf', 'Contrato A.pdf'])
        ->and(array_map(fn ($d) => $d->fileName, docLibrary()->list($this->a->actor(), search: '100%')->items))->toBe(['100% real_1.pdf'])
        ->and(array_map(fn ($d) => $d->fileName, docLibrary()->list($this->a->actor(), search: '_')->items))->toBe(['100% real_1.pdf'])
        ->and(docLibrary()->list($this->a->actor(), search: '%')->items)->toHaveCount(1)
        ->and(docLibrary()->list($this->a->actor(), search: 'outro')->items)->toBe([])
        ->and(docRefusal(fn () => docLibrary()->list($this->a->actor(), cursor: "1' OR '1'='1")))->toBe(Refusal::Conflict);
    docLibrary()->archive($this->a->actor(), $ids[0]);
    expect(array_map(fn ($d) => $d->fileName, docLibrary()->list($this->a->actor(), archived: true)->items))->toBe(['Contrato A.pdf'])
        ->and(count(docLibrary()->list($this->a->actor())->items))->toBe(4)
        ->and(docLibrary()->counts($this->a->actor()))->toBe(['open' => 5, 'archived' => 1]); // the fixture's document is open too
});

it('treats a search that is not valid UTF-8 as an empty search', function (): void {
    docStore($this->a->actor(), 'Laudo.pdf');
    expect(docLibrary()->list($this->a->actor(), search: "\xC3")->items)->toHaveCount(count(docLibrary()->list($this->a->actor())->items));
});

it('archives once, hides the document from the default list and keeps its versions readable', function (): void {
    $stored = docStore($this->a->actor());
    docLibrary()->archive($this->a->actor(), $stored->documentId);
    docLibrary()->archive($this->a->actor(), $stored->documentId);
    $detail = docLibrary()->find($this->a->actor(), $stored->documentId);
    expect($detail->document->archivedAt)->not->toBeNull()
        ->and(docLibrary()->content($this->a->actor(), $stored->documentId, 1)->bytes)->toBe(Streams::pdf(2_000, 'one'))
        ->and(Domain::events($stored->documentId))->toBe(['document.created', 'document.archived'])
        ->and(docRefusal(fn () => docIntake()->addVersion($this->a->actor(), $stored->documentId, Streams::of(Streams::pdf(500)))))->toBe(Refusal::Conflict)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(docFiles($this->hub))->toHaveCount(1);
    foreach (["UPDATE documents SET archived_at = NULL WHERE id = '{$stored->documentId}'", "UPDATE documents SET archived_at = now() WHERE id = '{$stored->documentId}'"] as $statement) {
        expect(fn () => DB::unprepared($statement))->toThrow(Throwable::class);
    }
    // The database itself refuses a version of an archived document (a writer that forgot the check), by that rule.
    $versionId = '00000000-0000-7000-8000-000000000001';
    expect(fn () => DB::unprepared("INSERT INTO document_versions (id, tenant_id, document_id, version_number, storage_ref, sha256, size_bytes)
        VALUES ('{$versionId}', '{$this->a->tenant}', '{$stored->documentId}', 2, 'originals/{$this->a->tenant}/{$versionId}.pdf', repeat('a', 64), 10)"))
        ->toThrow(Throwable::class, 'an archived document takes no new version');
});

it('does not archive a document with a signing request that is still open', function (): void {
    $version = $this->a->version();
    $document = DB::table('document_versions')->where('id', $version)->value('document_id');
    $this->a->request($version);
    expect(docRefusal(fn () => docLibrary()->archive($this->a->actor(), $document)))->toBe(Refusal::Conflict)
        ->and(DB::table('documents')->where('id', $document)->value('archived_at'))->toBeNull()
        ->and(docLibrary()->find($this->a->actor(), $document)->requests)->toHaveCount(1);
});

it('never serves a file that is missing, replaced, truncated or a link, and audits no delivery for it', function (string $damage): void {
    $stored = docStore($this->a->actor());
    $path = $this->hub->path("documents/{$stored->version->storageRef}");
    match ($damage) {
        'missing' => unlink($path),
        'same size, other bytes' => (function () use ($path): void {
            chmod($path, 0o600);
            $bytes = (string) file_get_contents($path);
            file_put_contents($path, substr_replace($bytes, 'Y', 100, 1));
        })(),
        'truncated' => file_put_contents($path, substr((string) file_get_contents($path), 0, 100)),
        'appended' => file_put_contents($path, 'extra', FILE_APPEND),
        'symbolic link' => (function () use ($path): void {
            $copy = $path.'.copy';
            copy($path, $copy);
            unlink($path);
            symlink($copy, $path);
        })(),
        'replaced by a directory' => (function () use ($path): void {
            unlink($path);
            mkdir($path);
        })(),
    };
    expect(fn () => docLibrary()->content($this->a->actor(), $stored->documentId, 1))->toThrow(StorageProblem::class)
        ->and(DB::table('audit_events')->where('event_type', 'document.downloaded')->count())->toBe(0);
})->with(['missing', 'same size, other bytes', 'truncated', 'appended', 'symbolic link', 'replaced by a directory']);

it('refuses a stored directory that is a link', function (): void {
    $stored = docStore($this->a->actor());
    $directory = $this->hub->path("documents/originals/{$this->a->tenant}");
    rename($directory, $directory.'.real');
    symlink($directory.'.real', $directory);
    expect(fn () => docLibrary()->content($this->a->actor(), $stored->documentId, 1))->toThrow(StorageProblem::class)
        ->and(fn () => docIntake()->addVersion($this->a->actor(), $stored->documentId, Streams::of(Streams::pdf(500))))->toThrow(StorageProblem::class);
});

it('audits a delivery with its kind and nothing about the file', function (): void {
    $stored = docStore($this->a->actor(), 'Nome Secreto do Paciente.pdf');
    docLibrary()->content($this->a->actor(), $stored->documentId, 1);
    docLibrary()->content($this->a->actor(), $stored->documentId, 1, 'preview');
    $rows = DB::table('audit_events')->where('tenant_id', $this->a->tenant)->get();
    $details = $rows->where('event_type', 'document.downloaded')->pluck('details')->map(fn ($d) => json_decode((string) $d, true))->all();
    expect($details)->toBe([['kind' => 'download'], ['kind' => 'preview']])
        ->and($rows->where('event_type', 'document.downloaded')->pluck('target_type')->unique()->all())->toBe(['document_version'])
        ->and(json_encode($rows->all()))->not->toContain('Secreto')->not->toContain('Paciente')
        ->and(docRefusal(fn () => docLibrary()->content($this->a->actor(), $stored->documentId, 2)))->toBe(Refusal::NotFound)
        ->and(fn () => docLibrary()->content($this->a->actor(), $stored->documentId, 1, 'other'))->toThrow(InvalidArgumentException::class);
});

it('keeps the private name out of every exception message', function (): void {
    $name = 'Segredo-do-Paciente-12345.pdf';
    $messages = [];
    foreach ([
        fn () => docIntake()->createDocument($this->a->actor(), Streams::of(''), $name),
        fn () => docIntake()->createDocument($this->a->actor(), Streams::of('not a pdf'), $name),
        fn () => docIntake()->createDocument($this->b->actor(), Streams::of(Streams::pdf(500)), $name, 7),
    ] as $work) {
        try {
            $work();
        } catch (Throwable $e) {
            $messages[] = $e->getMessage().$e->getTraceAsString();
        }
    }
    expect($messages)->toHaveCount(3)->and(implode('', $messages))->not->toContain('Segredo');
});

it('keeps the in-memory entry as strict as the stream entry', function (): void {
    $stored = docStore($this->a->actor());
    expect(docRefusal(fn () => app(Documents::class)->addVersion($this->a->actor(), $stored->documentId, 'not a pdf')))->toBe(Refusal::Conflict)
        ->and(app(Documents::class)->addVersion($this->a->actor(), $stored->documentId, Streams::pdf(900))->versionNumber)->toBe(2);
});
