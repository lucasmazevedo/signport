<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\Accounts\Workspaces;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Storage\IngestedOriginal;
use App\Infrastructure\Storage\IngestRefused;
use App\Infrastructure\Storage\OriginalStorage;
use App\Infrastructure\Storage\StorageProblem;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;
use Throwable;

/**
 * Intake of documents and versions from a byte stream (MVP-2). The caller passes an actor that it has already
 * authenticated and authorized to act in a tenant: a person in the App, an application in the public API. Nothing here
 * knows a request, a session or a page. The service still checks, under the locks of the decision, that the actor is an
 * active administrator of that tenant (a person) or is allowed by the ApplicationDocumentPolicy (an application, never
 * a person's identity), because a refusal of the database must not depend on the caller's care.
 *
 * Order: check the actor, store the bytes (bounded memory, nothing visible), then one transaction writes the rows and
 * the audit events. A file whose rows never committed is removed when the rollback is certain, and otherwise left as an
 * unused file (the commit may have succeeded); it is never named by a row, so it is never served.
 */
final readonly class DocumentIntake
{
    public function __construct(
        private Connection $database,
        private DocumentAccess $access,
        private OriginalStorage $storage,
        private AuditRecorder $audit,
    ) {}

    /**
     * A new document with its first version.
     *
     * @param  resource  $stream  the bytes of one PDF; read once, at most max_document_bytes + 1
     * @param  string  $fileName  what the sender calls the file; cleaned by FileName and kept private
     * @param  int|null  $declaredBytes  the length the sender declared, when it did; a different count is Incomplete
     * @param  (Closure(StoredVersion): void)|null  $commit  runs in the final transaction, after the rows and before it
     *                                                       commits: what must exist exactly when the version does. A
     *                                                       throw rolls everything back and discards this call's file.
     *
     * @throws IntakeRefused the body is empty, not a PDF, too large or incomplete
     * @throws DomainRefused not found (tenant, user or label), forbidden (not an administrator)
     * @throws StorageProblem the storage cannot take it
     */
    public function createDocument(Actor|ApplicationIdentity $actor, $stream, #[SensitiveParameter] string $fileName, ?int $declaredBytes = null, ?string $typeLabelId = null, ?Closure $commit = null): StoredVersion
    {
        Locks::decision($this->database, fn (): string => $this->labelFor($actor, $typeLabelId)[0]);
        $versionId = (string) Str::uuid7();
        $reference = "originals/{$actor->tenantId}/$versionId.pdf";
        $stored = $this->store($reference, $stream, $declaredBytes);
        $name = FileName::clean($fileName);
        $completed = false;

        try {
            $result = Locks::decision($this->database, function () use ($actor, $typeLabelId, $name, $versionId, $reference, $stored, $commit, &$completed): StoredVersion {
                [$label, $display] = $this->labelFor($actor, $typeLabelId);
                $documentId = Row::of($this->database->selectOne(
                    'INSERT INTO documents (tenant_id, type_label_id, display_label, file_name, created_by_user_id) VALUES (?, ?, ?, ?, ?) RETURNING id',
                    [$actor->tenantId, $label, $display, $name, $this->access->creatorUserId($actor)],
                ))->string('id');
                $this->access->created($actor, $documentId);
                $this->insertVersion($actor, $documentId, $versionId, 1, $reference, $stored->sha256, $stored->sizeBytes);
                $this->audit->record(AuditEvent::DocumentCreated, $this->access->auditType($actor), $documentId, [], $this->access->auditId($actor), $actor->tenantId);
                $this->audit->record(AuditEvent::DocumentVersionAdded, $this->access->auditType($actor), $versionId, [], $this->access->auditId($actor), $actor->tenantId);
                $created = new StoredVersion($documentId, new ImmutableVersion($versionId, $actor->tenantId, 1, $reference, $stored->sha256, $stored->sizeBytes, $display, $documentId));
                if ($commit !== null) {
                    $commit($created);
                }
                $completed = true;

                return $created;
            });
        } catch (Throwable $failure) {
            $this->discardUnlessCommitting($reference, $completed);
            throw $failure;
        }

        return $result;
    }

    /**
     * A new immutable version of a document, numbered after the highest. Concurrent calls get different numbers: the
     * document row serializes them. An archived document takes none.
     *
     * @param  resource  $stream
     *
     * @throws IntakeRefused
     * @throws DomainRefused not found, forbidden, or conflict when the document is archived
     * @throws StorageProblem
     */
    public function addVersion(Actor|ApplicationIdentity $actor, string $documentId, $stream, ?int $declaredBytes = null, ?Closure $commit = null): StoredVersion
    {
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $documentId) !== 1) {
            throw DomainRefused::notFound();
        }
        Locks::decision($this->database, fn (): string => $this->openDocument($actor, $documentId, false));
        $versionId = (string) Str::uuid7();
        $reference = "originals/{$actor->tenantId}/$versionId.pdf";
        $stored = $this->store($reference, $stream, $declaredBytes);
        $completed = false;

        try {
            $result = Locks::decision($this->database, function () use ($actor, $documentId, $versionId, $reference, $stored, $commit, &$completed): StoredVersion {
                $display = $this->openDocument($actor, $documentId, true);
                // The document row serializes the version numbers.
                $number = Row::of($this->database->selectOne(
                    'SELECT coalesce(max(version_number), 0) + 1 AS number FROM document_versions WHERE tenant_id = ? AND document_id = ?',
                    [$actor->tenantId, $documentId],
                ))->int('number');
                $this->insertVersion($actor, $documentId, $versionId, $number, $reference, $stored->sha256, $stored->sizeBytes);
                $this->audit->record(AuditEvent::DocumentVersionAdded, $this->access->auditType($actor), $versionId, [], $this->access->auditId($actor), $actor->tenantId);
                $added = new StoredVersion($documentId, new ImmutableVersion($versionId, $actor->tenantId, $number, $reference, $stored->sha256, $stored->sizeBytes, $display, $documentId));
                if ($commit !== null) {
                    $commit($added);
                }
                $completed = true;

                return $added;
            });
        } catch (Throwable $failure) {
            $this->discardUnlessCommitting($reference, $completed);
            throw $failure;
        }

        return $result;
    }

    /** @param resource $stream */
    private function store(string $reference, $stream, ?int $declaredBytes): IngestedOriginal
    {
        try {
            $stored = $this->storage->ingest($reference, $stream);
        } catch (IngestRefused $refused) {
            throw IntakeRefused::because(match ($refused->reason) {
                'empty' => IntakeProblem::Empty,
                'not_pdf' => IntakeProblem::NotPdf,
                'too_large' => IntakeProblem::TooLarge,
                default => IntakeProblem::Incomplete,
            });
        }
        // A length that the sender declared and did not deliver: the body is not what it said it was.
        if ($declaredBytes !== null && $declaredBytes !== $stored->sizeBytes) {
            $this->storage->discard($reference);
            throw IntakeRefused::because(IntakeProblem::Incomplete);
        }

        return $stored;
    }

    /**
     * Rolled back for certain only while the closure had not finished: after it, the commit is the one step whose
     * outcome can be unknown, and a file that a committed row names must never be removed.
     */
    private function discardUnlessCommitting(string $reference, bool $closureCompleted): void
    {
        if (! $closureCompleted) {
            try {
                $this->storage->discard($reference);
            } catch (Throwable) {
                // An unused file is harmless: no row names it.
            }
        }
    }

    /** @return array{string, string} the label id and its text; the actor must be an active administrator */
    private function labelFor(Actor|ApplicationIdentity $actor, ?string $typeLabelId): array
    {
        $this->access->authorize($actor, DocumentOperation::Create);
        $row = $typeLabelId === null
            ? $this->database->selectOne(
                'SELECT id, label FROM document_type_labels WHERE tenant_id = ? ORDER BY (label = ?) DESC, id LIMIT 1',
                [$actor->tenantId, Workspaces::DEFAULT_LABEL],
            )
            : $this->database->selectOne('SELECT id, label FROM document_type_labels WHERE tenant_id = ? AND id = ?', [$actor->tenantId, $typeLabelId]);
        $found = Row::of($row ?? throw DomainRefused::notFound());

        return [$found->string('id'), $found->string('label')];
    }

    /** The display label of an existing document of the actor's tenant, which must not be archived. */
    private function openDocument(Actor|ApplicationIdentity $actor, string $documentId, bool $forChange): string
    {
        $this->access->authorize($actor, DocumentOperation::AddVersion, $documentId);
        $row = Row::of($this->database->selectOne(
            'SELECT display_label, archived_at FROM documents WHERE tenant_id = ? AND id = ?'.($forChange ? ' FOR NO KEY UPDATE' : ''),
            [$actor->tenantId, $documentId],
        ) ?? throw DomainRefused::notFound());
        if ($row->nullableString('archived_at') !== null) {
            throw DomainRefused::conflict('the document is archived');
        }

        return $row->string('display_label');
    }

    private function insertVersion(Actor|ApplicationIdentity $actor, string $documentId, string $versionId, int $number, string $reference, string $sha256, int $size): void
    {
        $this->database->insert(
            'INSERT INTO document_versions (id, tenant_id, document_id, version_number, storage_ref, sha256, size_bytes, immutable_at) '
            .'VALUES (?, ?, ?, ?, ?, ?, ?, clock_timestamp())',
            [$versionId, $actor->tenantId, $documentId, $number, $reference, $sha256, $size],
        );
    }
}
