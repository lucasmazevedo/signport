<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Storage\OriginalStorage;
use App\Infrastructure\Storage\StorageProblem;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Database\Connection;

/**
 * Reading, downloading and archiving documents (MVP-2). Every query carries the tenant of an actor whose membership is
 * active (any role reads; only an administrator archives). A document of another tenant is "not found", the same
 * answer as one that does not exist. Nothing is physically deleted (MD-10): archiving hides a document from the
 * default listing, and its versions stay readable.
 */
final readonly class DocumentLibrary
{
    public const int PAGE = 20;

    private const int MAX_QUERY = 100;

    private const string SUMMARY = 'SELECT d.id, d.file_name, d.display_label, d.created_at, d.archived_at, v.version_number, v.size_bytes, v.immutable_at '
        .'FROM documents d JOIN LATERAL (SELECT version_number, size_bytes, immutable_at FROM document_versions '
        .'WHERE tenant_id = d.tenant_id AND document_id = d.id ORDER BY version_number DESC LIMIT 1) v ON true ';

    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private DocumentAccess $access,
        private OriginalStorage $storage,
        private AuditRecorder $audit,
    ) {}

    /**
     * One page of the tenant's documents, newest first.
     *
     * @param  bool  $archived  false lists the open documents, true the archived ones
     * @param  string|null  $search  a part of the file name, any case; at most 100 characters
     * @param  string|null  $cursor  the nextCursor of the previous page of the same filters
     */
    public function list(Actor $actor, bool $archived = false, ?string $search = null, ?string $cursor = null, int $limit = self::PAGE): DocumentPage
    {
        $limit = max(1, min(100, $limit));
        if ($cursor !== null && preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $cursor) !== 1) {
            throw DomainRefused::conflict('the cursor is not valid');
        }
        // Text that is not valid UTF-8 matches nothing the database could hold: it is an empty search, not a database error.
        $search = $search === null || ! mb_check_encoding($search, 'UTF-8') ? '' : trim(mb_substr($search, 0, self::MAX_QUERY));
        $rows = Locks::decision($this->database, function () use ($actor, $archived, $search, $cursor, $limit): array {
            $this->tenancy->requireLibraryAccess($actor);
            $conditions = ['d.tenant_id = ?', $archived ? 'd.archived_at IS NOT NULL' : 'd.archived_at IS NULL'];
            $bindings = [$actor->tenantId];
            if ($search !== '') {
                $conditions[] = "d.file_name ILIKE ? ESCAPE '\\'";
                $bindings[] = '%'.addcslashes($search, '\\%_').'%';
            }
            if ($cursor !== null) {
                $conditions[] = 'd.id < ?';
                $bindings[] = $cursor;
            }

            return $this->database->select(self::SUMMARY.'WHERE '.implode(' AND ', $conditions).' ORDER BY d.id DESC LIMIT '.($limit + 1), $bindings);
        });
        $items = array_values(array_map(fn (mixed $row): DocumentSummary => $this->summary(Row::of($row)), $rows));
        $more = count($items) > $limit;
        $items = array_slice($items, 0, $limit);

        return new DocumentPage($items, $more && $items !== [] ? $items[array_key_last($items)]->id : null);
    }

    /**
     * How many documents the tenant has open and archived: counted, never estimated.
     *
     * @return array{open: int, archived: int}
     */
    public function counts(Actor $actor): array
    {
        $row = Locks::decision($this->database, function () use ($actor): Row {
            $this->tenancy->requireLibraryAccess($actor);

            return Row::of($this->database->selectOne(
                'SELECT count(*) FILTER (WHERE archived_at IS NULL) AS open, count(*) FILTER (WHERE archived_at IS NOT NULL) AS archived '
                .'FROM documents WHERE tenant_id = ?',
                [$actor->tenantId],
            ));
        });

        return ['open' => $row->int('open'), 'archived' => $row->int('archived')];
    }

    /** A document with all its versions and the signing requests recorded against them. */
    public function find(Actor|ApplicationIdentity $actor, string $documentId): DocumentDetail
    {
        return Locks::decision($this->database, function () use ($actor, $documentId): DocumentDetail {
            $this->access->authorize($actor, DocumentOperation::Read, $this->uuid($documentId));
            $row = $this->database->selectOne(self::SUMMARY.'WHERE d.tenant_id = ? AND d.id = ?', [$actor->tenantId, $this->uuid($documentId)]);
            $summary = $this->summary(Row::of($row ?? throw DomainRefused::notFound()));
            $versions = array_values(array_map(static function (mixed $row): VersionInfo {
                $found = Row::of($row);

                return new VersionInfo($found->int('version_number'), $found->int('size_bytes'), $found->string('sha256'), self::time($found->string('immutable_at')));
            }, $this->database->select(
                'SELECT version_number, size_bytes, sha256, immutable_at FROM document_versions WHERE tenant_id = ? AND document_id = ? ORDER BY version_number DESC',
                [$actor->tenantId, $documentId],
            )));
            $requests = array_values(array_map(static function (mixed $row): RequestInfo {
                $found = Row::of($row);

                return new RequestInfo($found->int('version_number'), $found->string('status'), $found->string('id'), $found->bool('signed'));
            }, $this->database->select(
                'SELECT r.id, v.version_number, r.status, EXISTS (SELECT 1 FROM signed_artifacts a WHERE a.tenant_id = r.tenant_id AND a.published_at IS NOT NULL AND a.attempt_id IN (SELECT s.id FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id AND s.status = \'signed\')) AS signed '
                .'FROM signing_requests r JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
                .'WHERE r.tenant_id = ? AND v.document_id = ? ORDER BY r.id DESC LIMIT 50',
                [$actor->tenantId, $documentId],
            )));

            return new DocumentDetail($summary, $versions, $requests);
        });
    }

    /**
     * The exact bytes of a version, for the actor's tenant, only while the stored file still has the recorded size and
     * SHA-256. A missing, replaced, truncated or linked file is never served: it is a StorageProblem, and nothing is
     * audited as delivered. The audit row (kind "download" or "preview") is written in the same transaction, after the
     * bytes were verified, and never names the file.
     *
     * @param  string  $kind  'download' or 'preview'
     *
     * @throws DomainRefused not found
     * @throws StorageProblem the file is missing or does not match its record
     */
    public function content(Actor|ApplicationIdentity $actor, string $documentId, int $versionNumber, string $kind = 'download'): VersionContent
    {
        if (! in_array($kind, ['download', 'preview'], true)) {
            throw new \InvalidArgumentException('unknown kind of read');
        }

        return Locks::decision($this->database, function () use ($actor, $documentId, $versionNumber, $kind): VersionContent {
            $this->access->authorize($actor, DocumentOperation::Read, $this->uuid($documentId));
            $row = Row::of($this->database->selectOne(
                'SELECT v.id, v.version_number, v.storage_ref, v.sha256, v.size_bytes, d.file_name '
                .'FROM document_versions v JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE v.tenant_id = ? AND v.document_id = ? AND v.version_number = ?',
                [$actor->tenantId, $this->uuid($documentId), $versionNumber],
            ) ?? throw DomainRefused::notFound());
            $bytes = $this->storage->read($row->string('storage_ref'), $row->string('sha256'), $row->int('size_bytes'));
            $this->audit->record(AuditEvent::DocumentDownloaded, $this->access->auditType($actor), $row->string('id'), ['kind' => $kind], $this->access->auditId($actor), $actor->tenantId);

            return new VersionContent($bytes, $row->string('sha256'), $row->int('version_number'), FileName::download($row->string('file_name'), $row->int('version_number')));
        });
    }

    /**
     * Hides a document from the default listing, once. Archiving again changes nothing. A document that a signing
     * request still needs is not archived: one open, or one waiting for its invited signer. An invitation request past
     * its expiry with no attempt under way no longer needs it.
     *
     * @throws DomainRefused not found, forbidden (not an administrator) or conflict (an open request)
     */
    public function archive(Actor $actor, string $documentId): void
    {
        Locks::decision($this->database, function () use ($actor, $documentId): void {
            $this->tenancy->requireAdministrator($actor);
            $row = Row::of($this->database->selectOne(
                'SELECT archived_at FROM documents WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE',
                [$actor->tenantId, $this->uuid($documentId)],
            ) ?? throw DomainRefused::notFound());
            if ($row->nullableString('archived_at') !== null) {
                return;
            }
            $open = $this->database->selectOne(
                "SELECT 1 FROM signing_requests r JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id WHERE r.tenant_id = ? AND v.document_id = ? AND r.status IN ('open', 'awaiting_signer') "
                .'AND NOT EXISTS (SELECT 1 FROM application_signing_requests a WHERE a.request_id = r.id AND a.expires_at <= clock_timestamp() '
                .'AND NOT EXISTS (SELECT 1 FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id '
                ."AND s.status NOT IN ('failed', 'cancelled', 'expired', 'signed'))) LIMIT 1",
                [$actor->tenantId, $documentId],
            );
            if ($open !== null) {
                throw DomainRefused::conflict('the document has a signing request that is still open');
            }
            $this->database->update('UPDATE documents SET archived_at = clock_timestamp() WHERE tenant_id = ? AND id = ?', [$actor->tenantId, $documentId]);
            $this->audit->record(AuditEvent::DocumentArchived, ActorType::User, $documentId, [], $actor->userId, $actor->tenantId);
        });
    }

    private function summary(Row $row): DocumentSummary
    {
        return new DocumentSummary(
            $row->string('id'), $row->string('file_name'), $row->string('display_label'), self::time($row->string('created_at')),
            ($archived = $row->nullableString('archived_at')) === null ? null : self::time($archived),
            $row->int('version_number'), $row->int('size_bytes'), self::time($row->string('immutable_at')),
        );
    }

    /** A malformed identifier is a document that does not exist, not an error of the database. */
    private function uuid(string $id): string
    {
        return preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $id) === 1 ? $id : throw DomainRefused::notFound();
    }

    private static function time(string $stamp): string
    {
        return (new DateTimeImmutable($stamp))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z');
    }
}
