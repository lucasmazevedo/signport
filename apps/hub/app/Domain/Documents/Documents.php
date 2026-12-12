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
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

/** Documents and their immutable versions. Every read carries the tenant, and the signer reads only their own. */
final readonly class Documents
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private OriginalStorage $storage,
        private AuditRecorder $audit,
    ) {}

    /** Appends an immutable version. The file is durable before the row; a failed insert leaves an unused file. */
    public function addVersion(Actor $actor, string $documentId, string $pdf): ImmutableVersion
    {
        if (! str_starts_with($pdf, '%PDF-') || strlen($pdf) > $this->storage->maxBytes) {
            throw DomainRefused::conflict('not an acceptable PDF');
        }
        Locks::decision($this->database, fn (): string => $this->label($actor, $documentId, false));
        $id = (string) Str::uuid7();
        $reference = "originals/{$actor->tenantId}/$id.pdf";
        $sha256 = hash('sha256', $pdf);
        $this->storage->write($reference, $pdf);

        return Locks::decision($this->database, function () use ($actor, $documentId, $id, $reference, $sha256, $pdf): ImmutableVersion {
            // The document row serializes the version numbers.
            $label = $this->label($actor, $documentId, true);
            $number = Row::of($this->database->selectOne(
                'SELECT coalesce(max(version_number), 0) + 1 AS number FROM document_versions WHERE tenant_id = ? AND document_id = ?',
                [$actor->tenantId, $documentId],
            ))->int('number');
            $this->database->insert(
                'INSERT INTO document_versions (id, tenant_id, document_id, version_number, storage_ref, sha256, size_bytes, immutable_at) '
                .'VALUES (?, ?, ?, ?, ?, ?, ?, clock_timestamp())',
                [$id, $actor->tenantId, $documentId, $number, $reference, $sha256, strlen($pdf)],
            );
            $this->audit->record(AuditEvent::DocumentVersionAdded, ActorType::User, $id, [], $actor->userId, $actor->tenantId);

            return new ImmutableVersion($id, $actor->tenantId, $number, $reference, $sha256, strlen($pdf), $label);
        });
    }

    /**
     * What the consent view shows (plan §18.1, AC-39): the exact PDF of the version that the attempt binds, for its
     * signer only, re-verified against the recorded hash. A label alone is never document review.
     *
     * @return array{ImmutableVersion, string} the version and its bytes
     */
    public function forAttempt(Actor $actor, string $attemptId): array
    {
        $version = Locks::decision($this->database, function () use ($actor, $attemptId): ImmutableVersion {
            $membership = $this->tenancy->requireActiveMembership($actor);
            $row = Row::of($this->database->selectOne(
                'SELECT v.id, v.version_number, v.storage_ref, v.sha256, v.size_bytes, d.display_label '
                .'FROM signing_attempts a '
                .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
                .'JOIN document_versions v ON v.tenant_id = a.tenant_id AND v.id = a.document_version_id '
                .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',
                [$actor->tenantId, $attemptId, $membership->id],
            ) ?? throw DomainRefused::notFound());

            return new ImmutableVersion(
                $row->string('id'), $actor->tenantId, $row->int('version_number'), $row->string('storage_ref'),
                $row->string('sha256'), $row->int('size_bytes'), $row->string('display_label'),
            );
        });

        return [$version, $this->storage->read($version->storageRef, $version->sha256, $version->sizeBytes)];
    }

    private function label(Actor $actor, string $documentId, bool $forChange): string
    {
        $this->tenancy->requireAdministrator($actor);
        $row = $this->database->selectOne(
            'SELECT display_label FROM documents WHERE tenant_id = ? AND id = ?'.($forChange ? ' FOR NO KEY UPDATE' : ''),
            [$actor->tenantId, $documentId],
        );

        return Row::of($row ?? throw DomainRefused::notFound())->string('display_label');
    }
}
