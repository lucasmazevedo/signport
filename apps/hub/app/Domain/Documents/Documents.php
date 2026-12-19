<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Storage\OriginalStorage;
use Illuminate\Database\Connection;

/**
 * The consent view's read of a version and the in-memory entry to intake. Documents are created and listed by
 * DocumentIntake and DocumentLibrary; every read carries the tenant, and the signer reads only their own.
 */
final readonly class Documents
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private OriginalStorage $storage,
        private DocumentIntake $intake,
    ) {}

    /**
     * Appends an immutable version from bytes already in memory (tests, small callers). The same intake as a stream, so
     * the same checks apply: a refused body is a conflict here, and a storage fault stays a StorageProblem.
     */
    public function addVersion(Actor $actor, string $documentId, string $pdf): ImmutableVersion
    {
        $stream = fopen('php://temp', 'w+b');
        if ($stream === false || fwrite($stream, $pdf) !== strlen($pdf) || ! rewind($stream)) {
            throw DomainRefused::unavailable('cannot buffer the document');
        }
        try {
            return $this->intake->addVersion($actor, $documentId, $stream)->version;
        } catch (IntakeRefused) {
            throw DomainRefused::conflict('not an acceptable PDF');
        } finally {
            fclose($stream);
        }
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
                'SELECT v.id, v.document_id, v.version_number, v.storage_ref, v.sha256, v.size_bytes, d.display_label '
                .'FROM signing_attempts a '
                .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
                .'JOIN document_versions v ON v.tenant_id = a.tenant_id AND v.id = a.document_version_id '
                .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',
                [$actor->tenantId, $attemptId, $membership->id],
            ) ?? throw DomainRefused::notFound());

            return new ImmutableVersion(
                $row->string('id'), $actor->tenantId, $row->int('version_number'), $row->string('storage_ref'),
                $row->string('sha256'), $row->int('size_bytes'), $row->string('display_label'), $row->string('document_id'),
            );
        });

        return [$version, $this->storage->read($version->storageRef, $version->sha256, $version->sizeBytes)];
    }
}
