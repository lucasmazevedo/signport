<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;

/**
 * "Assinar este documento": the owner of a document asks to sign one exact version themselves. It reuses the request
 * service of the signing domain (SigningWorkflow); this class only resolves the version the person is looking at and
 * makes the action repeatable: a second submission finds the open request of the first.
 */
final readonly class OwnSigning
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private SigningWorkflow $workflow,
    ) {}

    /** @return string the id of the open request for this version, new or already there */
    public function start(Actor $actor, string $documentId, int $versionNumber, Purpose $purpose = Purpose::DocumentSignature): string
    {
        [$versionId, $membershipId] = $this->resolve($actor, $documentId, $versionNumber);
        if (($existing = $this->open($actor->tenantId, $versionId, $membershipId)) !== null) {
            return $existing;
        }
        try {
            return $this->workflow->createRequest($actor, $versionId, $membershipId, $purpose);
        } catch (QueryException $problem) {
            // The other submission won the race: its request is the one.
            if (($problem->errorInfo[0] ?? null) === '23505' && ($existing = $this->open($actor->tenantId, $versionId, $membershipId)) !== null) {
                return $existing;
            }
            throw $problem;
        }
    }

    /** @return array{string, string} the version id and the membership id of the person */
    private function resolve(Actor $actor, string $documentId, int $versionNumber): array
    {
        return Locks::decision($this->database, function () use ($actor, $documentId, $versionNumber): array {
            $membership = $this->tenancy->requireAdministrator($actor);
            if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $documentId) !== 1) {
                throw DomainRefused::notFound();
            }
            $version = Row::of($this->database->selectOne(
                'SELECT v.id, d.archived_at FROM document_versions v JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                .'WHERE v.tenant_id = ? AND v.document_id = ? AND v.version_number = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d',
                [$actor->tenantId, $documentId, $versionNumber],
            ) ?? throw DomainRefused::notFound());
            if ($version->nullableString('archived_at') !== null) {
                throw DomainRefused::conflict('the document is archived');
            }

            return [$version->string('id'), $membership->id];
        });
    }

    private function open(string $tenantId, string $versionId, string $membershipId): ?string
    {
        $row = $this->database->selectOne(
            "SELECT id FROM signing_requests WHERE tenant_id = ? AND document_version_id = ? AND signer_membership_id = ? AND status = 'open'",
            [$tenantId, $versionId, $membershipId],
        );

        return $row === null ? null : Row::of($row)->string('id');
    }
}
