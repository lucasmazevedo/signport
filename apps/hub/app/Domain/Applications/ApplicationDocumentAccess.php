<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Documents\ApplicationDocumentPolicy;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\DocumentOperation;
use App\Domain\DomainRefused;
use Illuminate\Database\Connection;

/**
 * The application policy of the document services (contract in ApplicationDocumentPolicy): an application uses the
 * documents it created and nothing else. A document that a person uploaded in the App, one of another application and
 * one of another tenant are all the same "not found".
 */
final readonly class ApplicationDocumentAccess implements ApplicationDocumentPolicy
{
    public function __construct(private ApplicationAccess $access) {}

    public function authorize(Connection $database, ApplicationIdentity $application, DocumentOperation $operation, ?string $documentId): void
    {
        $this->access->require($application, $operation === DocumentOperation::Read ? Scope::DocumentsRead : Scope::DocumentsWrite);
        if ($operation === DocumentOperation::Create) {
            return;
        }
        $linked = $database->selectOne(
            'SELECT 1 FROM application_documents WHERE tenant_id = ? AND application_id = ? AND document_id = ? FOR SHARE',
            [$application->tenantId, $application->applicationId, $documentId],
        );
        if ($linked === null) {
            throw DomainRefused::notFound();
        }
    }

    public function created(Connection $database, ApplicationIdentity $application, string $documentId): void
    {
        $database->insert(
            'INSERT INTO application_documents (tenant_id, application_id, document_id) VALUES (?, ?, ?)',
            [$application->tenantId, $application->applicationId, $documentId],
        );
    }
}
