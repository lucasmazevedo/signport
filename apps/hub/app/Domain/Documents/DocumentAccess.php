<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\Audit\ActorType;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Database\Connection;
use LogicException;

/**
 * Who is asking and may they: the one place where a person and an application are told apart. A person is checked
 * against the tenant's memberships (an active administrator to write and to read the library; a signer-only member reads nothing here). An application is
 * checked only by the ApplicationDocumentPolicy. The audit identity follows the kind of caller and nothing else: it is
 * never read from a request, and an application is never recorded as a user.
 */
final readonly class DocumentAccess
{
    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private ApplicationDocumentPolicy $applications,
    ) {}

    /** Inside the transaction of the operation, under its locks. */
    public function authorize(Actor|ApplicationIdentity $who, DocumentOperation $operation, ?string $documentId = null): void
    {
        if ($who instanceof Actor) {
            match ($operation) {
                DocumentOperation::Read => $this->tenancy->requireLibraryAccess($who),
                DocumentOperation::Create, DocumentOperation::AddVersion => $this->tenancy->requireAdministrator($who),
            };

            return;
        }
        $this->inTransaction();
        $this->applications->authorize($this->database, $who, $operation, $documentId);
    }

    /** The document row exists: an application's link to it is written in the same transaction. */
    public function created(Actor|ApplicationIdentity $who, string $documentId): void
    {
        if ($who instanceof ApplicationIdentity) {
            $this->inTransaction();
            $this->applications->created($this->database, $who, $documentId);
        }
    }

    public function auditType(Actor|ApplicationIdentity $who): ActorType
    {
        return $who instanceof Actor ? ActorType::User : ActorType::Application;
    }

    public function auditId(Actor|ApplicationIdentity $who): string
    {
        return $who instanceof Actor ? $who->userId : $who->applicationId;
    }

    /** Only a person is named by the created_by_user_id column. */
    public function creatorUserId(Actor|ApplicationIdentity $who): ?string
    {
        return $who instanceof Actor ? $who->userId : null;
    }

    private function inTransaction(): void
    {
        if ($this->database->transactionLevel() === 0) {
            throw new LogicException('an application is authorized in the transaction of its operation');
        }
    }
}
