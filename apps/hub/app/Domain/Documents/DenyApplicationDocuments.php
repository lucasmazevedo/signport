<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\DomainRefused;
use Illuminate\Database\Connection;

/** The policy of a build without application documents: no application may create, change or read any document. */
final class DenyApplicationDocuments implements ApplicationDocumentPolicy
{
    public function authorize(Connection $database, ApplicationIdentity $application, DocumentOperation $operation, ?string $documentId): void
    {
        throw DomainRefused::forbidden();
    }

    public function created(Connection $database, ApplicationIdentity $application, string $documentId): void
    {
        throw DomainRefused::forbidden();
    }
}
