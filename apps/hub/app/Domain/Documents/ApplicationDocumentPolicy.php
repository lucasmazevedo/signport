<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

use App\Domain\DomainRefused;
use Illuminate\Database\Connection;

/**
 * The authorization of an application to use the document services. MVP-2 owns the documents tables and ships only the
 * refusal (DenyApplicationDocuments); the application tables, the credential scopes and the link between an application
 * and the documents it may use belong to MVP-3, which binds its implementation to this interface.
 *
 * Contract for an implementation:
 * - Both methods run inside the transaction of the operation, under the decision lock, so what they read cannot change
 *   before the commit. They throw DomainRefused to refuse; returning means "allowed", so a bug refuses by throwing
 *   rather than by forgetting a branch.
 * - authorize() must check, in this order: the application exists, belongs to $application->tenantId and is active; the
 *   credential scope that the operation needs (documents:write for Create and AddVersion, documents:read for Read);
 *   and, for AddVersion and Read, that this application may use $documentId. A document of another tenant, an
 *   unknown one and one that the application may not use must all be DomainRefused::notFound(), indistinguishable.
 * - created() runs in the same transaction right after the document row exists and records that this application may
 *   use it. Nothing makes a document available to an application otherwise: a document that a user uploaded in the App
 *   is not available to any application by default.
 * - Never read a user's membership to grant anything: an application does not inherit its owner's administrator rights.
 */
interface ApplicationDocumentPolicy
{
    /** @throws DomainRefused */
    public function authorize(Connection $database, ApplicationIdentity $application, DocumentOperation $operation, ?string $documentId): void;

    /** @throws DomainRefused */
    public function created(Connection $database, ApplicationIdentity $application, string $documentId): void;
}
