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
 * - Both methods run inside the transaction of the operation, after the decision lock (installation, shared). That lock
 *   alone protects none of the application's rows: the policy must itself take `FOR SHARE` on every row it relies on
 *   (tenant, application, credential, link) so that a concurrent disable, revoke or suspension waits for this
 *   transaction or is seen by it. Take them before the documents row (which the service locks afterwards), tenant first,
 *   then application, then credential, then link, and use the same order everywhere. They throw DomainRefused to refuse; returning means "allowed", so a bug refuses by throwing
 *   rather than by forgetting a branch.
 * - authorize() must check, in this order: the tenant is active and is of a kind that may use the API; the application
 *   exists, belongs to $application->tenantId and is active; the credential $application->credentialId, read again by
 *   (tenant, application, credential) and not taken from the caller's earlier authentication, belongs to that application,
 *   is active, not expired at the decision clock and not revoked, and its own stored scopes include the one that the
 *   operation needs (documents:write for Create and AddVersion, documents:read for Read), so that a read-only credential
 *   of an application that also has a write credential cannot write; every other condition that the API already treats
 *   as a denial at authentication (owner state, developer access, ...); and, for AddVersion and Read, that this application may use $documentId. A document of another tenant, an
 *   unknown one and one that the application may not use must all be DomainRefused::notFound(), indistinguishable.
 * - created() runs in the same transaction right after the document row exists and records that this application may
 *   use it. Nothing makes a document available to an application otherwise: a document that a user uploaded in the App
 *   is not available to any application by default.
 * - Never read a user's membership to grant anything: an application does not inherit its owner's administrator rights.
 *   A membership or an owner's state may be read to deny, never to allow.
 * - $documentId, when given, is a canonical lowercase UUID: the service refuses anything else as not found before calling.
 * - The audit rows of the services name the application, not the credential. Whether the credential id is recorded
 *   (an additive entry in the audit detail list) is a decision for MVP-3.
 */
interface ApplicationDocumentPolicy
{
    /** @throws DomainRefused */
    public function authorize(Connection $database, ApplicationIdentity $application, DocumentOperation $operation, ?string $documentId): void;

    /** @throws DomainRefused */
    public function created(Connection $database, ApplicationIdentity $application, string $documentId): void;
}
