<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Documents;

/**
 * An integration application that acts in one tenant, through one of its credentials: its own identity, never a user.
 * The credential is part of it because scopes, expiry and revocation belong to the credential, not to the application. It is not an Actor, carries no user
 * id and no membership, so nothing that asks for a person (an administrator check, a created_by column) can be satisfied
 * by it, and it is audited as an application. Whoever builds one (the public API, after authenticating a credential) only
 * names who is asking: what that application may do is decided by ApplicationDocumentPolicy, under the locks of each
 * operation, and the default policy refuses everything.
 */
final readonly class ApplicationIdentity
{
    public function __construct(public string $tenantId, public string $applicationId, public string $credentialId) {}
}
