<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

/**
 * The machine principal of an authenticated API request: one credential of one application. It is not an Actor and
 * has no user, no session and no membership, so nothing that asks for a user can be satisfied by it.
 */
final readonly class ApplicationPrincipal
{
    /** @param list<Scope> $scopes */
    public function __construct(
        public string $tenantId,
        public string $applicationId,
        public string $applicationName,
        public string $credentialId,
        public string $credentialPublicId,
        public array $scopes,
        public ?string $expiresAt,
    ) {}

    public function can(Scope $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }
}
