<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use SensitiveParameter;

/** What one issuance request is bound to, all derived server-side. */
final readonly class IssuanceRequest
{
    public function __construct(
        public string $userId,
        public string $tenantId,
        public string $membershipId,
        public string $requestId,
        public string $attemptId,
        #[SensitiveParameter] public ?string $clientKey,
        public string $fingerprint,
    ) {}
}
