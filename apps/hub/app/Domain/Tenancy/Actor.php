<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Tenancy;

/** Who acts, and in which tenant. Authentication establishes it; no entry point of this build does yet. */
final readonly class Actor
{
    public function __construct(public string $tenantId, public string $userId) {}
}
