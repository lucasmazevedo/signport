<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

/** The workspace of a signed-in user, once developer access is on. Built only by DeveloperAccess from stored facts. */
final readonly class DeveloperContext
{
    public function __construct(public string $tenantId, public string $userId) {}
}
