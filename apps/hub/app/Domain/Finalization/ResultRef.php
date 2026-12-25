<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** Proof that one party was authorized to see the result of one request. Only `SignedResults` makes one. */
final readonly class ResultRef
{
    public function __construct(public string $tenantId, public string $requestId, public string $party, public string $actorId) {}
}
