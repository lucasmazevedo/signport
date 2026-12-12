<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Infrastructure\Engine\Dto\CreatePreparationRequest;

/** A committed dispatch claim and what its send needs. Holding one is not a proof that a request is or is not in flight. */
final readonly class DispatchClaim
{
    public function __construct(
        public string $dispatchId,
        public int $seq,
        public int $stateVersion,
        public string $correlationId,
        public float $secondsLeft,
        public ?CreatePreparationRequest $request = null,
        public ?string $idempotencyKey = null,
        public ?string $preparationId = null,
    ) {}

    public function __debugInfo(): array
    {
        return ['dispatch' => $this->dispatchId, 'seq' => $this->seq];
    }
}
