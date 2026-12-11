<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

/** The installation row. */
final readonly class Installation
{
    public function __construct(
        public string $instanceId,
        public string $issuerOrigin,
        public string $displayName,
        public string $sourceCodeUrl,
        public Mode $environment,
        public ServiceState $serviceState,
        public int $restoreEpoch,
        public ?string $recoveryId,
        public int $keyGeneration,
        public int $integrityGeneration,
    ) {}
}
