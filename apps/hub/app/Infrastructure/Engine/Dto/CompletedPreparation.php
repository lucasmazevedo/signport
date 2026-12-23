<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/**
 * A validated CompletePreparationResponse. It says that the Engine embedded the signature and stored an artifact; it
 * says nothing about publication, which needs a validation report.
 */
final readonly class CompletedPreparation
{
    public function __construct(
        public string $preparationId,
        public string $attemptId,
        public string $artifactRef,
        public string $artifactSha256,
        public int $sizeBytes,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $artifact = Fields::object($body, 'artifact');

        return new self(
            Fields::string($body, 'preparation_id'),
            Fields::string($body, 'attempt_id'),
            Fields::string($artifact, 'artifact_ref'),
            Fields::string($artifact, 'sha256'),
            Fields::int($artifact, 'size_bytes'),
        );
    }
}
