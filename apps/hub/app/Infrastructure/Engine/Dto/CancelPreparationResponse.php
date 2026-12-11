<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

final readonly class CancelPreparationResponse
{
    public function __construct(public string $preparationId) {}

    public static function fromValidated(JsonObject $body): self
    {
        return new self(Fields::string($body, 'preparation_id'));
    }
}
