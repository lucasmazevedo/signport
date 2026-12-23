<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/** A validated ValidationAccepted: the id of a report to read. It carries no decision. */
final readonly class ValidationAccepted
{
    public function __construct(public string $validationId, public string $status) {}

    public static function fromValidated(JsonObject $body): self
    {
        return new self(Fields::string($body, 'validation_id'), Fields::string($body, 'status'));
    }
}
