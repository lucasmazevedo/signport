<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine\Dto;

use App\Infrastructure\Cryptography\Json\JsonObject;

/** A declared Engine error (errors.schema.json HttpError). The message is the Engine's text and is not logged. */
final readonly class EngineError
{
    public function __construct(
        public string $code,
        public string $message,
        public string $correlationId,
        public bool $retryable,
    ) {}

    public static function fromValidated(JsonObject $body): self
    {
        $retryable = $body->get('retryable');

        return new self(
            Fields::string($body, 'code'),
            Fields::string($body, 'message'),
            Fields::string($body, 'correlation_id'),
            $retryable === true,
        );
    }
}
