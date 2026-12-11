<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Infrastructure\Engine\Dto\EngineError;

/** One classified response. `value` is the operation's DTO for Success (and Readiness for NotReady), else null. */
final readonly class EngineReply
{
    public function __construct(
        public ReplyKind $kind,
        public int $status,
        public string $correlationId,
        public ?object $value = null,
        public ?EngineError $error = null,
        public ?float $retryAfterSeconds = null,
    ) {}

    public function succeeded(): bool
    {
        return $this->kind === ReplyKind::Success;
    }
}
