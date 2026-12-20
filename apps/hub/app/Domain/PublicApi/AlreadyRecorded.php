<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use RuntimeException;

/** Another call recorded this key while this one was storing its file: this one rolls back and answers as a repeat. */
final class AlreadyRecorded extends RuntimeException
{
    /** @param array<string, mixed> $response */
    public function __construct(public readonly array $response)
    {
        parent::__construct('the idempotency key was already recorded');
    }
}
