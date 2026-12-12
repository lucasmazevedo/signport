<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain;

use RuntimeException;

/**
 * A domain action refused. NotFound covers both a missing record and one the actor may not see, so neither can be
 * told from the other.
 */
final class DomainRefused extends RuntimeException
{
    private function __construct(public readonly Refusal $refusal, string $message)
    {
        parent::__construct($message);
    }

    public static function notFound(): self
    {
        return new self(Refusal::NotFound, 'not found');
    }

    public static function conflict(string $reason): self
    {
        return new self(Refusal::Conflict, $reason);
    }

    public static function idempotencyConflict(): self
    {
        return new self(Refusal::IdempotencyConflict, 'the idempotency key was used for a different request');
    }

    public static function forbidden(): self
    {
        return new self(Refusal::Forbidden, 'the role does not allow this');
    }

    public static function unavailable(string $reason): self
    {
        return new self(Refusal::Unavailable, $reason);
    }
}
