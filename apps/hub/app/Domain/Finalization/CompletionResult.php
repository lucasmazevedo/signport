<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/** The outcome of one completion call, sorted by what the Hub may do next. */
final readonly class CompletionResult
{
    private function __construct(public CompletionKind $kind, public ?string $artifactRef = null, public ?string $sha256 = null, public ?int $size = null, public ?string $code = null) {}

    public static function completed(string $artifactRef, string $sha256, int $size): self
    {
        return new self(CompletionKind::Completed, $artifactRef, $sha256, $size);
    }

    /** A definitive refusal of this signature or preparation (it will never complete). */
    public static function refused(string $code): self
    {
        return new self(CompletionKind::Refused, code: $code);
    }

    /** No answer, a server fault or an answer that cannot be trusted: the same operation may be repeated. */
    public static function unknown(): self
    {
        return new self(CompletionKind::Unknown);
    }

    /** The preparation or its artifact is gone, or another signature was completed: only reconciliation can say. */
    public static function contradiction(string $code): self
    {
        return new self(CompletionKind::Contradiction, code: $code);
    }

    /** Busy, unreachable or out of time before anything was learned: repeated later, without counting. */
    public static function later(): self
    {
        return new self(CompletionKind::Later);
    }

    /** The Hub's or the Engine's configuration (credentials): nothing about the operation is learned. */
    public static function misconfigured(): self
    {
        return new self(CompletionKind::Misconfigured);
    }
}
