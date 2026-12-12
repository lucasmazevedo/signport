<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

/** A complete, size-bounded HTTP response. Headers are lowercased names to a list of values. */
final readonly class TransportResponse
{
    /** @param  array<string, list<string>>  $headers */
    public function __construct(
        public int $status,
        public array $headers,
        public string $body,
        public float $elapsedSeconds,
    ) {}

    public function header(string $name): ?string
    {
        $values = $this->headers[strtolower($name)] ?? null;

        return $values === null || count($values) !== 1 ? null : $values[0];
    }
}
