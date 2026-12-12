<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Database;

use UnexpectedValueException;

/** Typed access to a query result row. */
final readonly class Row
{
    /** @param array<array-key, mixed> $columns */
    private function __construct(private array $columns) {}

    public static function of(mixed $row): self
    {
        return is_object($row) ? new self(get_object_vars($row)) : throw new UnexpectedValueException('not a row');
    }

    public function string(string $column): string
    {
        return $this->nullableString($column) ?? throw new UnexpectedValueException("column $column is null");
    }

    public function nullableString(string $column): ?string
    {
        $value = $this->columns[$column] ?? null;

        return $value === null || is_string($value) ? $value : throw new UnexpectedValueException("column $column is not text");
    }

    public function int(string $column): int
    {
        $value = $this->columns[$column] ?? null;

        return is_int($value) ? $value : throw new UnexpectedValueException("column $column is not an integer");
    }

    public function float(string $column): float
    {
        $value = $this->columns[$column] ?? null;

        return is_int($value) || is_float($value) ? (float) $value : throw new UnexpectedValueException("column $column is not a number");
    }

    public function nullableInt(string $column): ?int
    {
        $value = $this->columns[$column] ?? null;

        return $value === null ? null : $this->int($column);
    }

    public function bool(string $column): bool
    {
        $value = $this->columns[$column] ?? null;

        return is_bool($value) ? $value : throw new UnexpectedValueException("column $column is not a boolean");
    }
}
