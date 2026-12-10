<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Json;

use InvalidArgumentException;

/**
 * A JSON object as received: member order, and member names exactly as decoded ("1" stays a string, "" and
 * names containing U+0000 are legal). PHP arrays and stdClass cannot represent all of these faithfully.
 */
final readonly class JsonObject
{
    /** @param list<array{string, mixed}> $members unique names, in document order */
    private function __construct(private array $members) {}

    /** @param list<array{string, mixed}> $members */
    public static function fromMembers(array $members): self
    {
        $seen = [];
        foreach ($members as [$name]) {
            if (isset($seen['k:'.$name])) {
                throw new InvalidArgumentException('duplicate member name');
            }
            $seen['k:'.$name] = true;
        }

        return new self($members);
    }

    /** @param array<array-key, mixed> $map integer keys become their decimal strings */
    public static function fromMap(array $map): self
    {
        $members = [];
        foreach ($map as $name => $value) {
            $members[] = [(string) $name, $value];
        }

        return new self($members);
    }

    /** @return list<array{string, mixed}> */
    public function members(): array
    {
        return $this->members;
    }

    public function has(string $name): bool
    {
        foreach ($this->members as [$member]) {
            if ($member === $name) {
                return true;
            }
        }

        return false;
    }

    public function get(string $name): mixed
    {
        foreach ($this->members as [$member, $value]) {
            if ($member === $name) {
                return $value;
            }
        }

        return null;
    }
}
