<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

/** A stream wrapper that stops delivering in the middle of a body, as a closed connection does. */
final class BrokenStream
{
    public static string $prefix = '';

    public static string $how = 'fail';

    /** @var resource|null */
    public $context;

    private int $position = 0;

    public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
    {
        $this->position = 0;

        return true;
    }

    public function stream_read(int $count): string|false
    {
        if ($this->position < strlen(self::$prefix)) {
            $chunk = substr(self::$prefix, $this->position, $count);
            $this->position += strlen($chunk);

            return $chunk;
        }

        return self::$how === 'fail' ? false : '';
    }

    public function stream_eof(): bool
    {
        return false;
    }

    /** @return array<string, int> */
    public function stream_stat(): array
    {
        return [];
    }
}
