<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use Closure;

/**
 * Test only: PHP resolves an unqualified fopen() in this namespace here first, so a test can change the disk at the
 * exact moment of an open. Without a hook it is the built-in fopen. Nothing under app/ knows about it.
 *
 * @return resource|false
 */
function fopen(string $filename, string $mode, bool $use_include_path = false, mixed $context = null)
{
    $open = static fn () => $context === null
        ? \fopen($filename, $mode, $use_include_path)
        : \fopen($filename, $mode, $use_include_path, $context);
    $hook = $GLOBALS['signport_open_hook'] ?? null;

    return $hook instanceof Closure ? $hook($filename, $open) : $open();
}
