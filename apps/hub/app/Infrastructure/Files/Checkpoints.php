<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Files;

/**
 * Named points of a durable operation. Production does nothing at them; tests bind an implementation that stops or
 * kills the process there. No configuration or environment variable selects one.
 */
interface Checkpoints
{
    public function reached(string $point): void;
}
