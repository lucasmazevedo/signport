<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use RuntimeException;

final class ActionRefused extends RuntimeException
{
    public function __construct(public readonly AuthorizationAction $action, public readonly string $reason)
    {
        parent::__construct("authorization action {$action->value} refused: {$reason}");
    }
}
