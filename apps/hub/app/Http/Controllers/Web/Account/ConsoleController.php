<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use Inertia\Inertia;
use Inertia\Response;

/** The Console's start page. Developer access has no way to be switched on yet, so this is always the "not active" state. */
final readonly class ConsoleController
{
    public function __invoke(): Response
    {
        return Inertia::render('console/not-active');
    }
}
