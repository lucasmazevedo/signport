<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use Inertia\Inertia;
use Inertia\Response;

/** The App's start page. It shows only what exists: no document or signature is invented before those features are built. */
final readonly class HomeController
{
    public function __invoke(): Response
    {
        return Inertia::render('app/home');
    }
}
