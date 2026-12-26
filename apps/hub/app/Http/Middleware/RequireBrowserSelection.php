<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Installation\OperatingMode;
use App\Domain\Signatures\BrowserSelection;
use Closure;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Where the signing selection is switched off, its routes are "not found" before anything else is looked at. */
final readonly class RequireBrowserSelection
{
    public function __construct(private Repository $configuration, private OperatingMode $operatingMode) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        BrowserSelection::requireOpen($this->configuration, $this->operatingMode);

        return $next($request);
    }
}
