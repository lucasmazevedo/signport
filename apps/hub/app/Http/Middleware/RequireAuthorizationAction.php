<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\OperatingMode;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** HTTP entry point of the operating-mode and stage-gate guard: 'signport.gate:consume', or 'signport.gate:selection'. */
final readonly class RequireAuthorizationAction
{
    public function __construct(private OperatingMode $operatingMode) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $action): Response
    {
        if ($action === 'selection') {
            $this->operatingMode->requireSelection();

            return $next($request);
        }
        // An unknown action name is a programming error and fails with 500, never open.
        $this->operatingMode->require(AuthorizationAction::from($action));

        return $next($request);
    }
}
