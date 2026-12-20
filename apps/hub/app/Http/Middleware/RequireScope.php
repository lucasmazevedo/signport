<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Scope;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/** One scope per route: the credential has it, or the answer is 403 FORBIDDEN. Runs after AuthenticateApplication. */
final readonly class RequireScope
{
    public function __construct(private ApplicationCredentials $credentials) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $scope): Response
    {
        $required = Scope::tryFrom($scope) ?? throw new \LogicException('unknown scope on a route');
        $principal = AuthenticateApplication::principal($request);
        if (! $principal->can($required)) {
            $this->credentials->scopeRefused($principal);
            throw new AccessDeniedHttpException;
        }

        return $next($request);
    }
}
