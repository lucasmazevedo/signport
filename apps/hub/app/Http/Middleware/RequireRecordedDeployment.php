<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\DomainRefused;
use App\Domain\Installation\Deployment;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

/**
 * No route is served unless the configured deployment is the recorded one; unreadable counts as not recorded. A request
 * that matches no route keeps its 404 or 405: it reaches no application code. Only HTTP passes here: migration,
 * initialization and recovery are commands.
 */
final readonly class RequireRecordedDeployment
{
    public function __construct(private Deployment $deployment, private Router $router) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        try {
            $this->router->getRoutes()->match($request);
        } catch (NotFoundHttpException|MethodNotAllowedHttpException) {
            return $next($request);
        }
        try {
            $this->deployment->serving();
        } catch (DomainRefused $refused) {
            throw new ServiceUnavailableHttpException(null, $refused->getMessage());
        } catch (Throwable $failure) {
            report($failure);
            throw new ServiceUnavailableHttpException;
        }

        return $next($request);
    }
}
