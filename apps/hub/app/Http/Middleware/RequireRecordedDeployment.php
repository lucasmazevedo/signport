<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\DomainRefused;
use App\Domain\Installation\Deployment;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

/**
 * No request is served unless the configured deployment is the recorded one; unreadable counts as not recorded. Only
 * HTTP passes here: migration, initialization and recovery are commands.
 */
final readonly class RequireRecordedDeployment
{
    public function __construct(private Deployment $deployment) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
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
