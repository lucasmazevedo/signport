<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\Middleware\RequireWebUser as User;
use Closure;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use LogicException;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * Limits what one signed-in person can change in the Console. The allowance belongs to the person and the kind of
 * change (`signport.console-limit:<bucket>`), never to a workspace someone else shares, so one person cannot use up
 * another's. Revocation, and disabling an application (which revokes every credential), share a bucket of their own: an emergency revocation is never refused because credentials were
 * just created or rotated. Every attempt counts, successful or not. Runs after the session and CSRF checks.
 */
final readonly class ThrottleConsoleMutation
{
    public function __construct(private RateLimiter $limiter) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $bucket): Response
    {
        $limit = config("signport.console_mutation_limits.$bucket");
        if (! is_array($limit) || ! is_int($limit['attempts'] ?? null) || ! is_int($limit['seconds'] ?? null)) {
            throw new LogicException('unknown console limit');
        }
        $key = "console|$bucket|".User::profile($request)['id'];
        if ($this->limiter->tooManyAttempts($key, $limit['attempts'])) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key, $limit['seconds']);

        return $next($request);
    }
}
