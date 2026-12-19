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
 * another's. Revocation, and disabling an application (which revokes every credential), use an allowance of their own for each
 * target: neither other changes nor requests aimed at other targets can make an emergency revocation be refused.
 * Every attempt counts, successful or not. Runs after the session and CSRF checks. The limit is a brake against abuse,
 * not an authorization barrier; in production it needs a shared cache store with atomic increments (see the README).
 */
final readonly class ThrottleConsoleMutation
{
    private const string EMERGENCY = 'revoke';

    public function __construct(private RateLimiter $limiter) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $bucket): Response
    {
        $limit = config("signport.console_mutation_limits.$bucket");
        if (! is_array($limit) || ! is_int($limit['attempts'] ?? null) || ! is_int($limit['seconds'] ?? null)) {
            throw new LogicException('unknown console limit');
        }
        $key = "console|$bucket|".User::profile($request)['id'];
        // The emergency allowance is per target: whoever uses it up has sent accepted requests for that very target,
        // and an accepted revocation has already happened. No amount of requests elsewhere can hold it back.
        if ($bucket === self::EMERGENCY) {
            foreach (['application', 'credential'] as $parameter) {
                $value = $request->route($parameter);
                $key .= '|'.(is_string($value) ? strtolower($value) : '');
            }
        }
        // Count first and compare the returned value: with an atomic store, concurrent requests cannot pass together.
        if ($this->limiter->hit($key, $limit['seconds']) > $limit['attempts']) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }

        return $next($request);
    }
}
