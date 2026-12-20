<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Http\Middleware\RequireWebUser as User;
use Closure;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Connection;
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

    public function __construct(private RateLimiter $limiter, private Connection $database) {}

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
            $key .= '|'.$this->target($request, User::profile($request)['id']);
        }
        // Count first and compare the returned value: with an atomic store, concurrent requests cannot pass together.
        if ($this->limiter->hit($key, $limit['seconds']) > $limit['attempts']) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }

        return $next($request);
    }

    /**
     * The target of a revocation or a disabling, only when it exists and belongs to the person: a made-up identifier
     * must not get an allowance of its own, so every unknown target shares one, which never affects a real one.
     */
    private function target(Request $request, string $userId): string
    {
        $application = $request->route('application');
        $credential = $request->route('credential');
        if (! is_string($application) || ($credential !== null && ! is_string($credential))) {
            return 'unknown';
        }
        $owned = 'SELECT 1 FROM applications a JOIN tenants t ON t.id = a.tenant_id WHERE t.owner_user_id = ? AND a.id = ?';
        $found = $credential === null
            ? $this->database->selectOne($owned, [$userId, $application])
            : $this->database->selectOne(
                $owned.' AND EXISTS (SELECT 1 FROM application_credentials c WHERE c.tenant_id = a.tenant_id AND c.application_id = a.id AND c.id = ?)',
                [$userId, $application, $credential],
            );

        return $found === null ? 'unknown' : strtolower($application.'|'.($credential ?? ''));
    }
}
