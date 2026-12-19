<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Tenancy\Accounts;
use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** An authenticated, still active user, or 401: never a redirect (C-03). */
final readonly class RequireSession
{
    public const string USER = 'user_id';

    public const string GENERATION = 'session_generation';

    public function __construct(private Accounts $accounts) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $userId = $request->session()->get(self::USER);
        $generation = $request->session()->get(self::GENERATION);
        if (! is_string($userId) || ! is_int($generation) || ! $this->accounts->sessionCurrent($userId, $generation)) {
            $request->session()->invalidate();
            throw new AuthenticationException;
        }

        return $next($request);
    }

    public static function userId(Request $request): string
    {
        $userId = $request->session()->get(self::USER);

        return is_string($userId) ? $userId : throw new AuthenticationException;
    }
}
