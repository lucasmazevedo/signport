<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Accounts\AccountService;
use App\Http\Surfaces;
use Closure;
use Illuminate\Http\Request;
use LogicException;
use Symfony\Component\HttpFoundation\Response;

/**
 * A signed-in, still active user whose session was opened on this surface and has not been ended by "sign out
 * everywhere". Anything else goes to the sign-in page of the same surface by a fixed relative path: no address supplied
 * by the request is ever a redirect target.
 */
final readonly class RequireWebUser
{
    public const string USER = 'user_id';

    public const string GENERATION = 'session_generation';

    public const string SURFACE = 'surface';

    public const string PROFILE = 'signport.profile';

    public function __construct(private AccountService $accounts) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $session = $request->session();
        $surface = SelectSurface::of($request);
        $userId = $session->get(self::USER);
        $generation = $session->get(self::GENERATION);
        $profile = is_string($userId) && is_int($generation) && $session->get(self::SURFACE) === $surface && $this->accounts->sessionValid($userId, $generation)
            ? $this->accounts->profile($userId) : null;
        if ($profile === null) {
            $session->invalidate();
            $session->regenerateToken();

            return redirect($this->signInPath($surface), 303);
        }
        $request->attributes->set(self::PROFILE, ['id' => $userId, ...$profile]);

        return $next($request);
    }

    /** @return array{id: string, name: string, email: string} */
    public static function profile(Request $request): array
    {
        $profile = $request->attributes->get(self::PROFILE);

        if (is_array($profile) && is_string($profile['id'] ?? null) && is_string($profile['name'] ?? null) && is_string($profile['email'] ?? null)) {
            return ['id' => $profile['id'], 'name' => $profile['name'], 'email' => $profile['email']];
        }

        throw new LogicException('no signed-in user');
    }

    public static function signInPath(?string $surface): string
    {
        return ($surface === 'console' ? app(Surfaces::class)->consolePrefix() : '').'/entrar';
    }
}
