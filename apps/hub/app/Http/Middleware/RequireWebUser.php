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
        $profile = $this->current($request);
        if ($profile === null) {
            $session = $request->session();
            $session->invalidate();
            $session->regenerateToken();

            return redirect($this->signInPath(SelectSurface::of($request)), 303);
        }
        $request->attributes->set(self::PROFILE, $profile);

        return $next($request);
    }

    /**
     * The signed-in user of this surface, or null, for a page that also serves a visitor. It changes nothing.
     *
     * @return array{id: string, name: string, email: string}|null
     */
    public function current(Request $request): ?array
    {
        $session = $request->session();
        $userId = $session->get(self::USER);
        $generation = $session->get(self::GENERATION);
        $profile = is_string($userId) && is_int($generation) && $session->get(self::SURFACE) === SelectSurface::of($request)
            && $this->accounts->sessionValid($userId, $generation) ? $this->accounts->profile($userId) : null;

        return $profile === null ? null : ['id' => $userId, ...$profile];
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
