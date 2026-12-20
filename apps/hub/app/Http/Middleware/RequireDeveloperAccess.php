<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Http\Surfaces;
use Closure;
use Illuminate\Http\Request;
use LogicException;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * The restricted Console pages: the signed-in person administers a workspace whose developer access is on. Reading a
 * page without it goes back to the Console's start (which shows the activation); changing anything is refused. The
 * workspace always comes from the signed-in user, never from the request. `signport.developer:revocation` is only for the
 * route that revokes a credential: it also accepts the owner of a suspended workspace.
 */
final readonly class RequireDeveloperAccess
{
    private const string CONTEXT = 'signport.developer';

    public function __construct(private DeveloperAccess $access, private Surfaces $surfaces) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, ?string $purpose = null): Response
    {
        $userId = RequireWebUser::profile($request)['id'];
        $context = $purpose === 'revocation' ? $this->access->revocationContextOf($userId) : $this->access->contextOf($userId);
        if ($context === null) {
            if ($request->isMethodSafe()) {
                return redirect($this->surfaces->consolePrefix().'/', 303);
            }
            throw new AccessDeniedHttpException;
        }
        $request->attributes->set(self::CONTEXT, $context);

        return $next($request);
    }

    public static function context(Request $request): DeveloperContext
    {
        $context = $request->attributes->get(self::CONTEXT);

        return $context instanceof DeveloperContext ? $context : throw new LogicException('no developer access');
    }
}
