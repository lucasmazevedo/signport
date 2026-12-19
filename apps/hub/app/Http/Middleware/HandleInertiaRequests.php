<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Accounts\Workspaces;
use App\Domain\Applications\DeveloperAccess;
use App\Http\Surfaces;
use Illuminate\Http\Request;
use Inertia\Middleware;

/** The props every page receives. Nothing here is secret: a name, an address and the surfaces' own URLs. */
final class HandleInertiaRequests extends Middleware
{
    protected $rootView = 'app';

    public function version(Request $request): ?string
    {
        $manifest = public_path('build/manifest.json');

        $hash = is_file($manifest) ? hash_file('xxh128', $manifest) : false;

        return is_string($hash) ? $hash : null;
    }

    /** @return array<string, mixed> */
    public function share(Request $request): array
    {
        $surfaces = app(Surfaces::class);
        // Resolved when the page is rendered: the signed-in user is known only after the route's own middleware ran.
        $profile = static fn (): mixed => $request->attributes->get(RequireWebUser::PROFILE);
        $userId = static function () use ($profile): ?string {
            $found = $profile();

            return is_array($found) && is_string($found['id'] ?? null) ? $found['id'] : null;
        };

        return [
            ...parent::share($request),
            'surface' => SelectSurface::of($request) ?? 'app',
            'development' => (bool) config('signport.development_notice'),
            'urls' => ['app' => $surfaces->appOrigin(), 'console' => $surfaces->consoleUrl()],
            'basePath' => SelectSurface::of($request) === Surfaces::CONSOLE ? $surfaces->consolePrefix() : '',
            'auth' => static function () use ($profile): array {
                $found = $profile();

                return ['user' => is_array($found) ? ['name' => $found['name'], 'email' => $found['email']] : null];
            },
            'workspace' => static function () use ($userId): ?array {
                $id = $userId();
                $workspace = $id === null ? null : app(Workspaces::class)->personalOf($id);

                return $workspace === null ? null : ['name' => $workspace['name'], 'kind' => 'personal'];
            },
            'developerAccess' => static function () use ($userId, $request): ?bool {
                $id = $userId();

                return $id !== null && SelectSurface::of($request) === Surfaces::CONSOLE ? app(DeveloperAccess::class)->contextOf($id) !== null : null;
            },
            'flash' => ['status' => $request->hasSession() ? $request->session()->get('status') : null],
        ];
    }
}
