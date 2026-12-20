<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\PublicApi;

use App\Domain\Applications\Scope;
use App\Http\Middleware\AuthenticateApplication;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** GET /api/v1/application: what the bearer token is. No scope is needed; the answer contains no secret. */
final readonly class CurrentApplicationController
{
    public function __invoke(Request $request): JsonResponse
    {
        $principal = AuthenticateApplication::principal($request);

        return new JsonResponse([
            'application_id' => $principal->applicationId,
            'application_name' => $principal->applicationName,
            'environment' => 'sandbox',
            'credential_id' => $principal->credentialPublicId,
            'scopes' => array_map(static fn (Scope $scope): string => $scope->value, $principal->scopes),
            'expires_at' => $principal->expiresAt,
        ], 200, ['Cache-Control' => 'no-store']);
    }
}
