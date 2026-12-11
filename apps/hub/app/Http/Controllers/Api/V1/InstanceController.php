<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\Installation\InstallationIdentity;
use Illuminate\Http\JsonResponse;

/** Public metadata, from the configured identity only; never from the request (plan §13.1). */
final class InstanceController
{
    public function __invoke(InstallationIdentity $identity): JsonResponse
    {
        $installation = $identity->current();

        return new JsonResponse([
            'instance_id' => $installation->instanceId,
            'issuer' => $installation->issuerOrigin,
            'name' => $installation->displayName,
            'hub_version' => config()->string('signport.hub_version'),
            'api_versions' => ['v1'],
            'native_protocols' => [1],
            'authorization_audience' => 'org.signport.nativehost',
            'jwks_uri' => $installation->issuerOrigin.'/.well-known/jwks.json',
            'source_code_url' => $installation->sourceCodeUrl,
        ], 200, ['Access-Control-Allow-Origin' => '*'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
