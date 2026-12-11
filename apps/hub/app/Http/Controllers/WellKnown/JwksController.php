<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\WellKnown;

use App\Domain\Installation\Keys\SigningKeyring;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

final class JwksController
{
    public function __invoke(Request $request, SigningKeyring $keyring): Response
    {
        try {
            $body = Jcs::canonicalize(JsonObject::fromMap(['keys' => $keyring->published()]));
        } catch (QueryException) {
            throw new KeyringUnavailable('the signing keys cannot be read');
        }
        $response = new Response($body, 200, [
            'Content-Type' => 'application/json',
            'Cache-Control' => 'public, max-age=300',
            'Access-Control-Allow-Origin' => '*',
        ]);
        $response->setEtag(hash('sha256', $body));
        $response->isNotModified($request);

        return $response;
    }
}
