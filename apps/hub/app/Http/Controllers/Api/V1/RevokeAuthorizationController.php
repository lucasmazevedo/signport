<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Http\Middleware\RequireSession;
use App\Infrastructure\Contracts\SchemaValidator;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/authorizations/{authorization_id}/revoke, by the signer's session. */
final readonly class RevokeAuthorizationController
{
    public function __construct(
        private RevokeAuthorization $revocation,
        private SchemaValidator $schemas,
        private RateLimiter $limiter,
    ) {}

    public function __invoke(Request $request, string $authorization): Response
    {
        $userId = RequireSession::userId($request);
        JsonRequest::limit($this->limiter, "revoke-user|$userId", config()->integer('signport.revocations_per_minute_per_user'));
        $reason = JsonRequest::body($request, $this->schemas, 'RevokeAuthorizationRequest')->get('reason');
        if (! is_string($reason)) {
            throw new UnprocessableEntityHttpException('invalid body');
        }

        return new Response($this->revocation->revoke($userId, $authorization, $reason, JsonRequest::idempotencyKey($request)), 200,
            ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }
}
