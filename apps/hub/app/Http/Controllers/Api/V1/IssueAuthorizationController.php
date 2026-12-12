<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Http\Middleware\RequireSession;
use App\Infrastructure\Contracts\SchemaValidator;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/authorizations. The body names the attempt and nothing else: all the rest is server-side. */
final readonly class IssueAuthorizationController
{
    public function __construct(
        private IssueAuthorization $issuance,
        private SchemaValidator $schemas,
        private RateLimiter $limiter,
    ) {}

    public function __invoke(Request $request): Response
    {
        $userId = RequireSession::userId($request);
        $attemptId = $this->attemptId($request);
        JsonRequest::limit($this->limiter, "issue-user|$userId", config()->integer('signport.issuances_per_minute_per_user'));
        JsonRequest::limit($this->limiter, "issue-attempt|$userId|$attemptId", config()->integer('signport.issuances_per_minute_per_attempt'));

        return new Response($this->issuance->issue($userId, $attemptId, JsonRequest::idempotencyKey($request)), 201,
            ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }

    private function attemptId(Request $request): string
    {
        $attemptId = JsonRequest::body($request, $this->schemas, 'IssueAuthorizationRequest')->get('attempt_id');

        return is_string($attemptId) ? $attemptId : throw new UnprocessableEntityHttpException('invalid body');
    }
}
