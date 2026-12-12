<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Http\Middleware\RequireSession;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/authorizations. The body names the attempt and nothing else: all the rest is server-side. */
final readonly class IssueAuthorizationController
{
    private const int MAX_BODY = 16384;

    public function __construct(
        private IssueAuthorization $issuance,
        private SchemaValidator $schemas,
        private RateLimiter $limiter,
    ) {}

    public function __invoke(Request $request): Response
    {
        $userId = RequireSession::userId($request);
        $attemptId = $this->attemptId($request);
        $this->limit("issue-user|$userId", config()->integer('signport.issuances_per_minute_per_user'));
        $this->limit("issue-attempt|$userId|$attemptId", config()->integer('signport.issuances_per_minute_per_attempt'));

        return new Response($this->issuance->issue($userId, $attemptId, $this->idempotencyKey($request)), 201,
            ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }

    private function attemptId(Request $request): string
    {
        $content = (string) $request->getContent();
        if (strlen($content) > self::MAX_BODY) {
            throw new HttpException(413);
        }
        if (preg_match('#\Aapplication/json\s*(;|\z)#i', (string) $request->headers->get('Content-Type')) !== 1) {
            throw new UnprocessableEntityHttpException('not JSON');
        }
        try {
            $body = StrictJson::decode($content, JsonProfile::generic(self::MAX_BODY));
        } catch (StrictJsonException) {
            throw new UnprocessableEntityHttpException('malformed body');
        }
        $attemptId = $body instanceof JsonObject
            && $this->schemas->accepts('authorization/api.schema.json#/$defs/IssueAuthorizationRequest', $body)
            ? $body->get('attempt_id') : null;

        return is_string($attemptId) ? $attemptId : throw new UnprocessableEntityHttpException('invalid body');
    }

    private function idempotencyKey(Request $request): ?string
    {
        $values = $request->headers->all('Idempotency-Key');
        if ($values === []) {
            return null;
        }
        $value = $values[0] ?? '';

        return count($values) === 1 && preg_match('/\A[A-Za-z0-9_-]{16,128}\z/', $value) === 1
            ? $value : throw new UnprocessableEntityHttpException('invalid idempotency key');
    }

    private function limit(string $key, int $perMinute): void
    {
        if ($this->limiter->tooManyAttempts($key, $perMinute)) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
        $this->limiter->hit($key);
    }
}
