<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\Signatures\BrowserSigning;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Http\Middleware\RequireSession;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/signing-requests/{signing_request_id}/attempts (ADR-0023). The certificate is never stored by this route. */
final readonly class StartAttemptController
{
    private const int PER_MINUTE = 10;

    public function __construct(private BrowserSigning $signing, private SchemaValidator $schemas, private RateLimiter $limiter) {}

    public function __invoke(Request $request, string $signingRequest): JsonResponse
    {
        $userId = RequireSession::userId($request);
        JsonRequest::limit($this->limiter, "attempt-start|$userId", self::PER_MINUTE);
        $body = JsonRequest::body($request, $this->schemas, 'StartAttemptRequest', config()->integer('signport.max_body_bytes'));
        $certificate = $body->get('certificate_der_b64');
        $chain = $body->get('chain_der_b64');
        if (! is_string($certificate) || ! is_array($chain)) {
            throw new UnprocessableEntityHttpException('invalid body');
        }
        try {
            $attemptId = $this->signing->start($userId, $signingRequest, $certificate, array_values(array_filter($chain, is_string(...))));
        } catch (CertificateRefused $refused) {
            throw in_array($refused->reason, ['engine_unavailable', 'invalid_engine_response'], true)
                ? new HttpException(503) : new UnprocessableEntityHttpException('certificate refused');
        }

        return new JsonResponse(['attempt_id' => $attemptId], 201, ['Cache-Control' => 'no-store']);
    }
}
