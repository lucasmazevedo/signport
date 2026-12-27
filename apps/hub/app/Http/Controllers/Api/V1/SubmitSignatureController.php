<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\Signatures\BrowserSigning;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Http\Middleware\RequireSession;
use App\Infrastructure\Contracts\SchemaValidator;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/attempts/{attempt_id}/signature (ADR-0023). The bytes are untrusted and never logged. */
final readonly class SubmitSignatureController
{
    private const int PER_MINUTE = 10;

    public function __construct(private BrowserSigning $signing, private SchemaValidator $schemas, private RateLimiter $limiter) {}

    public function __invoke(Request $request, string $attempt): JsonResponse
    {
        $userId = RequireSession::userId($request);
        JsonRequest::limit($this->limiter, "signature-submit|$userId", self::PER_MINUTE);
        $body = JsonRequest::body($request, $this->schemas, 'SubmitSignatureRequest');
        $certificate = $body->get('certificate_sha256');
        $encoded = $body->get('signature_b64');
        $signature = is_string($encoded) ? base64_decode($encoded, true) : false;
        // Only the canonical encoding of the bytes is accepted.
        if (! is_string($certificate) || $signature === false || base64_encode($signature) !== $encoded) {
            throw new UnprocessableEntityHttpException('invalid body');
        }
        $new = $this->signing->submit($userId, $attempt, $certificate, $signature);

        return new JsonResponse(['attempt_id' => $attempt, 'repeated' => ! $new], 200, ['Cache-Control' => 'no-store']);
    }
}
