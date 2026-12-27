<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1\Support;

use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** What the authorization routes require of a request before they act (C-01, C-09). */
final class JsonRequest
{
    private const int MAX_BODY = 16384;

    /** A strict JSON body that the canonical schema accepts. */
    public static function body(Request $request, SchemaValidator $schemas, string $definition, int $maxBytes = self::MAX_BODY): JsonObject
    {
        $content = (string) $request->getContent();
        if (strlen($content) > $maxBytes) {
            throw new HttpException(413);
        }
        if (preg_match('#\Aapplication/json\s*(;|\z)#i', (string) $request->headers->get('Content-Type')) !== 1) {
            throw new UnprocessableEntityHttpException('not JSON');
        }
        try {
            $body = StrictJson::decode($content, JsonProfile::generic($maxBytes, 4));
        } catch (StrictJsonException) {
            throw new UnprocessableEntityHttpException('malformed body');
        }

        return $body instanceof JsonObject && $schemas->accepts("authorization/api.schema.json#/\$defs/$definition", $body)
            ? $body : throw new UnprocessableEntityHttpException('invalid body');
    }

    public static function idempotencyKey(Request $request): ?string
    {
        $values = $request->headers->all('Idempotency-Key');
        if ($values === []) {
            return null;
        }
        $value = $values[0] ?? '';

        return count($values) === 1 && preg_match('/\A[A-Za-z0-9_-]{16,128}\z/', $value) === 1
            ? $value : throw new UnprocessableEntityHttpException('invalid idempotency key');
    }

    public static function limit(RateLimiter $limiter, string $key, int $perMinute): void
    {
        if ($limiter->tooManyAttempts($key, $perMinute)) {
            throw new TooManyRequestsHttpException($limiter->availableIn($key));
        }
        $limiter->hit($key);
    }
}
