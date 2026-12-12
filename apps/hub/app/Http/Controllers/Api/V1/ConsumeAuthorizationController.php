<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Api\V1;

use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Http\Controllers\Api\V1\Support\JsonRequest;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** POST /api/v1/local/authorizations/consume, by the native host. The token is the only credential. */
final readonly class ConsumeAuthorizationController
{
    public function __construct(
        private ConsumeAuthorization $consumption,
        private SchemaValidator $schemas,
        private RateLimiter $limiter,
    ) {}

    public function __invoke(Request $request): Response
    {
        // Never above the maximum, whatever is configured.
        $deadline = new MonotonicDeadline(max(1, min(ConsumeAuthorization::RESPONSE_SECONDS, config()->integer('signport.consume_response_deadline_seconds'))));
        $prefix = self::prefix((string) $request->ip());
        JsonRequest::limit($this->limiter, 'consume|'.($prefix ?? 'unknown'), config()->integer('signport.consumptions_per_minute_per_network'));
        $body = JsonRequest::body($request, $this->schemas, 'ConsumeAuthorizationRequest');

        return new Response($this->consumption->consume(new ConsumeRequest(
            self::text($body, 'authorization'),
            self::text($body, 'attempt_id'),
            self::text($body, 'certificate_sha256'),
            self::text($body, 'signed_attributes_digest_b64'),
            $prefix,
        ), $deadline), 200, ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }

    private static function text(JsonObject $body, string $name): string
    {
        $value = $body->get($name);

        return is_string($value) ? $value : throw new UnprocessableEntityHttpException('invalid body');
    }

    /** The client's /24 or /48: enough to investigate, not to identify a person (plan §18.2). */
    public static function prefix(string $address): ?string
    {
        $bytes = @inet_pton($address);
        if ($bytes === false) {
            return null;
        }
        $ipv4 = strlen($bytes) === 4 ? $bytes : (str_starts_with($bytes, str_repeat("\0", 10)."\xFF\xFF") ? substr($bytes, 12) : null);
        $network = $ipv4 !== null ? substr($ipv4, 0, 3)."\0" : substr($bytes, 0, 6).str_repeat("\0", 10);

        return inet_ntop($network).($ipv4 !== null ? '/24' : '/48');
    }
}
