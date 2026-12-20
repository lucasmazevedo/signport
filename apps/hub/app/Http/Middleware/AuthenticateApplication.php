<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\ApplicationPrincipal;
use App\Domain\Applications\CredentialRejected;
use Closure;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use LogicException;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;

/**
 * Authenticates the public API by its bearer token and nothing else. Cookies are never read (no session starts on this
 * surface), a refused token is one answer whatever the reason, and use is limited per client network (failures), per
 * credential and per tenant. The result is an application principal, never a user.
 */
final readonly class AuthenticateApplication
{
    private const string PRINCIPAL = 'signport.application';

    public function __construct(private ApplicationCredentials $credentials, private RateLimiter $limiter) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $network = self::network((string) $request->ip());
        $failures = 'api-auth-failures|'.$network;
        if ($this->limiter->tooManyAttempts($failures, config()->integer('signport.public_api_auth_failures_per_minute_per_network'))) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($failures));
        }
        try {
            $principal = $this->credentials->authenticate($request->headers->get('Authorization'));
        } catch (CredentialRejected) {
            // The returned count decides too, so a concurrent burst cannot run past the limit.
            if ($this->limiter->hit($failures, 60) > config()->integer('signport.public_api_auth_failures_per_minute_per_network')) {
                throw new TooManyRequestsHttpException($this->limiter->availableIn($failures));
            }
            throw new UnauthorizedHttpException('Bearer');
        }
        $this->limit('api-credential|'.$principal->credentialId, config()->integer('signport.public_api_requests_per_minute_per_credential'));
        $this->limit('api-tenant|'.$principal->tenantId, config()->integer('signport.public_api_requests_per_minute_per_tenant'));
        $request->attributes->set(self::PRINCIPAL, $principal);

        return $next($request);
    }

    public static function principal(Request $request): ApplicationPrincipal
    {
        $principal = $request->attributes->get(self::PRINCIPAL);

        return $principal instanceof ApplicationPrincipal ? $principal : throw new LogicException('no authenticated application');
    }

    private function limit(string $key, int $perMinute): void
    {
        if ($this->limiter->hit($key, 60) > $perMinute) {
            throw new TooManyRequestsHttpException($this->limiter->availableIn($key));
        }
    }

    /** An IPv6 client controls at least a /64, so that is what gets one allowance. */
    private static function network(string $address): string
    {
        $bytes = @inet_pton($address);
        $isIpv6 = $bytes !== false && strlen($bytes) === 16 && ! str_starts_with($bytes, str_repeat("\0", 10)."\xFF\xFF");

        return $isIpv6 ? bin2hex(substr($bytes, 0, 8)) : $address;
    }
}
