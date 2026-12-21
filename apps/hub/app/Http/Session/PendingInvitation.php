<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Session;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Cookie;

/**
 * The invitation a browser is following, across registration, sign-in and e-mail confirmation: the request id and the
 * SHA-256 of the token, never the token. A cookie of its own (encrypted, HttpOnly, host-only, one hour) because the
 * session is replaced on the way: by the sign-in itself and by any arrival from another site.
 */
final class PendingInvitation
{
    public const string COOKIE = '__Host-signport_invitation';

    private const int LIFETIME_SECONDS = 3600;

    public static function keep(string $requestId, string $tokenSha256): Cookie
    {
        return self::cookie((string) json_encode(['r' => $requestId, 'h' => $tokenSha256]), time() + self::LIFETIME_SECONDS);
    }

    public static function forget(): Cookie
    {
        return self::cookie('', 1);
    }

    /** @return array{request: string, hash: string}|null */
    public static function of(Request $request): ?array
    {
        $value = $request->cookie(self::COOKIE);
        $found = is_string($value) ? json_decode($value, true) : null;

        return is_array($found) && is_string($found['r'] ?? null) && is_string($found['h'] ?? null)
            && preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $found['r']) === 1
            && preg_match('/\A[0-9a-f]{64}\z/', $found['h']) === 1
            ? ['request' => $found['r'], 'hash' => $found['h']] : null;
    }

    private static function cookie(string $value, int $expires): Cookie
    {
        return Cookie::create(self::COOKIE, $value, $expires, '/', null, true, true, false, Cookie::SAMESITE_LAX);
    }
}
