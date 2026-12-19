<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Accounts;

use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Single-use proofs of control of an address (verification) and of a reset. The raw token exists only in the e-mail
 * and in the link; the database keeps its SHA-256. Issuing a token ends the earlier unused ones of the same kind, and
 * using it is one conditional UPDATE, so two concurrent uses cannot both succeed.
 */
final readonly class AccountTokens
{
    public const string VERIFICATION = 'email_verification';

    public const string RESET = 'password_reset';

    public function __construct(private Connection $database) {}

    public function issue(string $userId, string $purpose, int $ttlSeconds): string
    {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $this->database->transaction(function () use ($userId, $purpose, $ttlSeconds, $token): void {
            $this->database->update('UPDATE account_tokens SET used_at = now() WHERE user_id = ? AND purpose = ? AND used_at IS NULL', [$userId, $purpose]);
            $this->database->insert(
                "INSERT INTO account_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, decode(?, 'hex'), now() + make_interval(secs => ?))",
                [$userId, $purpose, hash('sha256', $token), $ttlSeconds],
            );
        });

        return $token;
    }

    /** The user of a token that could still be spent, locked until the transaction ends. It spends nothing. */
    public function holder(string $token, string $purpose): ?string
    {
        if (preg_match('/\A[A-Za-z0-9_-]{43}\z/', $token) !== 1) {
            return null;
        }
        $row = $this->database->selectOne(
            "SELECT user_id FROM account_tokens WHERE token_hash = decode(?, 'hex') AND purpose = ? AND used_at IS NULL AND expires_at > now() FOR UPDATE",
            [hash('sha256', $token), $purpose],
        );

        return $row === null ? null : Row::of($row)->string('user_id');
    }

    /**
     * Spends a token. Returns the user it belongs to, or null for a token that is unknown, spent or expired, which
     * the caller reports in one way.
     */
    public function spend(string $token, string $purpose): ?string
    {
        if (preg_match('/\A[A-Za-z0-9_-]{43}\z/', $token) !== 1) {
            return null;
        }
        $row = $this->database->selectOne(
            "UPDATE account_tokens SET used_at = now() WHERE token_hash = decode(?, 'hex') AND purpose = ? AND used_at IS NULL AND expires_at > now() RETURNING user_id",
            [hash('sha256', $token), $purpose],
        );

        return $row === null ? null : Row::of($row)->string('user_id');
    }
}
