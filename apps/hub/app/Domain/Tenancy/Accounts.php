<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Tenancy;

use App\Infrastructure\Database\Row;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Connection;
use SensitiveParameter;

/** Password authentication of a user. It says who; what they may do is decided by each action under locks. */
final readonly class Accounts
{
    public function __construct(private Connection $database, private Hasher $hasher) {}

    /** @return array{id: string, generation: int}|null only for an active user with this password */
    public function authenticate(string $email, #[SensitiveParameter] string $password): ?array
    {
        $found = preg_match('//u', $email) === 1 && ! str_contains($email, "\0")
            ? $this->database->selectOne("SELECT id, password, session_generation FROM users WHERE email = ? AND status = 'active'", [$email])
            : null;
        if ($found === null) {
            // The same work as a wrong password, so the answer does not say whether the address exists.
            $this->hasher->make($password);

            return null;
        }
        $user = Row::of($found);

        return $this->hasher->check($password, $user->string('password'))
            ? ['id' => $user->string('id'), 'generation' => $user->int('session_generation')] : null;
    }

    /** Whether the user is active and has not ended the sessions of this generation ("sign out everywhere", password change). */
    public function sessionCurrent(string $userId, int $generation): bool
    {
        return preg_match('/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/', $userId) === 1
            && $this->database->selectOne("SELECT 1 FROM users WHERE id = ? AND status = 'active' AND session_generation = ?", [$userId, $generation]) !== null;
    }
}
