<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Accounts;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Outbox\Outbox;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Connection;
use SensitiveParameter;

/**
 * Self-service accounts. Whoever asks gets the same answer whether or not an address is known (registration and
 * recovery), and a refused login is one answer for an unknown address, a wrong password and an unverified account.
 * Passwords are stored by the framework's Argon2id hasher; no token is stored in the clear.
 */
final readonly class AccountService
{
    public const string MAIL_VERIFY = 'account.verify_email';

    public const string MAIL_RESET = 'account.password_reset';

    public function __construct(
        private Connection $database,
        private Hasher $hasher,
        private AccountTokens $tokens,
        private Workspaces $workspaces,
        private Outbox $outbox,
        private AuditRecorder $audit,
    ) {}

    /** @throws AccountInvalid for input the person can fix */
    public function register(string $name, string $email, #[SensitiveParameter] string $password): void
    {
        $name = Credentials::name($name);
        $email = Credentials::email($email);
        Credentials::password($password, $email);
        // The work of a new account is done for a known address too, so timing does not tell them apart.
        $hash = $this->hasher->make($password);
        $this->database->transaction(function () use ($name, $email, $hash): void {
            $created = $this->database->selectOne(
                "INSERT INTO users (email, password, display_name, status) VALUES (?, ?, ?, 'pending') ON CONFLICT (email) DO NOTHING RETURNING id",
                [$email, $hash, $name],
            );
            if ($created !== null) {
                $userId = Row::of($created)->string('id');
                $this->audit->record(AuditEvent::AccountRegistered, ActorType::User, $userId, actorId: $userId);
                $this->outbox->enqueue(self::MAIL_VERIFY, $this->mailKey('verify', $userId), ['user_id' => $userId]);

                return;
            }
            // A known address: an account that never finished verifying takes the latest name and password, so that whoever
            // registered first does not decide them. Verification asks for that password, so a link cannot activate an
            // account with a password its owner did not choose. An active account is left alone.
            $known = $this->database->selectOne("UPDATE users SET password = ?, display_name = ? WHERE email = ? AND status = 'pending' RETURNING id", [$hash, $name, $email]);
            if ($known !== null) {
                $userId = Row::of($known)->string('id');
                $this->outbox->enqueue(self::MAIL_VERIFY, $this->mailKey('verify', $userId), ['user_id' => $userId]);
            }
        });
    }

    /** Asks for another verification e-mail; answers nothing about the address. */
    public function resendVerification(string $email): void
    {
        $known = preg_match('//u', $email) === 1 && ! str_contains($email, "\0")
            ? $this->database->selectOne("SELECT id FROM users WHERE email = ? AND status = 'pending'", [trim($email)])
            : null;
        if ($known === null) {
            return;
        }
        $userId = Row::of($known)->string('id');
        $this->database->transaction(fn () => $this->outbox->enqueue(self::MAIL_VERIFY, $this->mailKey('verify', $userId), ['user_id' => $userId]));
    }

    public const string VERIFIED = 'verified';

    public const string INVALID_LINK = 'invalid';

    public const string WRONG_PASSWORD = 'wrong-password';

    /**
     * Activates a pending account and provisions its workspace in one transaction. The token proves control of the
     * address and the password proves that the person holding the link chose the registration being activated; a
     * wrong password spends nothing.
     *
     * @return self::VERIFIED|self::INVALID_LINK|self::WRONG_PASSWORD
     */
    public function verifyEmail(string $token, #[SensitiveParameter] string $password): string
    {
        return $this->database->transaction(function () use ($token, $password): string {
            $userId = $this->tokens->holder($token, AccountTokens::VERIFICATION);
            if ($userId === null) {
                return self::INVALID_LINK;
            }
            $found = $this->database->selectOne("SELECT password FROM users WHERE id = ? AND status = 'pending' FOR UPDATE", [$userId]);
            if ($found === null) {
                return self::INVALID_LINK;
            }
            if (! $this->hasher->check($password, Row::of($found)->string('password'))) {
                return self::WRONG_PASSWORD;
            }
            if ($this->tokens->spend($token, AccountTokens::VERIFICATION) === null) {
                return self::INVALID_LINK;
            }
            $this->database->update("UPDATE users SET status = 'active', email_verified_at = now() WHERE id = ? AND status = 'pending'", [$userId]);
            $this->workspaces->provisionPersonal($userId);
            $this->audit->record(AuditEvent::AccountEmailVerified, ActorType::User, $userId, actorId: $userId);

            return self::VERIFIED;
        });
    }

    /** @return array{id: string, generation: int}|null */
    public function login(string $email, #[SensitiveParameter] string $password): ?array
    {
        $found = preg_match('//u', $email) === 1 && ! str_contains($email, "\0")
            ? $this->database->selectOne("SELECT id, password, session_generation FROM users WHERE email = ? AND status = 'active' AND email_verified_at IS NOT NULL", [trim($email)])
            : null;
        if ($found === null) {
            $this->hasher->make($password);
            $this->refused();

            return null;
        }
        $user = Row::of($found);
        if (! $this->hasher->check($password, $user->string('password'))) {
            $this->refused();

            return null;
        }
        $this->database->transaction(fn () => $this->audit->record(AuditEvent::AccountLoginSucceeded, ActorType::User, $user->string('id'), actorId: $user->string('id')));

        return ['id' => $user->string('id'), 'generation' => $user->int('session_generation')];
    }

    /** Whether a session of this user, opened at this generation, is still valid. */
    public function sessionValid(string $userId, int $generation): bool
    {
        return preg_match('/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/', $userId) === 1
            && $this->database->selectOne("SELECT 1 FROM users WHERE id = ? AND status = 'active' AND session_generation = ?", [$userId, $generation]) !== null;
    }

    /** @return array{name: string, email: string}|null */
    public function profile(string $userId): ?array
    {
        $row = $this->database->selectOne("SELECT display_name, email FROM users WHERE id = ? AND status = 'active'", [$userId]);
        if ($row === null) {
            return null;
        }
        $found = Row::of($row);

        return ['name' => $found->string('display_name'), 'email' => $found->string('email')];
    }

    /** Asks for a reset link. The answer never depends on the address. */
    public function requestReset(string $email): void
    {
        $known = $this->database->selectOne("SELECT id FROM users WHERE email = ? AND status = 'active' AND email_verified_at IS NOT NULL", [trim($email)]);
        if ($known === null) {
            return;
        }
        $userId = Row::of($known)->string('id');
        $this->database->transaction(function () use ($userId): void {
            $this->audit->record(AuditEvent::AccountPasswordResetRequested, ActorType::User, $userId, actorId: $userId);
            $this->outbox->enqueue(self::MAIL_RESET, $this->mailKey('reset', $userId), ['user_id' => $userId]);
        });
    }

    /** @throws AccountInvalid */
    public function resetPassword(string $token, #[SensitiveParameter] string $password): bool
    {
        Credentials::password($password);
        $hash = $this->hasher->make($password);

        return $this->database->transaction(function () use ($token, $hash): bool {
            $userId = $this->tokens->spend($token, AccountTokens::RESET);
            if ($userId === null) {
                return false;
            }
            $changed = $this->database->update(
                "UPDATE users SET password = ?, session_generation = session_generation + 1 WHERE id = ? AND status = 'active'",
                [$hash, $userId],
            );
            if ($changed !== 1) {
                return false;
            }
            $this->audit->record(AuditEvent::AccountPasswordReset, ActorType::User, $userId, actorId: $userId);

            return true;
        });
    }

    /**
     * Changes the password of a signed-in user and ends every other session.
     *
     * @return int|null the new session generation for the current session, or null when the current password is wrong
     *
     * @throws AccountInvalid
     */
    public function changePassword(string $userId, #[SensitiveParameter] string $current, #[SensitiveParameter] string $new): ?int
    {
        Credentials::password($new);
        $row = $this->database->selectOne("SELECT password FROM users WHERE id = ? AND status = 'active'", [$userId]);
        if ($row === null || ! $this->hasher->check($current, Row::of($row)->string('password'))) {
            return null;
        }
        $hash = $this->hasher->make($new);

        return $this->database->transaction(function () use ($userId, $hash): int {
            $changed = $this->database->selectOne('UPDATE users SET password = ?, session_generation = session_generation + 1 WHERE id = ? RETURNING session_generation', [$hash, $userId]);
            $this->audit->record(AuditEvent::AccountPasswordChanged, ActorType::User, $userId, actorId: $userId);

            return Row::of($changed)->int('session_generation');
        });
    }

    /** @throws AccountInvalid */
    public function updateProfile(string $userId, string $name): void
    {
        $name = Credentials::name($name);
        $this->database->transaction(function () use ($userId, $name): void {
            $this->database->update("UPDATE users SET display_name = ? WHERE id = ? AND status = 'active'", [$name, $userId]);
            $this->audit->record(AuditEvent::AccountProfileUpdated, ActorType::User, $userId, actorId: $userId);
        });
    }

    /** Ends every session of the user, this one included. */
    public function signOutEverywhere(string $userId): void
    {
        $this->database->transaction(function () use ($userId): void {
            $this->database->update('UPDATE users SET session_generation = session_generation + 1 WHERE id = ?', [$userId]);
            $this->audit->record(AuditEvent::AccountSessionsRevoked, ActorType::User, $userId, actorId: $userId);
        });
    }

    /** For the operator command: a verified, active user with a workspace. */
    public function createVerified(string $name, string $email, #[SensitiveParameter] string $password): string
    {
        $name = Credentials::name($name);
        $email = Credentials::email($email);
        Credentials::password($password, $email);
        $hash = $this->hasher->make($password);

        return $this->database->transaction(function () use ($name, $email, $hash): string {
            $created = $this->database->selectOne(
                "INSERT INTO users (email, password, display_name, status, email_verified_at) VALUES (?, ?, ?, 'active', now()) RETURNING id",
                [$email, $hash, $name],
            );
            $userId = Row::of($created)->string('id');
            $this->workspaces->provisionPersonal($userId);
            $this->audit->record(AuditEvent::AccountCreatedByOperator, ActorType::Operator, $userId);

            return $userId;
        });
    }

    /**
     * One pending message per account, kind and minute: a double click sends one e-mail, while a person who asks again
     * later gets another. The per-address rate limits bound how often that can happen.
     */
    private function mailKey(string $kind, string $userId): string
    {
        return "$kind:$userId:".intdiv(time(), 60);
    }

    private function refused(): void
    {
        $this->database->transaction(fn () => $this->audit->record(AuditEvent::AccountLoginRefused, ActorType::System, result: 'refused'));
    }
}
