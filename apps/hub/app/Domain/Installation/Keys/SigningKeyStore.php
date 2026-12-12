<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

use App\Domain\Installation\Mode;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Database\Row;
use Closure;
use Illuminate\Database\Connection;

final readonly class SigningKeyStore
{
    /** Maximum authorization lifetime (300 s) plus 60 s (plan §14.1). */
    private const string VERIFICATION_WINDOW = '360 seconds';

    public function __construct(private Connection $database) {}

    /**
     * Reads that hold F0 shared are bounded by the server too (plan §12.3), so they cannot keep a revocation waiting.
     *
     * @template T
     *
     * @param  Closure(): T  $reads
     * @return T
     */
    public function bounded(Closure $reads): mixed
    {
        return $this->database->transaction(function () use ($reads): mixed {
            $this->database->unprepared("SET LOCAL statement_timeout = '5s'");

            return $reads();
        });
    }

    /** @return array<string, SigningKey> by kid, oldest first */
    public function all(): array
    {
        return $this->select('');
    }

    /**
     * L3, every row in primary key order.
     *
     * @return array<string, SigningKey> by kid, oldest first
     */
    public function lockAll(): array
    {
        return $this->select('FOR NO KEY UPDATE');
    }

    /**
     * L3 shared.
     *
     * @return array{string, string}|null the id and kid of the active key
     */
    public function lockActive(): ?array
    {
        $found = $this->database->selectOne("SELECT id, kid FROM authorization_signing_keys WHERE status = 'active' FOR SHARE");

        return $found === null ? null : [Row::of($found)->string('id'), Row::of($found)->string('kid')];
    }

    /** L3 shared on one key. @return string|null its kid */
    public function lock(string $id): ?string
    {
        $found = $this->database->selectOne('SELECT kid FROM authorization_signing_keys WHERE id = ? FOR SHARE', [$id]);

        return $found === null ? null : Row::of($found)->string('kid');
    }

    public function insertPending(Es256PublicKey $key, Mode $environment): void
    {
        $this->database->insert(
            'INSERT INTO authorization_signing_keys (kid, jwk_thumbprint, public_jwk, status, environment) VALUES (?, ?, ?, ?, ?)',
            [$key->kid, $key->thumbprint(), Jcs::canonicalize($key->toJwk()), KeyStatus::Pending->value, $environment->value],
        );
    }

    public function activate(string $kid): void
    {
        $this->change($kid, "status = 'active', activated_at = clock_timestamp()");
    }

    public function supersede(string $kid): void
    {
        $this->change($kid, "status = 'verify_only', verify_until = clock_timestamp() + interval '".self::VERIFICATION_WINDOW."'");
    }

    public function retire(string $kid): void
    {
        $this->change($kid, "status = 'retired', retired_at = clock_timestamp()");
    }

    public function revoke(string $kid, string $reason): void
    {
        $this->change($kid, "status = 'revoked', revoked_at = clock_timestamp(), revocation_reason = ?", $reason);
    }

    private function change(string $kid, string $assignments, string ...$values): void
    {
        $this->database->update("UPDATE authorization_signing_keys SET $assignments WHERE kid = ?", [...array_values($values), $kid]);
    }

    /** @return array<string, SigningKey> */
    private function select(string $lock): array
    {
        $keys = [];
        $rows = $this->database->select(
            'SELECT kid, jwk_thumbprint, public_jwk::text AS public_jwk, status, environment, COALESCE(verify_until > clock_timestamp(), false) AS verification_open FROM authorization_signing_keys ORDER BY id '.$lock,
        );
        foreach ($rows as $found) {
            $row = Row::of($found);
            $keys[$row->string('kid')] = new SigningKey(
                $row->string('kid'),
                $row->string('jwk_thumbprint'),
                $row->string('public_jwk'),
                KeyStatus::from($row->string('status')),
                Mode::from($row->string('environment')),
                $row->bool('verification_open'),
            );
        }

        return $keys;
    }
}
