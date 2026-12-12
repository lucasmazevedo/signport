<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization\Secrets;

use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Cryptography\Sealing\SealingKey;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\PrivateFiles;
use App\Infrastructure\Files\PrivateLocation;
use Closure;
use Illuminate\Database\Connection;
use SensitiveParameter;

/**
 * 32 random bytes per file, named by the row that records it (plan §15.1). Callers hold F0: shared to read for a
 * decision, exclusive to write. Every read opens the file again, so a destroyed secret is never used from memory.
 * Anything missing or unreadable is KeyringUnavailable.
 */
final readonly class SecretStore
{
    private const int BYTES = 32;

    /** @param Closure(SecretKind): ?string $directory the configured directory of each keyring */
    public function __construct(
        private Connection $database,
        private PrivateFiles $files,
        private Closure $directory,
        private string $repository,
    ) {}

    /** The key that seals new responses. */
    public function activeSealingKey(): SealingKey
    {
        $row = $this->database->selectOne("SELECT id FROM response_sealing_keys WHERE status = 'active'")
            ?? throw new KeyringUnavailable('there is no active sealing key');
        $id = Row::of($row)->string('id');

        return new SealingKey($id, $this->read(SecretKind::Sealing, $id));
    }

    /** Null when no such key may open anything; an unreadable file is not an answer. */
    public function sealingKey(string $id): ?SealingKey
    {
        $row = $this->database->selectOne("SELECT id FROM response_sealing_keys WHERE id = ? AND status <> 'destroyed'", [$id]);

        return $row === null ? null : new SealingKey($id, $this->read(SecretKind::Sealing, $id));
    }

    /**
     * The HMAC of a client key under every secret a live record may name, the active one first (plan §15.1).
     *
     * @return non-empty-array<string, string> hex digest by secret id
     */
    public function hashes(#[SensitiveParameter] string $clientKey): array
    {
        $rows = $this->database->select(
            "SELECT id, status FROM idempotency_hmac_keys WHERE status <> 'destroyed' ORDER BY status <> 'active', created_at, id",
        );
        if ($rows === [] || Row::of($rows[0])->string('status') !== 'active') {
            throw new KeyringUnavailable('there is no active idempotency secret');
        }
        $hashes = [];
        foreach ($rows as $found) {
            $id = Row::of($found)->string('id');
            $hashes[$id] = hash_hmac('sha256', $clientKey, $this->read(SecretKind::Hmac, $id));
        }

        return $hashes;
    }

    public function create(SecretKind $kind, string $id): void
    {
        $this->guard(function () use ($kind, $id): void {
            $directory = $this->location($kind);
            if ($this->files->stat($directory) === null) {
                $this->files->createDirectory($directory);
            }
            $this->files->assertDirectory($directory);
            $this->files->create($this->path($kind, $id), random_bytes(self::BYTES));
        });
    }

    /** Unlinks the file. This is not secure erasure (plan §15.1). */
    public function remove(SecretKind $kind, string $id): void
    {
        $this->guard(fn () => $this->files->remove($this->path($kind, $id)));
    }

    private function read(SecretKind $kind, string $id): string
    {
        return $this->guard(function () use ($kind, $id): string {
            $this->files->assertDirectory($this->location($kind));
            $bytes = $this->files->read($this->path($kind, $id), self::BYTES);

            return strlen($bytes) === self::BYTES ? $bytes : throw new FileProblem('a secret file is damaged');
        });
    }

    private function location(SecretKind $kind): string
    {
        $directory = ($this->directory)($kind) ?? throw new FileProblem('the secret keyring directory is not set');
        $refusal = PrivateLocation::refusalReason($directory, $this->repository);

        return $refusal === null ? $directory : throw new FileProblem('the secret keyring directory '.$refusal);
    }

    private function path(SecretKind $kind, string $id): string
    {
        return $this->location($kind)."/{$kind->value}-$id.bin";
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    private function guard(Closure $work): mixed
    {
        try {
            return $work();
        } catch (FileProblem $problem) {
            throw new KeyringUnavailable('secret keyring: '.$problem->getMessage());
        }
    }
}
