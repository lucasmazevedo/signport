<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Keyring;

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Files\ChecksummedDocument;
use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\PrivateFiles;
use App\Infrastructure\Files\PrivateLocation;
use Closure;
use InvalidArgumentException;

/**
 * The keyring directory (plan §14.2): keys/<kid>.pem, revoked/<kid>, manifest.json, generation and the F0 files.
 *
 * Callers hold F0: shared to read for a decision, exclusive to write. Every read opens by path, so nothing
 * observed here is older than the call. Any unreadable or malformed state is KeyringUnavailable.
 */
final readonly class Keyring
{
    private const int MAX_BYTES = 1 << 20;

    /** In creation order. */
    private const array PARTS = [KeyringFence::LOCK, KeyringFence::TURNSTILE, 'keys', 'revoked', 'manifest.json', 'generation'];

    /** RFC 7638 thumbprints of the public test vectors, whose private keys are not secret. */
    public const array SYNTHETIC_THUMBPRINTS = [
        'ltsY7Pky6NFQknrS3VNuMHbMkODJg7uRiWy_8ojRCtM',
        'iwFPsqjS2cT5DtcYzzHKZMyLpzIJlUH2iOabOG5DB-s',
    ];

    public KeyringFence $fence;

    public function __construct(private string $directory, private ?string $passphraseFile, private PrivateFiles $files, string $repository)
    {
        $refusal = PrivateLocation::refusalReason($directory, $repository);
        if ($refusal !== null) {
            throw new KeyringUnavailable('keyring directory '.$refusal);
        }
        $this->fence = new KeyringFence($directory, $files);
    }

    /** Whether every part exists. A creation that was interrupted leaves a prefix of PARTS. */
    public function isComplete(): bool
    {
        return $this->guard(fn (): bool => $this->files->stat($this->directory) !== null && $this->missingParts() === []);
    }

    /**
     * Creates the empty keyring, or completes a creation that stopped half way. Parts are always created in the same
     * order, so a later part without an earlier one is damage, and so is any key: nothing is written in those cases,
     * because an empty part in place of a lost one would read as "nothing was ever revoked".
     */
    public function create(): void
    {
        $this->guard(function (): void {
            if ($this->files->stat($this->directory) === null) {
                $this->files->createDirectory($this->directory);
            }
            $names = $this->files->names($this->directory);
            $missing = $this->missingParts();
            if ($missing !== array_slice(self::PARTS, count(self::PARTS) - count($missing))
                || ($missing === self::PARTS && $names !== [])) {
                throw new FileProblem('the keyring directory is damaged or holds something else');
            }
            foreach (['keys', 'revoked'] as $name) {
                if (! in_array($name, $missing, true) && $this->files->names("$this->directory/$name") !== []) {
                    throw new FileProblem('the keyring already holds keys');
                }
            }
            foreach (array_intersect([KeyringFence::LOCK, KeyringFence::TURNSTILE], $missing) as $name) {
                $this->files->create("$this->directory/$name");
            }
        });
        $this->fence->exclusive(fn () => $this->guard(function (): void {
            foreach ($this->missingParts() as $name) {
                match ($name) {
                    'keys', 'revoked' => $this->files->createDirectory("$this->directory/$name"),
                    'manifest.json' => $this->writeManifest([]),
                    'generation' => $this->writeGeneration(0),
                    default => throw new FileProblem('the keyring lost its lock'),
                };
            }
        }));
    }

    /** No key was ever created here. */
    public function isPristine(): bool
    {
        return $this->guard(fn (): bool => $this->files->names("$this->directory/keys") === []
            && $this->files->names("$this->directory/revoked") === []) && $this->manifest() === [] && $this->generation() === 0;
    }

    public function generation(): int
    {
        return $this->guard(function (): int {
            $generation = ChecksummedDocument::decode($this->files->read("$this->directory/generation", 4096))['generation'] ?? null;

            return is_int($generation) && $generation >= 0 ? $generation : throw new FileProblem('malformed generation');
        });
    }

    /** @param int $atLeast also moves past this value, when the database is ahead */
    public function advanceGeneration(int $atLeast = 0): void
    {
        $this->writeGeneration(max($this->generation(), $atLeast) + 1);
    }

    /**
     * Replaces an unreadable counter. Microseconds since the epoch exceed any counter that was only ever
     * incremented, so every worker sees a change.
     */
    public function rebuildGeneration(int $atLeast): void
    {
        $this->writeGeneration(max($atLeast + 1, (int) (microtime(true) * 1e6)));
    }

    /** @return array<string, KeyEntry> by kid */
    public function manifest(): array
    {
        return $this->guard(function (): array {
            $keys = ChecksummedDocument::decode($this->files->read("$this->directory/manifest.json", self::MAX_BYTES))['keys'] ?? null;
            if (! is_array($keys)) {
                throw new FileProblem('malformed manifest');
            }
            $entries = [];
            foreach ($keys as $key) {
                $entry = self::entry($key);
                $entries[$entry->kid] = $entry;
            }

            return count($entries) === count($keys) ? $entries : throw new FileProblem('malformed manifest');
        });
    }

    /** @param array<string, KeyEntry> $entries */
    public function writeManifest(array $entries): void
    {
        ksort($entries);
        $keys = array_map(fn (KeyEntry $entry): JsonObject => JsonObject::fromMap(get_object_vars($entry)), array_values($entries));
        $this->guard(fn () => $this->files->write("$this->directory/manifest.json", ChecksummedDocument::encode(['keys' => $keys])));
    }

    /**
     * Whether the kid must never be trusted again. Only a missing file means "no"; a lookup that fails in any
     * other way, or a tombstone that cannot be parsed, is not an answer.
     */
    public function isTombstoned(string $kid): bool
    {
        return $this->tombstoneReason($kid) !== null;
    }

    /** @return string|null null when the kid has no tombstone */
    public function tombstoneReason(string $kid): ?string
    {
        return $this->guard(function () use ($kid): ?string {
            $this->files->assertDirectory("$this->directory/revoked");
            $path = "$this->directory/revoked/".self::kid($kid);
            if ($this->files->stat($path) === null) {
                return null;
            }
            $tombstone = ChecksummedDocument::decode($this->files->read($path, 4096));
            $reason = $tombstone['reason'] ?? null;
            if (($tombstone['kid'] ?? null) !== $kid || ! is_string($reason)) {
                throw new FileProblem('malformed tombstone');
            }

            return $reason;
        });
    }

    /** @param string|null $thumbprint null when the key it named can no longer be determined */
    public function writeTombstone(string $kid, ?string $thumbprint, string $reason): void
    {
        $this->guard(fn () => $this->files->write(
            "$this->directory/revoked/".self::kid($kid),
            ChecksummedDocument::encode(['kid' => $kid, 'thumbprint' => $thumbprint, 'reason' => $reason]),
        ));
    }

    /** @return list<string> every kid with a tombstone file, readable or not */
    public function tombstones(): array
    {
        return $this->guard(function (): array {
            $names = array_filter($this->files->names("$this->directory/revoked"), fn (string $name): bool => ! self::isTemporary($name));
            foreach ($names as $name) {
                if (! KeyEntry::isKid($name)) {
                    throw new FileProblem('unexpected entry in revoked/');
                }
            }

            return array_values($names);
        });
    }

    /** @return list<string> every kid with a private key file */
    public function privateKeys(): array
    {
        $kids = [];
        foreach ($this->guard(fn (): array => $this->files->names("$this->directory/keys")) as $name) {
            $kid = basename($name, '.pem');
            if ("$kid.pem" === $name && KeyEntry::isKid($kid)) {
                $kids[] = $kid;
            }
        }

        return $kids;
    }

    public function createPrivateKey(string $kid): Es256PrivateKey
    {
        $key = Es256PrivateKey::generate($kid);
        $this->guard(function () use ($key): void {
            $path = $this->privatePath($key->kid);
            if ($this->files->stat($path) !== null) {
                throw new FileProblem('the kid already has a private key');
            }
            $this->files->write($path, $key->pem($this->passphrase()));
        });

        return $key;
    }

    public function privateKey(string $kid): Es256PrivateKey
    {
        return $this->guard(function () use ($kid): Es256PrivateKey {
            try {
                return Es256PrivateKey::fromPem($this->files->read($this->privatePath($kid), 16384), $kid, $this->passphrase());
            } catch (InvalidArgumentException) {
                throw new FileProblem('unusable private key file');
            }
        });
    }

    public function removePrivateKey(string $kid): void
    {
        $this->guard(fn () => $this->files->remove($this->privatePath($kid)));
    }

    /** Removes the temporary files of interrupted writes. */
    public function removeTemporaryFiles(): int
    {
        return $this->guard(function (): int {
            $removed = 0;
            foreach ([$this->directory, "$this->directory/keys", "$this->directory/revoked"] as $directory) {
                foreach (array_filter($this->files->names($directory), self::isTemporary(...)) as $name) {
                    $this->files->remove("$directory/$name");
                    $removed++;
                }
            }

            return $removed;
        });
    }

    /** @return list<string> in creation order */
    private function missingParts(): array
    {
        return array_values(array_filter(self::PARTS, fn (string $name): bool => $this->files->stat("$this->directory/$name") === null));
    }

    private function writeGeneration(int $generation): void
    {
        $this->guard(fn () => $this->files->write("$this->directory/generation", ChecksummedDocument::encode(['generation' => $generation])));
    }

    private function privatePath(string $kid): string
    {
        return "$this->directory/keys/".self::kid($kid).'.pem';
    }

    private function passphrase(): ?string
    {
        if ($this->passphraseFile === null) {
            return null;
        }
        $passphrase = rtrim($this->files->read($this->passphraseFile, 1024), "\r\n");

        // PHP's OpenSSL binding refuses longer ones; an empty one would silently disable encryption.
        return $passphrase !== '' ? $passphrase : throw new FileProblem('empty keyring passphrase');
    }

    private static function entry(mixed $value): KeyEntry
    {
        $kid = $value instanceof JsonObject ? $value->get('kid') : null;
        $thumbprint = $value instanceof JsonObject ? $value->get('thumbprint') : null;
        $environment = $value instanceof JsonObject ? $value->get('environment') : null;
        if (! is_string($kid) || ! is_string($thumbprint) || ! is_string($environment)) {
            throw new FileProblem('malformed manifest');
        }
        try {
            return new KeyEntry($kid, $thumbprint, $environment);
        } catch (InvalidArgumentException) {
            throw new FileProblem('malformed manifest');
        }
    }

    private static function kid(string $kid): string
    {
        return KeyEntry::isKid($kid) ? $kid : throw new FileProblem('not a keyring kid');
    }

    private static function isTemporary(string $name): bool
    {
        return preg_match('/\A\..+\.[0-9a-f]{16}\.tmp\z/', $name) === 1;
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
            throw new KeyringUnavailable('keyring: '.$problem->getMessage());
        }
    }
}
