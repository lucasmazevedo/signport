<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Files;

use SensitiveParameter;

/**
 * Private state outside the database: owner-only regular files and directories, never reached through a link
 * (plan §14.2). Nothing here keeps a descriptor open after it returns.
 */
final readonly class PrivateFiles
{
    private const int ENOENT = 2;

    private const int TYPE_MASK = 0o170000;

    private const int REGULAR = 0o100000;

    private const int DIRECTORY = 0o040000;

    public function __construct(private Checkpoints $checkpoints) {}

    /**
     * Durable write: exclusive temporary file in the same directory, owner-only from creation, fsync, rename over
     * the target, fsync of the directory. Exclusive creation never follows or reuses an existing name.
     */
    public function write(string $path, #[SensitiveParameter] string $bytes): void
    {
        $temporary = dirname($path).'/.'.basename($path).'.'.bin2hex(random_bytes(8)).'.tmp';
        $this->createFile($temporary, $bytes);
        $this->checkpoints->reached('file:temporary:'.basename($path));
        if (! @rename($temporary, $path)) {
            @unlink($temporary);
            throw new FileProblem("cannot publish $path");
        }
        $this->checkpoints->reached('file:renamed:'.basename($path));
        $this->syncDirectory(dirname($path));
    }

    /** Creates a file that must not exist yet, durably. */
    public function create(string $path, #[SensitiveParameter] string $bytes = ''): void
    {
        $this->createFile($path, $bytes);
        $this->syncDirectory(dirname($path));
    }

    /** Removes a file if it exists, durably. This is not secure erasure (plan §14.2). */
    public function remove(string $path): void
    {
        if ($this->stat($path) === null) {
            return;
        }
        if (! @unlink($path)) {
            throw new FileProblem("cannot remove $path");
        }
        $this->syncDirectory(dirname($path));
    }

    public function createDirectory(string $path): void
    {
        $umask = umask(0o077);
        $created = @mkdir($path, 0o700);
        umask($umask);
        if (! $created) {
            throw new FileProblem("cannot create directory $path");
        }
        $this->syncDirectory(dirname($path));
    }

    public function read(string $path, int $maxBytes): string
    {
        $this->assertFile($path);
        $handle = @fopen($path, 'rbe');
        if ($handle === false) {
            throw new FileProblem("cannot read $path");
        }
        try {
            if (! self::sameFile(fstat($handle), $this->stat($path))) {
                throw new FileProblem("$path changed while it was opened");
            }
            $bytes = stream_get_contents($handle, $maxBytes + 1);
        } finally {
            fclose($handle);
        }
        if ($bytes === false || strlen($bytes) > $maxBytes) {
            throw new FileProblem("cannot read $path");
        }

        return $bytes;
    }

    /** An owner-only regular file, not a link. */
    public function assertFile(string $path): void
    {
        $this->assertPrivate($path, self::REGULAR);
    }

    /** An owner-only, listable and searchable directory, not a link. */
    public function assertDirectory(string $path): void
    {
        $this->assertPrivate($path, self::DIRECTORY);
        if (! posix_access($path, POSIX_R_OK | POSIX_X_OK)) {
            throw new FileProblem("cannot use directory $path");
        }
    }

    /**
     * Distinguishes "does not exist" from every other failure, which is never reported as absence.
     *
     * @return array<array-key, int>|null null only when the path does not exist
     */
    public function stat(string $path): ?array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if ($stat !== false) {
            return $stat;
        }
        if (! posix_access($path, POSIX_F_OK) && posix_get_last_error() === self::ENOENT) {
            return null;
        }
        throw new FileProblem("cannot examine $path");
    }

    /** @return list<string> entry names, without . and .. */
    public function names(string $directory): array
    {
        $this->assertDirectory($directory);
        $names = @scandir($directory);
        if ($names === false) {
            throw new FileProblem("cannot list $directory");
        }

        return array_values(array_diff($names, ['.', '..']));
    }

    /**
     * @param  array<array-key, int>|false|null  $opened
     * @param  array<array-key, int>|null  $named
     */
    public static function sameFile(array|false|null $opened, ?array $named): bool
    {
        return is_array($opened) && $named !== null && isset($opened['dev'], $opened['ino'], $named['dev'], $named['ino'])
            && $opened['dev'] === $named['dev'] && $opened['ino'] === $named['ino'];
    }

    private function assertPrivate(string $path, int $type): void
    {
        $stat = $this->stat($path);
        if ($stat === null) {
            throw new FileProblem("$path does not exist");
        }
        if (($stat['mode'] & self::TYPE_MASK) !== $type) {
            throw new FileProblem("$path has an unexpected file type");
        }
        if (($stat['mode'] & 0o077) !== 0 || $stat['uid'] !== posix_geteuid()) {
            throw new FileProblem("$path is not private to this user");
        }
    }

    private function createFile(string $path, #[SensitiveParameter] string $bytes): void
    {
        $umask = umask(0o077);
        $handle = @fopen($path, 'xbe');
        umask($umask);
        if ($handle === false) {
            throw new FileProblem("cannot create $path");
        }
        $written = ($bytes === '' || @fwrite($handle, $bytes) === strlen($bytes)) && fflush($handle) && fsync($handle);
        fclose($handle);
        if (! $written) {
            @unlink($path);
            throw new FileProblem("cannot write $path");
        }
    }

    private function syncDirectory(string $path): void
    {
        $handle = @fopen($path, 're');
        $synced = $handle !== false && fsync($handle);
        if ($handle !== false) {
            fclose($handle);
        }
        if (! $synced) {
            throw new FileProblem("cannot sync directory $path");
        }
    }
}
