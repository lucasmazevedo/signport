<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Cryptography\Keyring;

use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\PrivateFiles;
use Closure;

/**
 * F0 (plan §12.3): flock on one file whose inode never changes. Decisions hold it shared until their database
 * outcome is known; key commands hold it exclusive across all their effects. The kernel releases it when the
 * process ends, so it does not depend on any database session. Close-on-exec: child programs never inherit it.
 *
 * flock has no queue, so a steady stream of decisions could keep a command out for ever. Everyone first passes a
 * turnstile, which a command keeps closed while it waits: new decisions then wait behind it.
 */
final readonly class KeyringFence
{
    public const string LOCK = '.lock';

    public const string TURNSTILE = '.turnstile';

    public const float DECISION_SECONDS = 2.0;

    public const float COMMAND_SECONDS = 30.0;

    public function __construct(private string $directory, private PrivateFiles $files) {}

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    public function shared(Closure $work, float $seconds = self::DECISION_SECONDS): mixed
    {
        return $this->hold(LOCK_SH, $seconds, $work);
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    public function exclusive(Closure $work, float $seconds = self::COMMAND_SECONDS): mixed
    {
        return $this->hold(LOCK_EX, $seconds, $work);
    }

    /**
     * @template T
     *
     * @param  LOCK_SH|LOCK_EX  $mode
     * @param  Closure(): T  $work
     * @return T
     */
    private function hold(int $mode, float $seconds, Closure $work): mixed
    {
        $deadline = hrtime(true) + (int) ($seconds * 1e9);
        $turn = $this->acquire($this->directory.'/'.self::TURNSTILE, $mode, $deadline);
        try {
            $handle = $this->acquire($this->directory.'/'.self::LOCK, $mode, $deadline);
        } finally {
            fclose($turn);
        }
        try {
            return $work();
        } finally {
            fclose($handle);
        }
    }

    /**
     * @param  LOCK_SH|LOCK_EX  $mode
     * @return resource
     */
    private function acquire(string $path, int $mode, int $deadline)
    {
        try {
            $this->files->assertDirectory($this->directory);
            $this->files->assertFile($path);
        } catch (FileProblem $problem) {
            throw new KeyringUnavailable('keyring lock: '.$problem->getMessage());
        }
        $handle = @fopen($path, 'rbe');
        if ($handle === false) {
            throw new KeyringUnavailable('keyring lock cannot be opened');
        }
        while (! flock($handle, $mode | LOCK_NB)) {
            if (hrtime(true) >= $deadline) {
                throw new KeyringUnavailable('keyring lock not acquired in time');
            }
            usleep(5_000);
        }
        // The lock counts only if it is on the file that the path names now.
        try {
            $this->files->assertDirectory($this->directory);
            $this->files->assertFile($path);
            $named = $this->files->stat($path);
        } catch (FileProblem $problem) {
            throw new KeyringUnavailable('keyring lock: '.$problem->getMessage());
        }
        if (! PrivateFiles::sameFile(fstat($handle), $named)) {
            throw new KeyringUnavailable('keyring lock file was replaced');
        }

        return $handle;
    }
}
