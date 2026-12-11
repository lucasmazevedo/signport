<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use App\Infrastructure\Files\PrivateLocation;

/**
 * Write-once originals shared with the Engine (plan §16.3): originals/<tenant>/<version>.pdf under a directory
 * outside the repository. A file is published with link(2), which never replaces an existing name. The group may
 * read, so that the Engine's own user can; nobody else may.
 */
final readonly class OriginalStorage
{
    private const int REGULAR = 0o100000;

    private const string REFERENCE = '#\Aoriginals/[0-9a-f-]{36}/[0-9a-f-]{36}\.pdf\z#';

    public function __construct(private ?string $root, private string $repository, public int $maxBytes) {}

    public function write(string $reference, string $bytes): void
    {
        $path = $this->path($reference);
        $directory = dirname($path);
        foreach ([dirname($directory), $directory] as $level) {
            $umask = umask(0o027);
            @mkdir($level, 0o750);
            umask($umask);
            clearstatcache(true, $level);
            if (is_link($level) || ! is_dir($level)) {
                throw new StorageProblem('the storage directory cannot be used');
            }
            self::sync(dirname($level));
        }
        $temporary = $directory.'/.'.bin2hex(random_bytes(12)).'.tmp';
        $umask = umask(0o027);
        $handle = @fopen($temporary, 'xbe');
        umask($umask);
        if ($handle === false) {
            throw new StorageProblem('cannot create a document file');
        }
        try {
            $written = @fwrite($handle, $bytes) === strlen($bytes) && fflush($handle) && fsync($handle);
            fclose($handle);
            if (! $written || ! @link($temporary, $path)) {
                throw new StorageProblem('cannot publish a document file');
            }
        } finally {
            @unlink($temporary);
        }
        self::sync($directory);
    }

    /** The exact stored bytes, only while they still have the recorded size and SHA-256. */
    public function read(string $reference, string $sha256, int $size): string
    {
        $path = $this->path($reference);
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if ($stat === false || ($stat['mode'] & 0o170000) !== self::REGULAR || $size < 0 || $size > $this->maxBytes) {
            throw new StorageProblem('the document file is not available');
        }
        $bytes = @file_get_contents($path, false, null, 0, $size + 1);
        if ($bytes === false || strlen($bytes) !== $size || ! hash_equals($sha256, hash('sha256', $bytes))) {
            throw new StorageProblem('the document file does not match its version');
        }

        return $bytes;
    }

    private function path(string $reference): string
    {
        if ($this->root === null || PrivateLocation::refusalReason($this->root, $this->repository) !== null) {
            throw new StorageProblem('SIGNPORT_DOCUMENT_STORAGE_DIR must be an absolute directory outside the repository');
        }
        if (preg_match(self::REFERENCE, $reference) !== 1 || is_link($this->root) || ! is_dir($this->root)) {
            throw new StorageProblem('the storage reference cannot be used');
        }
        $tenant = $this->root.'/'.dirname($reference);
        if (is_link(dirname($tenant)) || is_link($tenant)) {
            throw new StorageProblem('the storage directory cannot be used');
        }

        return $this->root.'/'.$reference;
    }

    private static function sync(string $directory): void
    {
        $handle = @fopen($directory, 're');
        $synced = $handle !== false && fsync($handle);
        if ($handle !== false) {
            fclose($handle);
        }
        if (! $synced) {
            throw new StorageProblem('cannot sync a storage directory');
        }
    }
}
