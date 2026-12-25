<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use App\Infrastructure\Files\PrivateLocation;

/**
 * The Hub's own copy of a signed artifact: signed/<tenant>/<attempt>.pdf under a directory that the Engine can neither
 * read nor write and that is outside the repository. The source is never a path from the Engine: it is the reference
 * `artifacts/<preparation>/<sha256>.bin` of the approved contract, resolved under one configured root, and the bytes
 * are copied only if they have the size and SHA-256 the Engine reported. The name is published with link(2), which never
 * replaces a file, so the copy is idempotent: a second copy of the same bytes finds the first and verifies it.
 *
 * PHP has no O_NOFOLLOW and no openat: fopen follows a link put in place after a check. Every read therefore notes
 * device and inode from the root down to the file, opens, and reads only if the handle is that very file and the path
 * still is what it was. This detects a replacement; it does not prevent the open, and it is no absolute guarantee: a
 * process that can write here and swaps back and forth between these steps may evade it. Size and SHA-256 still apply.
 * What is above the configured root is the operator's to protect.
 */
final readonly class SignedArtifactStorage
{
    private const int REGULAR = 0o100000;

    private const int DIRECTORY = 0o040000;

    private const int CHUNK = 65536;

    private const string SOURCE = '#\Aartifacts/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{64}\.bin\z#';

    private const string TARGET = '#\Asigned/[0-9a-f-]{36}/[0-9a-f-]{36}\.pdf\z#';

    private const string TEMPORARY = '#\A\.[0-9a-f]{24}\.tmp\z#';

    public function __construct(private ?string $root, private ?string $engineRoot, private string $repository, public int $maxBytes) {}

    /**
     * Copies the Engine's artifact into the private store, once, verified. Returns whether this call published the
     * file (false: it was already there with the same bytes). Nothing is visible under the name before the whole
     * copy was verified, and nothing is left behind after a refusal.
     *
     * @throws StorageProblem the source is unusable or does not match, or the target holds other bytes
     */
    public function copyFromEngine(string $engineRef, string $reference, string $sha256, int $size): bool
    {
        if (preg_match(self::SOURCE, $engineRef) !== 1 || preg_match('/\A[0-9a-f]{64}\z/', $sha256) !== 1 || $size < 1 || $size > $this->maxBytes
            || ! str_ends_with($engineRef, '/'.$sha256.'.bin')) {
            throw new StorageProblem('the artifact reference cannot be used');
        }
        $target = $this->target($reference);
        $source = $this->source($engineRef);
        $existing = @lstat($target);
        if ($existing !== false) {
            $this->read($reference, $sha256, $size);

            return false;
        }
        $in = $this->openPinned((string) $this->engineRoot, $source);
        $temporary = $this->temporary(dirname($target));
        $out = $this->openTemporary($temporary);
        try {
            $stat = fstat($in);
            if ($stat === false || ($stat['mode'] & 0o170000) !== self::REGULAR || $stat['size'] !== $size) {
                throw new StorageProblem('the artifact does not have the reported size');
            }
            $hash = hash_init('sha256');
            $total = 0;
            while (! feof($in)) {
                $chunk = @fread($in, self::CHUNK);
                if ($chunk === false) {
                    throw new StorageProblem('the artifact cannot be read');
                }
                if ($chunk === '') {
                    continue;
                }
                $total += strlen($chunk);
                if ($total > $size) {
                    throw new StorageProblem('the artifact is larger than reported');
                }
                hash_update($hash, $chunk);
                self::writeAll($out, $chunk);
            }
            if ($total !== $size || ! hash_equals($sha256, hash_final($hash))) {
                throw new StorageProblem('the artifact does not match its digest');
            }
            if (! fflush($out) || ! fsync($out)) {
                throw new StorageProblem('cannot write an artifact file');
            }
            fclose($out);
            $out = null;
            if (! @link($temporary, $target)) {
                // Another worker published first: only the same bytes are acceptable.
                $this->read($reference, $sha256, $size);

                return false;
            }
        } finally {
            fclose($in);
            if (is_resource($out)) {
                fclose($out);
            }
            @unlink($temporary);
        }
        self::sync(dirname($target));

        return true;
    }

    /** The exact stored bytes, only while they still have the recorded size and SHA-256. */
    public function read(string $reference, string $sha256, int $size): string
    {
        $path = $this->target($reference);
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if ($stat === false || ($stat['mode'] & 0o170000) !== self::REGULAR || $size < 1 || $size > $this->maxBytes) {
            throw new StorageProblem('the artifact file is not available');
        }
        $in = $this->openPinned((string) $this->root, $path);
        try {
            $bytes = stream_get_contents($in, $size + 1);
        } finally {
            fclose($in);
        }
        if ($bytes === false || strlen($bytes) !== $size || ! hash_equals($sha256, hash('sha256', $bytes))) {
            throw new StorageProblem('the artifact file does not match its record');
        }

        return $bytes;
    }

    public function exists(string $reference): bool
    {
        $stat = @lstat($this->target($reference));

        return $stat !== false && ($stat['mode'] & 0o170000) === self::REGULAR;
    }

    /**
     * Removes the temporary files that this store left in a tenant's directory and that no process can still be
     * writing (older than the age). Only names of the temporary shape, regular files, nothing else: a published
     * artifact, a directory or an unrelated file is never touched.
     */
    public function sweepTemporaries(string $tenantId, int $olderThanSeconds): int
    {
        if (preg_match('/\A[0-9a-f-]{36}\z/', $tenantId) !== 1) {
            throw new StorageProblem('the tenant is not valid');
        }
        $directory = $this->target('signed/'.$tenantId.'/'.str_repeat('0', 8).'-0000-0000-0000-'.str_repeat('0', 12).'.pdf');
        $directory = dirname($directory);
        if (! is_dir($directory) || is_link($directory)) {
            return 0;
        }
        $removed = 0;
        foreach (scandir($directory) ?: [] as $name) {
            if (preg_match(self::TEMPORARY, $name) !== 1) {
                continue;
            }
            $path = $directory.'/'.$name;
            $stat = @lstat($path);
            if ($stat !== false && ($stat['mode'] & 0o170000) === self::REGULAR && time() - $stat['mtime'] > $olderThanSeconds && @unlink($path)) {
                $removed++;
            }
        }

        return $removed;
    }

    /**
     * A read handle on the regular file that the path named before and after it was opened; nothing is read otherwise.
     * The mode asks for a non-blocking open, so that a pipe put in place meanwhile does not hold the worker.
     *
     * @return resource
     */
    private function openPinned(string $root, string $path)
    {
        $before = self::inspect($root, $path);
        $in = @fopen($path, 'rbne');
        if ($in === false) {
            throw new StorageProblem('the artifact cannot be opened');
        }
        $stat = fstat($in);
        if ($stat === false || ($stat['mode'] & 0o170000) !== self::REGULAR
            || [$stat['dev'], $stat['ino']] !== $before[count($before) - 1]
            || self::inspect($root, $path) !== $before) {
            fclose($in);
            throw new StorageProblem('the artifact changed while it was opened');
        }

        return $in;
    }

    /**
     * Device and inode of the root, of each directory below it and of the file, none of them a link, read without cache.
     *
     * @return non-empty-list<array{int, int}>
     */
    private static function inspect(string $root, string $path): array
    {
        // Also empties the realpath cache, which fopen would otherwise follow.
        clearstatcache(true);
        $parts = explode('/', substr($path, strlen($root) + 1));
        $current = $root;
        $seen = [];
        for ($level = 0, $last = count($parts); $level <= $last; $level++) {
            if ($level > 0) {
                $current .= '/'.$parts[$level - 1];
            }
            $stat = @lstat($current);
            if ($stat === false || ($stat['mode'] & 0o170000) !== ($level === $last ? self::REGULAR : self::DIRECTORY)) {
                throw new StorageProblem('the artifact is not available');
            }
            $seen[] = [$stat['dev'], $stat['ino']];
        }

        return $seen;
    }

    private function source(string $engineRef): string
    {
        if ($this->engineRoot === null || PrivateLocation::refusalReason($this->engineRoot, $this->repository) !== null
            || is_link($this->engineRoot) || ! is_dir($this->engineRoot)) {
            throw new StorageProblem('the Engine artifact directory is not configured');
        }
        $path = $this->engineRoot.'/'.$engineRef;
        // Never through a link: neither of the two directories nor the file.
        foreach ([dirname(dirname($path)), dirname($path), $path] as $part) {
            if (is_link($part)) {
                throw new StorageProblem('the artifact path cannot be used');
            }
        }

        return $path;
    }

    private function target(string $reference): string
    {
        if ($this->root === null || PrivateLocation::refusalReason($this->root, $this->repository) !== null) {
            throw new StorageProblem('SIGNPORT_SIGNED_STORAGE_DIR must be an absolute directory outside the repository');
        }
        if (preg_match(self::TARGET, $reference) !== 1 || is_link($this->root) || ! is_dir($this->root)) {
            throw new StorageProblem('the storage reference cannot be used');
        }
        $tenant = $this->root.'/'.dirname($reference);
        if (is_link(dirname($tenant)) || is_link($tenant)) {
            throw new StorageProblem('the storage directory cannot be used');
        }

        return $this->root.'/'.$reference;
    }

    private function temporary(string $directory): string
    {
        foreach ([dirname($directory), $directory] as $level) {
            $umask = umask(0o077);
            @mkdir($level, 0o700);
            umask($umask);
            clearstatcache(true, $level);
            if (is_link($level) || ! is_dir($level)) {
                throw new StorageProblem('the storage directory cannot be used');
            }
            self::sync(dirname($level));
        }

        return $directory.'/.'.bin2hex(random_bytes(12)).'.tmp';
    }

    /** @return resource */
    private function openTemporary(string $temporary)
    {
        $umask = umask(0o077);
        $handle = @fopen($temporary, 'xbe');
        umask($umask);

        return $handle !== false ? $handle : throw new StorageProblem('cannot create an artifact file');
    }

    /** @param resource $handle */
    private static function writeAll($handle, string $bytes): void
    {
        for ($offset = 0, $length = strlen($bytes); $offset < $length;) {
            $written = @fwrite($handle, substr($bytes, $offset));
            if ($written === false || $written === 0) {
                throw new StorageProblem('cannot write an artifact file');
            }
            $offset += $written;
        }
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
