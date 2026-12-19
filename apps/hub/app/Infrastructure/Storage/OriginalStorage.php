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

    private const int CHUNK = 65536;

    private const string REFERENCE = '#\Aoriginals/[0-9a-f-]{36}/[0-9a-f-]{36}\.pdf\z#';

    public function __construct(private ?string $root, private string $repository, public int $maxBytes) {}

    public function write(string $reference, string $bytes): void
    {
        $path = $this->path($reference);
        $temporary = $this->temporary(dirname($path));
        $handle = $this->openTemporary($temporary);
        try {
            $written = @fwrite($handle, $bytes) === strlen($bytes) && fflush($handle) && fsync($handle);
            fclose($handle);
            $this->publish($temporary, $path, $written);
        } finally {
            @unlink($temporary);
        }
        self::sync(dirname($path));
    }

    /**
     * Stores a document from a byte stream without holding it in memory: fixed-size chunks go to a private temporary
     * file while the size, the `%PDF-` header and the SHA-256 are computed over exactly those bytes, and the file is
     * published under its name only when the whole body arrived within the limit. Nothing is visible before that, and
     * nothing is left behind after a refusal or a failure. The stream is not trusted: no declared length is.
     *
     * @param  resource  $stream
     */
    public function ingest(string $reference, $stream): IngestedOriginal
    {
        $path = $this->path($reference);
        $temporary = $this->temporary(dirname($path));
        $handle = $this->openTemporary($temporary);
        $hash = hash_init('sha256');
        $header = '';
        $total = 0;
        try {
            while (true) {
                $chunk = @fread($stream, max(1, min(self::CHUNK, $this->maxBytes + 1 - $total)));
                if ($chunk === false || ($chunk === '' && ! feof($stream))) {
                    throw IngestRefused::interrupted();
                }
                if ($chunk === '') {
                    break;
                }
                $total += strlen($chunk);
                if ($total > $this->maxBytes) {
                    throw IngestRefused::tooLarge();
                }
                if (strlen($header) < 5) {
                    $header .= substr($chunk, 0, 5 - strlen($header));
                    // Refused at the first bytes: the rest of a body that is not a PDF is never read.
                    if (strlen($header) === 5 && $header !== '%PDF-') {
                        throw IngestRefused::notPdf();
                    }
                }
                hash_update($hash, $chunk);
                self::writeAll($handle, $chunk);
            }
            if ($total === 0) {
                throw IngestRefused::empty();
            }
            if ($header !== '%PDF-') {
                throw IngestRefused::notPdf();
            }
            if (! fflush($handle) || ! fsync($handle)) {
                throw new StorageProblem('cannot write a document file');
            }
            fclose($handle);
            $this->publish($temporary, $path, true);
        } finally {
            if (is_resource($handle)) {
                fclose($handle);
            }
            @unlink($temporary);
        }
        self::sync(dirname($path));

        return new IngestedOriginal(hash_final($hash), $total);
    }

    /** Removes a file that no row names: only for a file this process published and whose row was not committed. */
    public function discard(string $reference): void
    {
        $path = $this->path($reference);
        $stat = @lstat($path);
        if ($stat !== false && ($stat['mode'] & 0o170000) === self::REGULAR) {
            @unlink($path);
            self::sync(dirname($path));
        }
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

    /** The tenant's directory (created as needed, never through a link) and a name for a temporary file in it. */
    private function temporary(string $directory): string
    {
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

        return $directory.'/.'.bin2hex(random_bytes(12)).'.tmp';
    }

    /** @return resource */
    private function openTemporary(string $temporary)
    {
        $umask = umask(0o027);
        $handle = @fopen($temporary, 'xbe');
        umask($umask);

        return $handle !== false ? $handle : throw new StorageProblem('cannot create a document file');
    }

    /** link(2) never replaces an existing name. */
    private function publish(string $temporary, string $path, bool $written): void
    {
        if (! $written || ! @link($temporary, $path)) {
            throw new StorageProblem('cannot publish a document file');
        }
    }

    /** @param resource $handle */
    private static function writeAll($handle, string $bytes): void
    {
        for ($offset = 0, $length = strlen($bytes); $offset < $length;) {
            $written = @fwrite($handle, substr($bytes, $offset));
            if ($written === false || $written === 0) {
                throw new StorageProblem('cannot write a document file');
            }
            $offset += $written;
        }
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
