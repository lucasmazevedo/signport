<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Storage\SignedArtifactStorage;
use App\Infrastructure\Storage\StorageProblem;

require_once __DIR__.'/../Support/storage_open_hook.php';

beforeEach(function (): void {
    $this->dir = realpath(sys_get_temp_dir()).'/signport-art-'.bin2hex(random_bytes(6));
    mkdir($this->dir.'/hub', 0700, true);
    mkdir($this->dir.'/engine', 0700, true);
    mkdir($this->dir.'/repo', 0700, true);
    $this->storage = new SignedArtifactStorage($this->dir.'/hub', $this->dir.'/engine', $this->dir.'/repo', 1024 * 1024);
    $this->tenant = '01234567-89ab-7def-8123-456789abcdef';
    $this->attempt = '11234567-89ab-7def-8123-456789abcdef';
    $this->ref = "signed/$this->tenant/$this->attempt.pdf";
    $this->bytes = "%PDF-1.7\nsynthetic\n";
    $this->sha = hash('sha256', $this->bytes);
    $this->engineRef = 'artifacts/21234567-89ab-7def-8123-456789abcdef/'.$this->sha.'.bin';
    mkdir($this->dir.'/engine/artifacts/21234567-89ab-7def-8123-456789abcdef', 0700, true);
    file_put_contents($this->dir.'/engine/'.$this->engineRef, $this->bytes);
});

afterEach(function (): void {
    unset($GLOBALS['signport_open_hook']);
    exec('rm -rf '.escapeshellarg($this->dir));
});

it('copies once, verified, privately, and repeats without change', function (): void {
    expect($this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, strlen($this->bytes)))->toBeTrue()
        ->and($this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, strlen($this->bytes)))->toBeFalse()
        ->and($this->storage->read($this->ref, $this->sha, strlen($this->bytes)))->toBe($this->bytes)
        ->and(decoct(fileperms($this->dir.'/hub/'.$this->ref) & 0o777))->toBe('600')
        ->and(glob($this->dir.'/hub/signed/'.$this->tenant.'/.*.tmp'))->toBe([]);
});

it('never takes a path of the Engine and never copies other bytes than reported', function (): void {
    $bad = fn (string $engineRef, string $sha, int $size) => fn () => $this->storage->copyFromEngine($engineRef, $this->ref, $sha, $size);

    expect($bad('../../etc/passwd', $this->sha, 5))->toThrow(StorageProblem::class)
        ->and($bad('/etc/passwd', $this->sha, 5))->toThrow(StorageProblem::class)
        ->and($bad('artifacts/21234567-89ab-7def-8123-456789abcdef/'.str_repeat('0', 64).'.bin', str_repeat('0', 64), strlen($this->bytes)))->toThrow(StorageProblem::class)
        ->and($bad($this->engineRef, $this->sha, strlen($this->bytes) + 1))->toThrow(StorageProblem::class)
        ->and($bad($this->engineRef, str_repeat('a', 64), strlen($this->bytes)))->toThrow(StorageProblem::class);
    // A digest that does not match the content leaves nothing behind, not even a temporary file.
    file_put_contents($this->dir.'/engine/'.$this->engineRef, "%PDF-1.7\nSYNTHETIC\n");
    expect($bad($this->engineRef, $this->sha, strlen($this->bytes)))->toThrow(StorageProblem::class)
        ->and($this->storage->exists($this->ref))->toBeFalse()
        ->and(glob($this->dir.'/hub/signed/'.$this->tenant.'/.*.tmp'))->toBe([]);
});

it('refuses a file under the name that holds other bytes and a link in place of a directory', function (): void {
    mkdir($this->dir.'/hub/signed/'.$this->tenant, 0700, true);
    file_put_contents($this->dir.'/hub/'.$this->ref, 'other');
    expect(fn () => $this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, strlen($this->bytes)))->toThrow(StorageProblem::class);

    unlink($this->dir.'/hub/'.$this->ref);
    rmdir($this->dir.'/hub/signed/'.$this->tenant);
    mkdir($this->dir.'/elsewhere');
    symlink($this->dir.'/elsewhere', $this->dir.'/hub/signed/'.$this->tenant);
    expect(fn () => $this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, strlen($this->bytes)))->toThrow(StorageProblem::class)
        ->and(scandir($this->dir.'/elsewhere'))->toBe(['.', '..']);
});

it('reads nothing from a file or directory swapped for a link around the open', function (string $side, string $what, string $moment): void {
    $size = strlen($this->bytes);
    if ($side === 'private') {
        $this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, $size);
    }
    $path = $side === 'private' ? $this->dir.'/hub/'.$this->ref : $this->dir.'/engine/'.$this->engineRef;
    // The same bytes elsewhere: size and digest would accept them, only the identity of the file tells.
    mkdir($this->dir.'/foreign', 0700);
    file_put_contents($this->dir.'/foreign/'.basename($path), $this->bytes);
    $victim = $what === 'file' ? $path : dirname($path);
    $replacement = $what === 'file' ? $this->dir.'/foreign/'.basename($path) : $this->dir.'/foreign';
    $swapped = false;
    $swap = function () use ($victim, $replacement): void {
        rename($victim, $victim.'.aside');
        symlink($replacement, $victim);
    };
    $GLOBALS['signport_open_hook'] = function (string $opened, Closure $open) use ($path, $victim, $moment, $swap, &$swapped) {
        if ($opened !== $path || $swapped) {
            return $open();
        }
        $swapped = true;
        if ($moment === 'after the open') {
            $handle = $open();
            $swap();

            return $handle;
        }
        $swap();
        $handle = $open();
        if ($moment === 'around the open') {
            unlink($victim);
            rename($victim.'.aside', $victim);
        }

        return $handle;
    };
    $read = $side === 'private'
        ? fn () => $this->storage->read($this->ref, $this->sha, $size)
        : fn () => $this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, $size);

    expect($read)->toThrow(StorageProblem::class)->and($swapped)->toBeTrue();
    if ($side === 'source') {
        expect(file_exists($this->dir.'/hub/'.$this->ref))->toBeFalse();
    }
})->with(['source', 'private'])->with(['file', 'directory'])->with(['before the open', 'around the open', 'after the open']);

it('sweeps only its own old temporary files', function (): void {
    $directory = $this->dir.'/hub/signed/'.$this->tenant;
    mkdir($directory, 0700, true);
    $old = $directory.'/.'.str_repeat('a', 24).'.tmp';
    $fresh = $directory.'/.'.str_repeat('b', 24).'.tmp';
    foreach ([$old, $fresh, $directory.'/'.$this->attempt.'.pdf', $directory.'/notes.tmp'] as $file) {
        file_put_contents($file, 'x');
    }
    touch($old, time() - 7200);
    touch($directory.'/notes.tmp', time() - 7200);

    expect($this->storage->sweepTemporaries($this->tenant, 3600))->toBe(1)
        ->and(file_exists($old))->toBeFalse()->and(file_exists($fresh))->toBeTrue()
        ->and(file_exists($directory.'/'.$this->attempt.'.pdf'))->toBeTrue()->and(file_exists($directory.'/notes.tmp'))->toBeTrue();
});

it('refuses to read bytes of the right size but another content, and a size beyond the limit', function (): void {
    $this->storage->copyFromEngine($this->engineRef, $this->ref, $this->sha, strlen($this->bytes));
    $path = $this->dir.'/hub/'.$this->ref;
    $same = str_repeat('x', strlen($this->bytes));
    chmod($path, 0600);
    file_put_contents($path, $same);

    expect(fn () => $this->storage->read($this->ref, $this->sha, strlen($this->bytes)))->toThrow(StorageProblem::class);

    $big = new SignedArtifactStorage($this->dir.'/hub', $this->dir.'/engine', $this->dir.'/repo', 8);
    file_put_contents($path, $this->bytes);
    expect(fn () => $big->read($this->ref, $this->sha, strlen($this->bytes)))->toThrow(StorageProblem::class);
});
