<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\RecoveryEntry;
use App\Domain\Installation\RecoveryEvent;
use App\Domain\Installation\RecoveryJournal;
use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Files\ChecksummedDocument;
use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\NoCheckpoints;
use App\Infrastructure\Files\PrivateFiles;
use App\Infrastructure\Files\PrivateLocation;
use Tests\Support\Schemas;
use Tests\Support\Synthetic;

const KID = 'k20261211-0123456789abcdef0123';

beforeEach(function (): void {
    $this->directory = realpath(sys_get_temp_dir()).'/signport-'.bin2hex(random_bytes(6));
    mkdir($this->directory, 0700);
    $this->files = new PrivateFiles(new NoCheckpoints);
    $this->keyring = new Keyring("$this->directory/keyring", null, $this->files, dirname(__DIR__));
});

afterEach(function (): void {
    exec('rm -rf '.escapeshellarg($this->directory));
});

it('writes owner-only files atomically and leaves nothing else behind', function (): void {
    $path = "$this->directory/file";
    $umask = umask(0);
    $this->files->write($path, 'one');
    $this->files->write($path, 'two');
    expect(umask($umask))->toBe(0)->and($this->files->read($path, 3))->toBe('two')
        ->and(fileperms($path) & 0o777)->toBe(0o600)->and($this->files->names($this->directory))->toBe(['file']);
    expect(fn () => $this->files->read($path, 2))->toThrow(FileProblem::class)
        ->and(fn () => $this->files->create($path))->toThrow(FileProblem::class);
});

it('refuses links, directories and files open to others', function (): void {
    touch("$this->directory/open");
    chmod("$this->directory/open", 0o640);
    $this->files->create("$this->directory/private");
    symlink("$this->directory/private", "$this->directory/link");
    mkdir("$this->directory/sub", 0o700);
    foreach (['open', 'link', 'sub', 'missing'] as $name) {
        expect(fn () => $this->files->read("$this->directory/$name", 10))->toThrow(FileProblem::class);
    }
});

it('never reports a failed lookup as absence', function (): void {
    $this->files->create("$this->directory/file");
    expect($this->files->stat("$this->directory/missing"))->toBeNull()
        ->and(fn () => $this->files->stat("$this->directory/file/child"))->toThrow(FileProblem::class)
        ->and(fn () => $this->files->stat("$this->directory/".str_repeat('a', 300)))->toThrow(FileProblem::class);
});

it('refuses locations inside the repository, through links too', function (): void {
    mkdir("$this->directory/repository", 0o700);
    symlink("$this->directory/repository", "$this->directory/link");
    $refuses = fn (string $path): bool => PrivateLocation::refusalReason($path, "$this->directory/repository") !== null;
    expect($refuses("$this->directory/repository"))->toBeTrue()->and($refuses("$this->directory/repository/a/b"))->toBeTrue()
        ->and($refuses("$this->directory/link/a"))->toBeTrue()->and($refuses("$this->directory/a/../b"))->toBeTrue()
        ->and($refuses("$this->directory/repository-2"))->toBeFalse();
});

it('detects any changed byte of a state file', function (): void {
    $bytes = ChecksummedDocument::encode(['generation' => 7]);
    expect(ChecksummedDocument::decode($bytes))->toBe(['generation' => 7]);
    for ($i = 0; $i < strlen($bytes); $i++) {
        expect(fn () => ChecksummedDocument::decode(substr_replace($bytes, $bytes[$i] === '0' ? '1' : '0', $i, 1)))->toThrow(FileProblem::class)
            ->and(fn () => ChecksummedDocument::decode(substr($bytes, 0, $i)))->toThrow(FileProblem::class);
    }
    expect(fn () => ChecksummedDocument::decode("$bytes\n"))->toThrow(FileProblem::class);
});

it('does not hand the lock to child programs', function (): void {
    $this->keyring->create();
    $child = $this->keyring->fence->exclusive(fn () => proc_open(['sleep', '30'], [], $pipes));
    try {
        expect($this->keyring->fence->exclusive(fn (): string => 'acquired', 0.5))->toBe('acquired');
    } finally {
        proc_terminate($child, 9);
        proc_close($child);
    }
});

it('releases the lock when the work fails', function (): void {
    $this->keyring->create();
    expect(fn () => $this->keyring->fence->exclusive(fn () => throw new DomainException))->toThrow(DomainException::class)
        ->and($this->keyring->fence->exclusive(fn (): int => 1, 0.0))->toBe(1);
});

it('does not adopt a directory it did not create', function (): void {
    mkdir("$this->directory/keyring", 0o700);
    touch("$this->directory/keyring/other");
    expect(fn () => $this->keyring->create())->toThrow(KeyringUnavailable::class);
});

it('takes a malformed or misplaced tombstone for a failure, not for an answer', function (string $bytes): void {
    $this->keyring->create();
    expect($this->keyring->isTombstoned(KID))->toBeFalse();
    $this->files->write("$this->directory/keyring/revoked/".KID, $bytes);
    expect(fn () => $this->keyring->isTombstoned(KID))->toThrow(KeyringUnavailable::class);
})->with(fn () => [
    'empty' => '',
    'another kid' => ChecksummedDocument::encode(['kid' => 'k20261211-ffffffffffffffffffff', 'thumbprint' => null, 'reason' => 'operator']),
    'no reason' => ChecksummedDocument::encode(['kid' => KID, 'thumbprint' => null]),
]);

it('only turns its own kids into paths', function (string $kid): void {
    $this->keyring->create();
    expect(fn () => $this->keyring->isTombstoned($kid))->toThrow(KeyringUnavailable::class)
        ->and(fn () => $this->keyring->privateKey($kid))->toThrow(KeyringUnavailable::class)
        ->and(fn () => $this->keyring->writeTombstone($kid, null, 'operator'))->toThrow(KeyringUnavailable::class);
})->with(['', '.', '..', '../x', 'synthetic', KID."\n", KID.'/..', strtoupper(KID)]);

it('never overwrites a private key', function (): void {
    $this->keyring->create();
    $this->keyring->createPrivateKey(KID);
    expect(fn () => $this->keyring->createPrivateKey(KID))->toThrow(KeyringUnavailable::class);
});

it('lists the thumbprints of the public test keys', function (): void {
    $thumbprints = [];
    foreach (['authorization-jws.vectors.json', 'authorization-jws-strict.vectors.json'] as $file) {
        foreach (json_decode((string) file_get_contents(Schemas::protocolPath("fixtures/v1/crypto/$file")), true)['trust']['jwks']['keys'] as $jwk) {
            $thumbprints[] = Es256PublicKey::fromJwk(JsonObject::fromMap($jwk), Schemas::validator())->thumbprint();
        }
    }
    expect(array_values(array_unique($thumbprints)))->toBe(Keyring::SYNTHETIC_THUMBPRINTS);
});

it('always publishes fixed-width coordinates', function (): void {
    // About one key in 128 has a coordinate that starts with a zero byte.
    for ($short = 0, $i = 0; $short < 2 && $i < 5000; $i++) {
        $jwk = Synthetic::key(KID)->publicKey->toJwk();
        $x = StrictBase64Url::decode($jwk->get('x'));
        $y = StrictBase64Url::decode($jwk->get('y'));
        expect([strlen($x), strlen($y)])->toBe([32, 32]);
        $short += $x[0] === "\0" || $y[0] === "\0" ? 1 : 0;
        expect(Es256PublicKey::fromJwk($jwk, Schemas::validator())->toJwk())->toEqual($jwk);
    }
    expect($short)->toBe(2);
});

it('keeps an append-only journal whose epochs only grow', function (): void {
    $journal = new RecoveryJournal("$this->directory/recovery", $this->files, dirname(__DIR__));
    [$instance, $a, $b] = array_map(Synthetic::uuid(...), [1, 2, 3]);
    expect($journal->create($instance))->toBe($instance)->and($journal->create($a))->toBe($instance)
        ->and($journal->entries())->toBe([])->and($journal->nextEpoch(0))->toBe(1)->and($journal->nextEpoch(6))->toBe(7);

    $entry = fn (string $event, string $id, int $epoch): RecoveryEntry => new RecoveryEntry(RecoveryEvent::from($event), $id, $epoch, 'x');
    $refuses = function (RecoveryEntry $entry) use ($journal): void {
        $before = $journal->entries();
        expect(fn () => $journal->append($entry))->toThrow(InvalidArgumentException::class)->and($journal->entries())->toEqual($before);
    };
    $refuses($entry('step_completed', $a, 1));
    $refuses($entry('opened', 'not-a-uuid', 1));
    $refuses($entry('opened', $a, 0));
    $journal->append($entry('opened', $a, 4));
    expect($journal->openExecution())->toBe($a)->and($journal->nextEpoch(1))->toBe(5);
    $refuses($entry('opened', $b, 5));
    $refuses($entry('step_completed', $b, 4));
    $refuses($entry('step_completed', $a, 5));
    $refuses($entry('closed', $a, 4));
    foreach (['step_completed', 'finished', 'closed'] as $event) {
        $journal->append($entry($event, $a, 4));
    }
    expect($journal->openExecution())->toBeNull()->and($journal->nextEpoch(0))->toBe(5);
    $refuses($entry('opened', $a, 9));
    $refuses($entry('opened', $b, 4));
    $journal->append($entry('opened', $b, 5));
    expect(array_map(fn (RecoveryEntry $e): string => $e->event->value, $journal->entries()))->toBe(['opened', 'step_completed', 'finished', 'closed', 'opened']);

    file_put_contents("$this->directory/recovery/journal.json", substr((string) file_get_contents("$this->directory/recovery/journal.json"), 0, -1));
    expect(fn () => $journal->entries())->toThrow(FileProblem::class)->and(fn () => $journal->append($entry('finished', $b, 5)))->toThrow(FileProblem::class);
});
