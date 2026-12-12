<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Sealing\Uuid;
use App\Infrastructure\Files\ChecksummedDocument;
use App\Infrastructure\Files\FileProblem;
use App\Infrastructure\Files\PrivateFiles;
use App\Infrastructure\Files\PrivateLocation;
use InvalidArgumentException;

/**
 * Append-only record of recovery executions, kept outside the database and its backups so that a restored database
 * cannot repeat an epoch (plan §13.2). This is the storage only: the recovery procedure that writes it is A6b.
 * Writers hold F0 exclusively.
 */
final readonly class RecoveryJournal
{
    public function __construct(private string $directory, private PrivateFiles $files, string $repository)
    {
        $refusal = PrivateLocation::refusalReason($directory, $repository);
        if ($refusal !== null) {
            throw new FileProblem('recovery state directory '.$refusal);
        }
    }

    public function exists(): bool
    {
        return $this->files->stat($this->path()) !== null;
    }

    /** Creates the empty journal, or returns the instance a half-finished initialization already chose. */
    public function create(string $instanceId): string
    {
        if ($this->files->stat($this->directory) === null) {
            $this->files->createDirectory($this->directory);
        }
        $this->files->assertDirectory($this->directory);
        if ($this->files->stat($this->path()) === null) {
            $this->store($instanceId, []);
        }

        return $this->load()[0];
    }

    /** @return list<RecoveryEntry> */
    public function entries(): array
    {
        return $this->load()[1];
    }

    /** An epoch above every one ever assigned, whatever the (possibly restored) database says. */
    public function nextEpoch(int $databaseEpoch): int
    {
        return max([$databaseEpoch, ...array_map(fn (RecoveryEntry $entry): int => $entry->restoreEpoch, $this->entries())]) + 1;
    }

    /** The execution that was begun and not closed. */
    public function openExecution(): ?string
    {
        return self::open($this->entries());
    }

    public function append(RecoveryEntry $entry): void
    {
        [$instanceId, $entries] = $this->load();
        $entries[] = $entry;
        self::assertValid($entries);
        $this->store($instanceId, $entries);
    }

    public function requireInstallation(string $instanceId): void
    {
        if ($this->load()[0] !== $instanceId) {
            throw new RecoveryRefused('the recovery journal belongs to another installation');
        }
    }

    /** Why the journal and the database cannot both be right; null when they agree. */
    public function contradiction(Installation $installation): ?string
    {
        [$instanceId, $entries] = $this->load();

        return match (true) {
            $instanceId !== $installation->instanceId => 'the recovery journal belongs to another installation',
            self::open($entries) !== null => 'a recovery is open',
            $entries !== [] && (end($entries)->event === RecoveryEvent::Abandoned || end($entries)->recoveryId !== $installation->recoveryId) => 'the database recovery identity differs from the recovery journal',
            ($entries === [] ? 0 : end($entries)->restoreEpoch) !== $installation->restoreEpoch => 'the database restore epoch differs from the recovery journal',
            default => null,
        };
    }

    private function path(): string
    {
        return $this->directory.'/journal.json';
    }

    /** @param list<RecoveryEntry> $entries */
    private function store(string $instanceId, array $entries): void
    {
        $this->files->write($this->path(), ChecksummedDocument::encode([
            'instance_id' => $instanceId,
            'entries' => array_map(fn (RecoveryEntry $entry): JsonObject => JsonObject::fromMap([
                'event' => $entry->event->value, 'recovery_id' => $entry->recoveryId,
                'restore_epoch' => $entry->restoreEpoch, 'detail' => $entry->detail,
            ]), $entries),
        ]));
    }

    /** @return array{string, list<RecoveryEntry>} */
    private function load(): array
    {
        $this->files->assertDirectory($this->directory);
        $document = ChecksummedDocument::decode($this->files->read($this->path(), 1 << 20));
        $instanceId = $document['instance_id'] ?? null;
        $stored = $document['entries'] ?? null;
        if (! is_string($instanceId) || ! Uuid::isCanonical($instanceId) || ! is_array($stored)) {
            throw new FileProblem('malformed recovery journal');
        }
        $entries = [];
        foreach ($stored as $item) {
            $get = static fn (string $name): mixed => $item instanceof JsonObject ? $item->get($name) : null;
            $event = is_string($get('event')) ? RecoveryEvent::tryFrom($get('event')) : null;
            $recoveryId = $get('recovery_id');
            $epoch = $get('restore_epoch');
            $detail = $get('detail');
            if ($event === null || ! is_string($recoveryId) || ! is_int($epoch) || ! is_string($detail)) {
                throw new FileProblem('malformed recovery journal');
            }
            $entries[] = new RecoveryEntry($event, $recoveryId, $epoch, $detail);
        }
        try {
            self::assertValid($entries);
        } catch (InvalidArgumentException) {
            throw new FileProblem('malformed recovery journal');
        }

        return [$instanceId, $entries];
    }

    /** @param list<RecoveryEntry> $entries */
    private static function open(array $entries): ?string
    {
        $last = end($entries);

        return $last === false || in_array($last->event, [RecoveryEvent::Closed, RecoveryEvent::Abandoned], true) ? null : $last->recoveryId;
    }

    /**
     * Executions never overlap, never reuse an identifier and always raise the epoch; every other entry continues
     * the open one.
     *
     * @param  list<RecoveryEntry>  $entries
     */
    private static function assertValid(array $entries): void
    {
        $used = [];
        $open = null;
        $epoch = 0;
        $finished = false;
        foreach ($entries as $entry) {
            $valid = $entry->event === RecoveryEvent::Opened
                ? $open === null && Uuid::isCanonical($entry->recoveryId) && ! isset($used[$entry->recoveryId]) && $entry->restoreEpoch > $epoch
                : $open === $entry->recoveryId && $entry->restoreEpoch === $epoch
                    && match ($entry->event) {
                        RecoveryEvent::Closed => $finished,
                        RecoveryEvent::Invocation, RecoveryEvent::Abandoned => true,
                        default => ! $finished,
                    };
            if (! $valid) {
                throw new InvalidArgumentException('invalid recovery journal entry');
            }
            $used[$entry->recoveryId] = true;
            $epoch = $entry->restoreEpoch;
            $open = in_array($entry->event, [RecoveryEvent::Closed, RecoveryEvent::Abandoned], true) ? null : $entry->recoveryId;
            $finished = $open !== null && ($finished || $entry->event === RecoveryEvent::Finished);
        }
    }
}
