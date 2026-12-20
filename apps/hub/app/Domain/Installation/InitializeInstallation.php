<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Keys\KeyCommandRefused;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Database\Locks;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

/**
 * Creates the installation once (plan §13.1). Files come first and the database row last, so an interrupted run can
 * simply be repeated. State left by an earlier installation is refused, never adopted: without its row, a keyring
 * that has held keys or a journal with entries means that the database was lost, and that is a recovery.
 */
final readonly class InitializeInstallation
{
    public function __construct(
        private InstallationIdentity $identity,
        private InstallationStore $installations,
        private Keyring $keyring,
        private RecoveryJournal $journal,
        private Connection $database,
        private AuditRecorder $audit,
        private Deployment $deployment,
    ) {}

    /** @return string the instance id */
    public function __invoke(): string
    {
        $configured = $this->identity->configured();
        // Refused before any file or row is made.
        try {
            $this->deployment->configured();
        } catch (DomainRefused $refused) {
            throw new KeyCommandRefused($refused->getMessage());
        }
        $this->assertNotInitialized();
        // An interrupted run finishes the keyring before it starts the journal.
        if (! $this->keyring->isComplete() && $this->journal->exists()) {
            throw new KeyCommandRefused('the recovery journal belongs to an earlier installation');
        }
        $this->keyring->create();

        return $this->keyring->fence->exclusive(function () use ($configured): string {
            if (! $this->keyring->isPristine()) {
                throw new KeyCommandRefused('the keyring belongs to an earlier installation');
            }
            $instanceId = $this->journal->create((string) Str::uuid7());
            if ($this->journal->entries() !== []) {
                throw new KeyCommandRefused('the recovery journal belongs to an earlier installation');
            }
            Locks::exclusive($this->database, function () use ($instanceId, $configured): void {
                $this->assertNotInitialized();
                $this->installations->insert($instanceId, $configured);
                $this->deployment->record();
                $this->audit->record(AuditEvent::InstallationProvisioned, ActorType::Operator, $instanceId,
                    ['environment' => $configured->environment->value]);
            });

            return $instanceId;
        });
    }

    private function assertNotInitialized(): void
    {
        if ($this->installations->find() !== null) {
            throw new KeyCommandRefused('the installation is already initialized');
        }
    }
}
