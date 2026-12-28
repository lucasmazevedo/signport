<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation\Keys;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Installation\Capability;
use App\Domain\Installation\Installation;
use App\Domain\Installation\InstallationStore;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Domain\Signatures\SelectionKeyRevocation;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Cryptography\Keyring\KeyEntry;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Files\Checkpoints;
use Closure;
use Illuminate\Database\Connection;

/**
 * Key lifecycle (plan §14.3). Every operation holds F0 exclusively from its first file effect to its last, and the
 * order of its steps is what makes a crash between any two of them safe. Operations that reduce trust work in any
 * operating mode; those that add trust need a usable one.
 */
final readonly class KeyAdministration
{
    /** jwks.schema.json maxItems. */
    public const int MAX_PUBLISHABLE = 10;

    public function __construct(
        private Keyring $keyring,
        private Connection $database,
        private InstallationStore $installations,
        private SigningKeyStore $keys,
        private OperatingMode $operatingMode,
        private Checkpoints $checkpoints,
        private AuditRecorder $audit,
        private AuthorizationRevocation $authorizations,
        private SelectionKeyRevocation $selections,
    ) {}

    /** @return string the new kid */
    public function generate(): string
    {
        return $this->keyring->fence->exclusive(function (): string {
            $installation = $this->installationForNewTrust();
            $manifest = $this->keyring->manifest();
            $this->keyring->generation();
            $this->assertRoomForOneMore();
            $kid = KeyEntry::newKid();
            $key = $this->keyring->createPrivateKey($kid);
            $this->checkpoints->reached('generate:key-file');
            $this->register($key, $installation, $manifest);

            return $kid;
        });
    }

    /** Registers the key file that an interrupted generation left behind. */
    public function resume(string $kid): void
    {
        $this->keyring->fence->exclusive(function () use ($kid): void {
            $installation = $this->installationForNewTrust();
            $manifest = $this->keyring->manifest();
            if (isset($this->keys->all()[$kid])) {
                throw new KeyCommandRefused('the key is already registered');
            }
            $this->assertNotTombstoned($kid);
            $key = $this->keyring->privateKey($kid);
            $known = $manifest[$kid] ?? null;
            if ($known !== null && ($known->thumbprint !== $key->publicKey->thumbprint() || $known->environment !== $installation->environment->value)) {
                throw new KeyCommandRefused('the key file is not the key that the manifest names');
            }
            $this->assertRoomForOneMore();
            $this->register($key, $installation, $manifest);
        });
    }

    /** The first active key. */
    public function activate(string $kid): void
    {
        $this->promote($kid, false);
    }

    /** Replaces the active key, which keeps verifying for a bounded time. */
    public function rotate(string $kid): void
    {
        $this->promote($kid, true);
    }

    public function revoke(string $kid, RevocationReason $reason): void
    {
        $this->keyring->fence->exclusive(function () use ($kid, $reason): void {
            $this->keyring->manifest();
            $this->keyring->generation();
            $key = $this->keys->all()[$kid] ?? throw new KeyCommandRefused('unknown key; an unregistered key file is quarantined instead');
            if ($key->status === KeyStatus::Retired) {
                throw new KeyCommandRefused('the key is already retired');
            }
            if (! $this->keyring->isTombstoned($kid)) {
                $this->keyring->writeTombstone($kid, $key->thumbprint, $reason->value);
            }
            $this->checkpoints->reached('revoke:tombstone');
            $this->keyring->advanceGeneration();
            $this->checkpoints->reached('revoke:generation');
            $this->transaction(function () use ($kid, $reason): void {
                if (! ($this->keys->lockAll()[$kid] ?? null)?->status->isTerminal()) {
                    $this->keys->revoke($kid, $reason->value);
                    $this->record(AuditEvent::KeyRevoked, $kid, ['reason' => $reason->value]);
                }
                $this->checkpoints->reached('revoke:before-commit');
            });
            $this->checkpoints->reached('revoke:committed');
            $this->revokeAuthorizations($kid);
            $this->keyring->removePrivateKey($kid);
            // After the private key: withdrawing waits on row locks, and its failure must not leave the file behind.
            $this->selections->ofKey($kid);
        });
    }

    /**
     * Retires every superseded key whose verification window has ended and that no issued authorization depends on.
     *
     * @return list<string> the kids retired
     */
    public function retire(): array
    {
        return $this->keyring->fence->exclusive(function (): array {
            $this->keyring->manifest();
            $this->keyring->generation();
            if (array_filter($this->keys->all(), $this->isRetirable(...)) === []) {
                return [];
            }
            $retired = $this->transaction(function (): array {
                $retirable = array_filter($this->keys->lockAll(), $this->isRetirable(...));
                foreach ($retirable as $key) {
                    $this->keys->retire($key->kid);
                    $this->record(AuditEvent::KeyRetired, $key->kid);
                }

                return array_keys($retirable);
            });
            $this->checkpoints->reached('retire:committed');
            $this->keyring->advanceGeneration();

            return $retired;
        });
    }

    /** Discards a key that the keyring has and the database does not know. Its kid is never reused. */
    public function quarantine(string $kid): void
    {
        $this->keyring->fence->exclusive(function () use ($kid): void {
            $manifest = $this->keyring->manifest();
            $this->keyring->generation();
            if (isset($this->keys->all()[$kid])) {
                throw new KeyCommandRefused('the key is registered; revoke it instead');
            }
            if (! isset($manifest[$kid]) && ! in_array($kid, $this->keyring->privateKeys(), true)) {
                throw new KeyCommandRefused('unknown key');
            }
            $this->keyring->writeTombstone($kid, ($manifest[$kid] ?? null)?->thumbprint, RevocationReason::Quarantine->value);
            $this->checkpoints->reached('quarantine:tombstone');
            $this->keyring->advanceGeneration();
            $this->transaction(fn () => $this->record(AuditEvent::KeyQuarantined, $kid));
            $this->keyring->removePrivateKey($kid);
        });
    }

    /**
     * Brings the database and the keyring back together, always towards less trust: tombstones are applied to the
     * database, revocations get their tombstone back, and unreadable metadata is rebuilt. Keys the database does not
     * know are only reported.
     *
     * @return list<string> what still needs an operator
     */
    public function reconcile(): array
    {
        return $this->keyring->fence->exclusive(function (): array {
            $installation = $this->installations->find() ?? throw new KeyCommandRefused('the installation is not initialized');
            $keys = $this->keys->all();
            try {
                $manifest = $this->keyring->manifest();
                $rebuilt = false;
            } catch (KeyringUnavailable) {
                $manifest = [];
                $rebuilt = true;
                foreach ($keys as $key) {
                    $manifest[$key->kid] = new KeyEntry($key->kid, $key->thumbprint, $key->environment->value);
                }
            }
            $tombstones = $this->keyring->tombstones();
            $reasons = [];
            foreach ($tombstones as $kid) {
                try {
                    $reasons[$kid] = $this->keyring->tombstoneReason($kid);
                } catch (KeyringUnavailable) {
                    $thumbprint = ($keys[$kid] ?? null)->thumbprint ?? ($manifest[$kid] ?? null)?->thumbprint;
                    $this->keyring->writeTombstone($kid, $thumbprint, RevocationReason::Unreadable->value);
                }
            }
            foreach ($keys as $key) {
                if ($key->status === KeyStatus::Revoked && ! in_array($key->kid, $tombstones, true)) {
                    $this->keyring->writeTombstone($key->kid, $key->thumbprint, RevocationReason::Operator->value);
                    $tombstones[] = $key->kid;
                }
            }
            if ($rebuilt) {
                $this->keyring->writeManifest($manifest);
            }
            try {
                $this->keyring->advanceGeneration($installation->keyGeneration);
            } catch (KeyringUnavailable) {
                $this->keyring->rebuildGeneration($installation->keyGeneration);
            }
            $this->checkpoints->reached('reconcile:files');
            $this->transaction(function () use ($tombstones, $reasons): void {
                foreach ($this->keys->lockAll() as $key) {
                    if (in_array($key->kid, $tombstones, true) && ! $key->status->isTerminal()) {
                        $reason = $reasons[$key->kid] ?? RevocationReason::Unreadable->value;
                        $this->keys->revoke($key->kid, $reason);
                        $this->record(AuditEvent::KeyRevoked, $key->kid, ['reason' => $reason]);
                    }
                }
            });
            // A revocation that was interrupted between the key and its authorizations is finished here.
            foreach ($this->keys->all() as $key) {
                if ($key->status === KeyStatus::Revoked) {
                    $this->revokeAuthorizations($key->kid);
                }
            }
            $this->removeLeftovers();
            // Last, for the same reason: every private key of a revoked key is already gone.
            foreach ($this->keys->all() as $key) {
                if ($key->status === KeyStatus::Revoked) {
                    $this->selections->ofKey($key->kid);
                }
            }

            return $this->unregistered();
        });
    }

    /** The recovery transaction holds F0 X, L0 X and L1 NKU across every file and database effect. */
    public function recoverUnderFence(Installation $installation, bool $restoredKeyring): ?string
    {
        $keys = $this->keys->lockAll();
        $manifest = $this->keyring->manifest();
        $private = $this->keyring->privateKeys();
        if (! $restoredKeyring && $this->keyring->generation() < $installation->keyGeneration) {
            throw new KeyCommandRefused('the preserved keyring is behind the database; declare a new restore under the fresh-key policy');
        }
        foreach ($keys as $kid => $key) {
            $entry = $manifest[$kid] ?? null;
            if ($entry !== null && ($entry->thumbprint !== $key->thumbprint || $entry->environment !== $key->environment->value)) {
                throw new KeyCommandRefused('a restored kid disagrees with its manifest binding');
            }
            if (! $restoredKeyring && ! $key->status->isTerminal() && $entry === null) {
                throw new KeyCommandRefused('the preserved keyring is missing a binding; declare a new restore under the fresh-key policy');
            }
            $manifest[$kid] ??= new KeyEntry($kid, $key->thumbprint, $key->environment->value);
        }

        foreach (array_unique([...array_keys($manifest), ...$private]) as $kid) {
            $key = $keys[$kid] ?? null;
            $existing = $this->keyring->tombstoneReason($kid);
            $missing = $key !== null && $key->status->mayHoldPrivateKey() && ! in_array($kid, $private, true);
            if ($restoredKeyring || $key === null || $key->status === KeyStatus::Revoked || $existing !== null || $missing) {
                $reason = $existing ?? ($key === null ? 'quarantine' : 'restore_recovery');
                if ($existing === null) {
                    $this->keyring->writeTombstone($kid, ($manifest[$kid] ?? null)?->thumbprint, $reason);
                }
                if ($key !== null && ! $key->status->isTerminal()) {
                    $this->keys->revoke($kid, $reason);
                    $this->record(AuditEvent::KeyRevoked, $kid, ['reason' => $reason]);
                } elseif ($key === null && $existing === null) {
                    $this->record(AuditEvent::KeyQuarantined, $kid, ['reason' => $reason]);
                }
                if (in_array($kid, $private, true)) {
                    $this->keyring->removePrivateKey($kid);
                }
            }
        }

        $new = null;
        if ($restoredKeyring) {
            $new = KeyEntry::newKid();
            $key = $this->keyring->createPrivateKey($new);
            $manifest[$new] = new KeyEntry($new, $key->publicKey->thumbprint(), $installation->environment->value);
            $this->keys->insertPending($key->publicKey, $installation->environment);
            $this->keys->activate($new);
            $this->record(AuditEvent::KeyGenerated, $new);
            $this->record(AuditEvent::KeyActivated, $new);
        }
        $this->keyring->writeManifest($manifest);
        $this->keyring->advanceGeneration($installation->keyGeneration);
        $this->installations->advanceKeyGeneration();

        return $new;
    }

    public function verifyRecoveryUnderFence(Installation $installation, ?string $freshKid): void
    {
        if ($this->keyring->generation() < $installation->keyGeneration) {
            throw new KeyCommandRefused('the recovery keyring counter is stale');
        }
        $keys = $this->keys->all();
        $manifest = $this->keyring->manifest();
        foreach (array_unique([...array_keys($keys), ...array_keys($manifest), ...$this->keyring->privateKeys(), ...$this->keyring->tombstones()]) as $kid) {
            $key = $keys[$kid] ?? null;
            $entry = $manifest[$kid] ?? null;
            $tombstone = $this->keyring->tombstoneReason($kid);
            if ($key === null && $tombstone === null) {
                throw new KeyCommandRefused('an unknown key was not quarantined');
            }
            if ($key === null) {
                continue;
            }
            if ($entry === null || $entry->thumbprint !== $key->thumbprint || $entry->environment !== $key->environment->value
                || ($tombstone !== null && ! $key->status->isTerminal())
                || ($key->status === KeyStatus::Revoked && $tombstone === null)
                || ($freshKid !== null && ! $key->status->isTerminal() && $kid !== $freshKid)) {
                throw new KeyCommandRefused('recovery key state and manifest disagree');
            }
            if ($key->status->mayHoldPrivateKey() && $this->keyring->privateKey($kid)->publicKey->thumbprint() !== $key->thumbprint) {
                throw new KeyCommandRefused('the recovered private key does not match its recorded binding');
            }
        }
        if ($freshKid !== null && ($keys[$freshKid] ?? null)?->status !== KeyStatus::Active) {
            throw new KeyCommandRefused('the new recovery key is not active');
        }
    }

    /** Removes interrupted writes and private keys that no state may load. */
    public function cleanup(): int
    {
        return $this->keyring->fence->exclusive(fn (): int => $this->removeLeftovers());
    }

    private function promote(string $kid, bool $replacing): void
    {
        $this->keyring->fence->exclusive(function () use ($kid, $replacing): void {
            $installation = $this->installationForNewTrust();
            $entry = $this->keyring->manifest()[$kid] ?? throw new KeyCommandRefused('the manifest does not name this key');
            $this->keyring->generation();
            $this->assertNotTombstoned($kid);
            $thumbprint = $this->keyring->privateKey($kid)->publicKey->thumbprint();
            $superseded = $this->transaction(function () use ($kid, $replacing, $installation, $entry, $thumbprint): ?string {
                $keys = $this->keys->lockAll();
                $target = $keys[$kid] ?? throw new KeyCommandRefused('unknown key');
                if ($target->status !== KeyStatus::Pending) {
                    throw new KeyCommandRefused('only a pending key can be activated');
                }
                if ($target->thumbprint !== $thumbprint || $entry->thumbprint !== $thumbprint
                    || $target->environment !== $installation->environment || in_array($thumbprint, Keyring::SYNTHETIC_THUMBPRINTS, true)) {
                    throw new KeyCommandRefused('the key file, the manifest and the database do not name the same key of this environment');
                }
                $active = null;
                foreach ($keys as $key) {
                    $active = $key->status === KeyStatus::Active ? $key->kid : $active;
                }
                if (($active !== null) !== $replacing) {
                    throw new KeyCommandRefused($replacing ? 'there is no active key; activate instead' : 'there is an active key; rotate instead');
                }
                if ($active !== null) {
                    $this->keys->supersede($active);
                }
                $this->keys->activate($kid);
                $this->record($replacing ? AuditEvent::KeyRotated : AuditEvent::KeyActivated, $kid);
                $this->checkpoints->reached('promote:before-commit');

                return $active;
            });
            $this->checkpoints->reached('promote:committed');
            $this->keyring->advanceGeneration();
            $this->checkpoints->reached('promote:generation');
            if ($superseded !== null) {
                $this->keyring->removePrivateKey($superseded);
            }
        });
    }

    /** @param array<string, KeyEntry> $manifest */
    private function register(Es256PrivateKey $key, Installation $installation, array $manifest): void
    {
        $thumbprint = $key->publicKey->thumbprint();
        if (in_array($thumbprint, Keyring::SYNTHETIC_THUMBPRINTS, true)) {
            throw new KeyCommandRefused('a public test key cannot be used');
        }
        $manifest[$key->kid] = new KeyEntry($key->kid, $thumbprint, $installation->environment->value);
        $this->keyring->writeManifest($manifest);
        $this->checkpoints->reached('generate:manifest');
        $this->keyring->advanceGeneration();
        $this->checkpoints->reached('generate:generation');
        $this->transaction(function () use ($key, $installation): void {
            $this->assertRoomForOneMore();
            $this->keys->insertPending($key->publicKey, $installation->environment);
            $this->record(AuditEvent::KeyGenerated, $key->kid);
            $this->checkpoints->reached('generate:before-commit');
        });
        $this->checkpoints->reached('generate:committed');
    }

    private function removeLeftovers(): int
    {
        $removed = $this->keyring->removeTemporaryFiles();
        $keys = $this->keys->all();
        foreach ($this->keyring->privateKeys() as $kid) {
            $key = $keys[$kid] ?? null;
            // A key the database does not know stays until it is registered or quarantined.
            if ($key === null ? in_array($kid, $this->keyring->tombstones(), true) : ! $key->status->mayHoldPrivateKey()) {
                $this->keyring->removePrivateKey($kid);
                $removed++;
            }
        }

        return $removed;
    }

    /** @return list<string> */
    private function unregistered(): array
    {
        $known = array_keys($this->keys->all());
        $kids = array_unique([...array_keys($this->keyring->manifest()), ...$this->keyring->privateKeys()]);

        return array_values(array_map(
            fn (string $kid): string => "unregistered key $kid: resume its generation or quarantine it",
            array_diff($kids, $known, $this->keyring->tombstones()),
        ));
    }

    private function assertRoomForOneMore(): void
    {
        if (count(array_filter($this->keys->all(), fn (SigningKey $key): bool => $key->isPublishable())) >= self::MAX_PUBLISHABLE) {
            throw new KeyCommandRefused('the key set is full');
        }
    }

    private function isRetirable(SigningKey $key): bool
    {
        return $key->status === KeyStatus::VerifyOnly && ! $key->verificationOpen && ! $this->authorizations->keyHasIssued($key->kid);
    }

    /**
     * Plan §14.3 step 5: in batches, each one transaction, repeatable until none is left. No key changes here, so the
     * key generation does not advance and stays equal to the keyring's.
     */
    private function revokeAuthorizations(string $kid): void
    {
        while ($this->authorizations->keyHasIssued($kid)) {
            Locks::exclusive($this->database, function () use ($kid): void {
                $this->installations->lockForChange() ?? throw new KeyCommandRefused('the installation is not initialized');
                $this->authorizations->batchOfKey($kid);
            });
            $this->checkpoints->reached('revoke:authorizations');
        }
    }

    /** @param array<string, string> $details */
    private function record(AuditEvent $event, string $kid, array $details = []): void
    {
        $this->audit->record($event, ActorType::Operator, $kid, ['kid' => $kid, ...$details]);
    }

    private function assertNotTombstoned(string $kid): void
    {
        if (! KeyEntry::isKid($kid) || $this->keyring->isTombstoned($kid)) {
            throw new KeyCommandRefused('the key is revoked or unknown');
        }
    }

    private function installationForNewTrust(): Installation
    {
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::InstallationAndKeys);
        if ($refusal !== null) {
            throw new KeyCommandRefused($refusal);
        }
        $installation = $this->installations->find() ?? throw new KeyCommandRefused('the installation is not initialized');
        if ($installation->environment !== $this->operatingMode->mode()) {
            throw new KeyCommandRefused('the installation belongs to another environment');
        }

        return $installation;
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    private function transaction(Closure $work): mixed
    {
        return Locks::exclusive($this->database, function () use ($work): mixed {
            $this->installations->lockForChange() ?? throw new KeyCommandRefused('the installation is not initialized');
            $result = $work();
            $this->installations->advanceKeyGeneration();

            return $result;
        });
    }
}
