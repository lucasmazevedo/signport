<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Domain\Installation\Keys\KeyStatus;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\Keys\SigningKeyStore;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;

/** Startup checks (plan §14.2, §14.4). Informational: every decision repeats the checks it depends on. */
final readonly class InstallationReadiness
{
    public function __construct(
        private ServiceGate $gate,
        private InstallationStore $installations,
        private Keyring $keyring,
        private SigningKeyring $signingKeys,
        private SigningKeyStore $keys,
    ) {}

    /** @return list<string> empty when ready */
    public function problems(): array
    {
        $refusal = $this->gate->refusalReason();
        if ($refusal !== null) {
            return [$refusal];
        }
        try {
            return $this->signingKeys->decide(function (): array {
                $this->signingKeys->signingKey();

                return $this->disagreements();
            });
        } catch (KeyringUnavailable $problem) {
            return [$problem->getMessage()];
        }
    }

    /** @return list<string> */
    private function disagreements(): array
    {
        $keys = $this->keys->all();
        $manifest = $this->keyring->manifest();
        $tombstones = $this->keyring->tombstones();
        $problems = [];
        if ($this->keyring->generation() < ($this->installations->find()->keyGeneration ?? PHP_INT_MAX)) {
            $problems[] = 'the keyring generation is behind the database';
        }
        foreach ($tombstones as $kid) {
            if (isset($keys[$kid]) && ! $keys[$kid]->status->isTerminal()) {
                $problems[] = "key $kid is revoked in the keyring but not in the database";
            }
        }
        foreach ($keys as $kid => $key) {
            if ($key->status === KeyStatus::Revoked && ! in_array($kid, $tombstones, true)) {
                $problems[] = "key $kid is revoked in the database but has no tombstone";
            }
            // A key that can never be trusted again may have left the manifest with an old keyring (plan §14.6).
            $entry = $manifest[$kid] ?? null;
            if ($entry === null ? ! $key->status->isTerminal() : $entry->thumbprint !== $key->thumbprint) {
                $problems[] = "key $kid is missing from the keyring manifest: the keyring may be an old copy";
            }
            if (! $key->status->mayHoldPrivateKey() && in_array($kid, $this->keyring->privateKeys(), true)) {
                $problems[] = "key $kid has a leftover private key file";
            }
        }
        foreach (array_diff([...array_keys($manifest), ...$this->keyring->privateKeys()], array_keys($keys), $tombstones) as $kid) {
            $problems[] = "key $kid is not registered in the database";
        }

        return array_values(array_unique($problems));
    }
}
