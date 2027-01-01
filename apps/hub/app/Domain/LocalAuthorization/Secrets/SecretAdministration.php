<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization\Secrets;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Capability;
use App\Domain\Installation\OperatingMode;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Infrastructure\Cryptography\Keyring\Keyring;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

/**
 * Rotation, destruction and the compromise procedure of the sealing and idempotency HMAC keyrings (plan §15.1).
 * Each holds F0 exclusively across its file and database effects, so no decision overlaps any part of it.
 */
final readonly class SecretAdministration
{
    public function __construct(
        private Keyring $keyring,
        private Connection $database,
        private SecretStore $secrets,
        private OperatingMode $operatingMode,
        private AuthorizationRevocation $authorizations,
        private AuditRecorder $audit,
    ) {}

    /**
     * A new active key; the previous one only reads from now on. The first call provisions the keyring. The file is
     * durable before the row: a crash in between leaves an unused file.
     *
     * @return string the new key id
     */
    public function rotate(SecretKind $kind): string
    {
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::InstallationAndKeys);
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }

        return $this->exclusive(function () use ($kind): string {
            $id = (string) Str::uuid7();
            $this->secrets->create($kind, $id);
            $this->transaction(function () use ($kind, $id): void {
                $this->install($kind, $id);
                $this->audit->record(AuditEvent::SecretRotated, ActorType::Operator, $id, ['kind' => $kind->value]);
            });

            return $id;
        });
    }

    /** Only a superseded key that nothing still needs: a sealed response, or a live idempotency record. */
    public function destroy(SecretKind $kind, string $id): void
    {
        $this->exclusive(function () use ($kind, $id): void {
            $this->transaction(function () use ($kind, $id): void {
                $row = $this->database->selectOne("SELECT status FROM {$kind->table()} WHERE id = ? FOR NO KEY UPDATE", [$id])
                    ?? throw DomainRefused::notFound();
                $status = Row::of($row)->string('status');
                if ($status === 'destroyed') {
                    return;
                }
                $referenced = $this->database->selectOne($kind === SecretKind::Sealing
                    ? 'SELECT 1 FROM local_authorizations WHERE sealed_response_key_id = ? AND sealed_response IS NOT NULL LIMIT 1'
                    : 'SELECT 1 FROM idempotency_records WHERE hmac_key_id = ? AND expires_at > clock_timestamp() LIMIT 1', [$id]);
                if ($status !== $kind->superseded() || $referenced !== null) {
                    throw DomainRefused::conflict('the key is active or still needed');
                }
                $this->database->update("UPDATE {$kind->table()} SET status = 'destroyed' WHERE id = ?", [$id]);
                $this->audit->record(AuditEvent::SecretDestroyed, ActorType::Operator, $id, ['kind' => $kind->value]);
            });
            $this->secrets->remove($kind, $id);
        });
    }

    /**
     * Compromise, not rotation: every idempotency record and sealed response is purged, every secret of both
     * keyrings is destroyed and new ones are created. A retry afterwards is a new request; nothing is replayed.
     */
    public function compromise(): void
    {
        $this->exclusive(function (): void {
            $created = [];
            foreach (SecretKind::cases() as $kind) {
                $created[$kind->value] = (string) Str::uuid7();
                $this->secrets->create($kind, $created[$kind->value]);
            }
            $destroyed = [];
            $this->transaction(function () use ($created, &$destroyed): void {
                $this->database->delete('DELETE FROM idempotency_records');
                $purged = $this->authorizations->purgeSealedResponses();
                foreach (SecretKind::cases() as $kind) {
                    $rows = $this->database->select("UPDATE {$kind->table()} SET status = 'destroyed' WHERE status <> 'destroyed' RETURNING id");
                    foreach ($rows as $row) {
                        $destroyed[] = [$kind, Row::of($row)->string('id')];
                    }
                    $this->install($kind, $created[$kind->value]);
                }
                $this->audit->record(AuditEvent::SecretCompromisePurged, ActorType::Operator, null, ['count' => $purged]);
            });
            foreach ($destroyed as [$kind, $id]) {
                $this->secrets->remove($kind, $id);
            }
        });
    }

    private function install(SecretKind $kind, string $id): void
    {
        $this->database->update("UPDATE {$kind->table()} SET status = ? WHERE status = 'active'", [$kind->superseded()]);
        $this->database->insert("INSERT INTO {$kind->table()} (id, status) VALUES (?, 'active')", [$id]);
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    private function exclusive(Closure $work): mixed
    {
        return $this->keyring->fence->exclusive($work);
    }

    /** L0 exclusive, then L1. @param Closure(): void $work */
    private function transaction(Closure $work): void
    {
        Locks::exclusive($this->database, function () use ($work): void {
            $this->database->selectOne('SELECT 1 FROM installation FOR NO KEY UPDATE');
            $work();
        });
    }
}
