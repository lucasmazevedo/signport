<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Infrastructure\Database\DatabaseTransport;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

final readonly class InstallationStore
{
    public function __construct(private Connection $database) {}

    /** @return Installation|null null when the installation was never initialized */
    public function find(): ?Installation
    {
        return $this->select('');
    }

    /** L1, for a transaction that changes key state. */
    public function lockForChange(): ?Installation
    {
        return $this->select('FOR NO KEY UPDATE');
    }

    public function advanceKeyGeneration(): void
    {
        $this->database->update('UPDATE installation SET key_generation = key_generation + 1');
    }

    public function insert(string $instanceId, IdentityConfiguration $identity): void
    {
        $this->database->insert(
            'INSERT INTO installation (instance_id, issuer_origin, display_name, source_code_url, environment, service_state) VALUES (?, ?, ?, ?, ?, ?)',
            [$instanceId, $identity->issuerOrigin, $identity->displayName, $identity->sourceCodeUrl, $identity->environment->value, ServiceState::Serving->value],
        );
    }

    private function select(string $lock): ?Installation
    {
        $refusal = DatabaseTransport::refusalReason($this->database->getConfig('host'), $this->database->getConfig('sslmode'));
        if ($refusal !== null) {
            throw new IdentityUnavailable($refusal);
        }
        $found = $this->database->selectOne(
            'SELECT instance_id, issuer_origin, display_name, source_code_url, environment, service_state, restore_epoch, recovery_id, key_generation, integrity_generation FROM installation '.$lock,
        );
        if ($found === null) {
            return null;
        }
        $row = Row::of($found);

        return new Installation(
            $row->string('instance_id'),
            $row->string('issuer_origin'),
            $row->string('display_name'),
            $row->string('source_code_url'),
            Mode::from($row->string('environment')),
            ServiceState::from($row->string('service_state')),
            $row->int('restore_epoch'),
            $row->nullableString('recovery_id'),
            $row->int('key_generation'),
            $row->int('integrity_generation'),
        );
    }
}
