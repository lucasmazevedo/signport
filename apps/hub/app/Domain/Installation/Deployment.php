<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * What the installation serves as (architecture §8.2): SIGNPORT_DEPLOYMENT, `self_hosted` or `cloud`, with no default.
 * It is recorded once, by `signport:installation:init` or, for an installation that predates it, by
 * `signport:installation:record-deployment`. Nothing else writes it: no request, tenant or database setting chooses it.
 */
final readonly class Deployment
{
    private const array KNOWN = ['self_hosted', 'cloud'];

    public function __construct(private Connection $database) {}

    /** @throws DomainRefused unavailable when missing or unknown */
    public function configured(): string
    {
        $value = config('signport.deployment');

        return is_string($value) && in_array($value, self::KNOWN, true)
            ? $value : throw DomainRefused::unavailable('SIGNPORT_DEPLOYMENT must be self_hosted or cloud');
    }

    public function recorded(): ?string
    {
        $row = $this->database->selectOne('SELECT deployment FROM deployment_record');

        return $row === null ? null : Row::of($row)->string('deployment');
    }

    /** The deployment to serve as. @throws DomainRefused unavailable unless configured, recorded and equal */
    public function serving(): string
    {
        $configured = $this->configured();

        return match ($this->recorded()) {
            $configured => $configured,
            null => throw DomainRefused::unavailable('the deployment is not recorded'),
            default => throw DomainRefused::unavailable('the deployment differs from the recorded one'),
        };
    }

    /** Records the configured value, once. The same value again changes nothing. @throws DomainRefused unavailable */
    public function record(): string
    {
        $this->database->insert('INSERT INTO deployment_record (deployment) VALUES (?) ON CONFLICT (singleton) DO NOTHING', [$this->configured()]);

        return $this->serving();
    }
}
