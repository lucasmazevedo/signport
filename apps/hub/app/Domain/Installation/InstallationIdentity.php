<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Installation;

use Closure;
use Illuminate\Database\QueryException;

/** The identity in effect: the configuration and the installation row, only while they agree. */
final readonly class InstallationIdentity
{
    /** @param Closure(): IdentityConfiguration $configuration */
    public function __construct(private Closure $configuration, private InstallationStore $store) {}

    public function configured(): IdentityConfiguration
    {
        return ($this->configuration)();
    }

    public function current(): Installation
    {
        $configured = $this->configured();
        try {
            $installation = $this->store->find();
        } catch (QueryException) {
            throw new IdentityUnavailable('the installation cannot be read');
        }
        if ($installation === null) {
            throw new IdentityUnavailable('the installation is not initialized');
        }
        $differences = array_keys(array_filter([
            'issuer origin' => $configured->issuerOrigin !== $installation->issuerOrigin,
            'display name' => $configured->displayName !== $installation->displayName,
            'source code URL' => $configured->sourceCodeUrl !== $installation->sourceCodeUrl,
            'environment' => $configured->environment !== $installation->environment,
        ]));
        if ($differences !== []) {
            throw new IdentityUnavailable('configuration and database disagree on: '.implode(', ', $differences));
        }

        return $installation;
    }
}
