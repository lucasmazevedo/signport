<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;

/**
 * What an operator compares out of band before a native host trusts this installation (plan P2 §11.2). Read only:
 * public identity and, for exactly the keys the JWKS publishes, their state and RFC 7638 thumbprint.
 */
final class ShowInstallation extends OperatorCommand
{
    protected $signature = 'signport:installation:show';

    protected $description = 'Show the public identity and the thumbprints of the published authorization keys';

    protected function perform(): int
    {
        $installation = app(InstallationIdentity::class)->current();
        // Read before anything is printed, so that a refusal prints no partial identity.
        $keys = app(SigningKeyring::class)->publishedKeys();

        $this->line('instance_id '.$installation->instanceId);
        $this->line('issuer '.$installation->issuerOrigin);
        $this->line('name '.$installation->displayName);
        foreach ($keys as [$status, $key]) {
            $this->line("key {$key->kid} {$status->value} {$key->thumbprint()}");
        }

        return self::SUCCESS;
    }
}
