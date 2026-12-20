<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\DomainRefused;
use App\Domain\Installation\Deployment;
use App\Domain\Installation\InstallationStore;
use App\Domain\Installation\Keys\KeyCommandRefused;

/** For an installation initialized before the deployment was recorded. The operator names it; nothing is inferred. */
final class RecordDeployment extends OperatorCommand
{
    protected $signature = 'signport:installation:record-deployment {deployment : self_hosted or cloud; must equal SIGNPORT_DEPLOYMENT}';

    protected $description = 'Record the deployment of an existing installation (once)';

    protected function perform(): int
    {
        $deployment = app(Deployment::class);
        if (app(InstallationStore::class)->find() === null) {
            throw new KeyCommandRefused('the installation is not initialized');
        }
        try {
            if ($this->argument('deployment') !== $deployment->configured()) {
                throw new KeyCommandRefused('the argument differs from SIGNPORT_DEPLOYMENT');
            }
            $this->info('deployment '.$deployment->record());
        } catch (DomainRefused $refused) {
            throw new KeyCommandRefused($refused->getMessage());
        }

        return self::SUCCESS;
    }
}
