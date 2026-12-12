<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Tenancy\AuthoritySuspension;
use Illuminate\Console\Command;

final class SuspendAuthority extends Command
{
    protected $signature = 'signport:authority:suspend {kind : user, tenant or membership} {id}';

    protected $description = 'Suspend a user or tenant, or revoke a membership, and revoke its issued authorizations';

    public function handle(AuthoritySuspension $authority): int
    {
        $id = (string) $this->argument('id');
        if (preg_match('/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/', $id) !== 1) {
            $this->error('give the identifier');

            return self::FAILURE;
        }
        $this->line('attempts revoked: '.$authority->suspend((string) $this->argument('kind'), $id));

        return self::SUCCESS;
    }
}
