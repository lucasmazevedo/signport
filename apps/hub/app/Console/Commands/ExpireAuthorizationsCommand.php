<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\LocalAuthorization\ExpireAuthorizations;
use Illuminate\Console\Command;

final class ExpireAuthorizationsCommand extends Command
{
    protected $signature = 'signport:authorizations:expire';

    protected $description = 'Materialize expired authorizations and delete their sealed responses (run every minute)';

    public function handle(ExpireAuthorizations $expiry): int
    {
        $this->line('expired: '.$expiry->run());

        return self::SUCCESS;
    }
}
