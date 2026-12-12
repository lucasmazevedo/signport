<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use Illuminate\Console\Command;

final class DestroySecret extends Command
{
    protected $signature = 'signport:secrets:destroy {kind : sealing or hmac} {id : a superseded key that nothing still needs}';

    protected $description = 'Destroy a superseded sealing key or HMAC secret';

    public function handle(SecretAdministration $secrets): int
    {
        $kind = SecretKind::tryFrom((string) $this->argument('kind'));
        $id = (string) $this->argument('id');
        if ($kind === null || preg_match('/\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/', $id) !== 1) {
            $this->error('give the kind (sealing or hmac) and the key id');

            return self::FAILURE;
        }
        $secrets->destroy($kind, $id);

        return self::SUCCESS;
    }
}
