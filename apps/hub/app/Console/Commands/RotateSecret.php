<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use Illuminate\Console\Command;

final class RotateSecret extends Command
{
    protected $signature = 'signport:secrets:rotate {kind : sealing or hmac}';

    protected $description = 'Create (the first time) or rotate the response sealing key or the idempotency HMAC secret';

    public function handle(SecretAdministration $secrets): int
    {
        $kind = SecretKind::tryFrom((string) $this->argument('kind'));
        if ($kind === null) {
            $this->error('kind is sealing or hmac');

            return self::FAILURE;
        }
        $this->line($secrets->rotate($kind));

        return self::SUCCESS;
    }
}
