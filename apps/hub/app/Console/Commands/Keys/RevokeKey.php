<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands\Keys;

use App\Console\Commands\OperatorCommand;
use App\Domain\Installation\Keys\KeyAdministration;
use App\Domain\Installation\Keys\RevocationReason;

final class RevokeKey extends OperatorCommand
{
    protected $signature = 'signport:keys:revoke {kid} {--reason=operator : operator or compromise} {--force : do not ask}';

    protected $description = 'Revoke a signing key, permanently';

    protected function perform(): int
    {
        $kid = $this->argument('kid');
        $name = $this->option('reason');
        $reason = is_string($name) ? RevocationReason::tryFrom($name) : null;
        if ($reason !== RevocationReason::Operator && $reason !== RevocationReason::Compromise) {
            $this->error('unknown reason');

            return self::INVALID;
        }
        if (! $this->confirmed("Revoke $kid permanently?", $this->option('force'))) {
            $this->error('not confirmed');

            return self::FAILURE;
        }
        app(KeyAdministration::class)->revoke($kid, $reason);
        $this->info('revoked '.$kid);

        return self::SUCCESS;
    }
}
