<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\DomainRefused;
use App\Domain\Signatures\SelectionInvalidation;
use App\Domain\Signatures\SelectionInvalidationReason;

final class InvalidateSelection extends OperatorCommand
{
    protected $signature = 'signport:selection:invalidate {request} {--jti= : only if this is still the live selection} {--reason=operator : wrong_certificate, security, restore or operator} {--force : do not ask}';

    protected $description = 'Withdraw the pending or accepted certificate selection of a signing request';

    protected function perform(): int
    {
        $request = (string) $this->argument('request');
        $name = $this->option('reason');
        $reason = is_string($name) ? SelectionInvalidationReason::tryFrom($name) : null;
        if ($reason === null || $reason->isSystem()) {
            $this->error('unknown reason');

            return self::FAILURE;
        }
        $jti = $this->option('jti');
        if (! $this->confirmed("Withdraw the selection of $request?", $this->option('force'))) {
            $this->error('not confirmed');

            return self::FAILURE;
        }
        try {
            $this->line('selections invalidated: '.app(SelectionInvalidation::class)->invalidate($request, $reason, is_string($jti) ? $jti : null));
        } catch (DomainRefused $refused) {
            $this->error($refused->getMessage());

            return self::FAILURE;
        }

        return self::SUCCESS;
    }
}
