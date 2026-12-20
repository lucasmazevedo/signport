<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

/**
 * The one place that turns stored facts into the public status of a signing request. Nothing about the Engine, an
 * authorization or an incident reaches it beyond the step the attempt is at. `signed` and `failed` arrive with the
 * signature results (MVP-4 and MVP-5): until then no stored state is ever reported as signed.
 */
final class RequestStatus
{
    public static function of(string $request, bool $expired, ?string $activeAttempt): string
    {
        return match (true) {
            $request === 'cancelled' => 'cancelled',
            $request === 'awaiting_signer' => $expired ? 'expired' : 'awaiting_signer',
            $request === 'closed' => 'validation_indeterminate',
            $activeAttempt === 'preparing' => 'preparing',
            $activeAttempt === 'awaiting_consent' => 'awaiting_consent',
            $activeAttempt === 'awaiting_signature' => 'awaiting_signature',
            $activeAttempt === 'signing', $activeAttempt === 'reconciliation_required' => 'finalizing',
            $expired => 'expired',
            default => 'awaiting_certificate',
        };
    }
}
