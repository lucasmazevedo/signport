<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

/**
 * The one place that turns stored facts into the public status of a signing request. Nothing about the Engine, an
 * authorization or an incident reaches it beyond the step the attempt is at and, once a result was received, the step
 * of its finalization. `signed` is reported only for a closed request, which the database allows only after a published
 * artifact. A failed attempt leaves the request open for another one, so `failed` and `validation_indeterminate` name
 * the outcome of the latest attempt until a new one starts.
 */
final class RequestStatus
{
    /** The codes of an attempt that failed because the Engine could not confirm the signature. */
    private const array UNCONFIRMED = ['validation_indeterminate'];

    public static function of(string $request, bool $expired, ?string $activeAttempt, ?string $finalization = null, ?string $lastFailure = null): string
    {
        return match (true) {
            $request === 'cancelled' => 'cancelled',
            $request === 'expired' => 'expired',
            $request === 'closed' => 'signed',
            $request === 'awaiting_signer' => $expired ? 'expired' : 'awaiting_signer',
            $activeAttempt === 'preparing' => 'preparing',
            $activeAttempt === 'awaiting_consent' => 'awaiting_consent',
            $activeAttempt === 'awaiting_signature' => 'awaiting_signature',
            $activeAttempt === 'signing' && $finalization === 'validating' => 'validating',
            $activeAttempt === 'signing', $activeAttempt === 'reconciliation_required' => 'finalizing',
            $expired => 'expired',
            $lastFailure !== null && in_array($lastFailure, self::UNCONFIRMED, true) => 'validation_indeterminate',
            $lastFailure !== null => 'failed',
            default => 'awaiting_certificate',
        };
    }
}
