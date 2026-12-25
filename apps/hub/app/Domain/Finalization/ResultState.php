<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

/**
 * The one place that turns stored facts into what a person is told about a signing request. The codes are the user's
 * vocabulary, not the state machine's: the pages translate them and never show an attempt or finalization status.
 * `signed` is reported only for a closed request, which the database allows only after a published artifact.
 */
final class ResultState
{
    public const array ALL = ['awaiting_signature', 'received', 'processing', 'validating', 'signed', 'invalid', 'not_confirmed', 'reconciliation', 'cancelled', 'expired'];

    /** Failure codes of an attempt that mean the signature itself was refused or found invalid. */
    private const array INVALID = ['completion_refused', 'validation_invalid', 'holder_mismatch'];

    public static function of(string $request, bool $lapsed, ?string $attempt, ?string $attemptFailure, ?string $finalization): string
    {
        return match (true) {
            $request === 'cancelled' => 'cancelled',
            $request === 'expired' => 'expired',
            $request === 'closed' => 'signed',
            $attempt === 'reconciliation_required' => 'reconciliation',
            $attempt === 'signing' && $finalization === 'validating' => 'validating',
            $attempt === 'signing' && $finalization === 'completed' => 'processing',
            $attempt === 'signing' && $finalization === 'admitted' => 'received',
            // A finalization that stopped while its attempt still says signing: never an invitation to sign again.
            $attempt === 'signing' && in_array($finalization, ['failed', 'held'], true) => 'reconciliation',
            $attempt === 'signing', $attempt === 'preparing', $attempt === 'awaiting_consent', $attempt === 'awaiting_signature' => 'awaiting_signature',
            $lapsed => 'expired',
            $attempt === 'failed' && $attemptFailure === 'validation_indeterminate' => 'not_confirmed',
            $attempt === 'failed' && in_array($attemptFailure, self::INVALID, true) => 'invalid',
            default => 'awaiting_signature',
        };
    }

    /** A state that moves by itself: the page may ask again, read-only, until it stops. */
    public static function moving(string $state): bool
    {
        return in_array($state, ['received', 'processing', 'validating', 'reconciliation'], true);
    }
}
