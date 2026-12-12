<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * Materializes expiry and with it removes the sealed responses of expired authorizations (plan §9.2, §15.1). One
 * attempt per transaction. No decision depends on it having run.
 */
final readonly class ExpireAuthorizations
{
    private const int BATCH = 500;

    public function __construct(private Connection $database, private AuthorizationRevocation $authorizations) {}

    /** @return int how many authorizations expired */
    public function run(): int
    {
        $due = $this->database->select(
            "SELECT DISTINCT tenant_id, attempt_id FROM local_authorizations WHERE status = 'issued' AND expires_at <= clock_timestamp() LIMIT ".self::BATCH,
        );
        $expired = 0;
        foreach ($due as $found) {
            $row = Row::of($found);
            $expired += Locks::decision($this->database, function () use ($row): int {
                $scope = [$row->string('tenant_id'), $row->string('attempt_id')];
                $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', $scope);

                return $this->authorizations->expire(...$scope);
            });
        }

        // Records past their 24 hours: deleting them also lets a superseded HMAC secret be destroyed.
        $this->database->delete('DELETE FROM idempotency_records WHERE expires_at <= clock_timestamp()');

        return $expired;
    }
}
