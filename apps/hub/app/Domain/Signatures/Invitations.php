<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;

/**
 * The single-use link of an invitation, the one place it is made: for the public API's answer and for the App's e-mail.
 * The raw token exists only in what is returned; the database keeps its SHA-256, and one link is usable at a time.
 */
final readonly class Invitations
{
    public function __construct(private Connection $database) {}

    /**
     * Ends the usable link and makes a new one, inside the caller's transaction, which holds the request row.
     *
     * @return array{signing_url: string, issued_at: string}
     */
    public function replace(string $tenantId, string $requestId): array
    {
        $this->database->update(
            'UPDATE signing_invitations SET revoked_at = clock_timestamp() WHERE tenant_id = ? AND request_id = ? AND revoked_at IS NULL AND claimed_at IS NULL',
            [$tenantId, $requestId],
        );
        $issuer = config('signport.issuer_origin');
        if (! is_string($issuer) || $issuer === '') {
            throw DomainRefused::unavailable('the issuer origin is not set');
        }
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $row = Row::of($this->database->selectOne(
            "INSERT INTO signing_invitations (tenant_id, request_id, token_sha256) VALUES (?, ?, decode(?, 'hex'))
             RETURNING to_char(issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS issued_at",
            [$tenantId, $requestId, hash('sha256', $token)],
        ));

        return ['signing_url' => rtrim($issuer, '/')."/sign/$requestId#t=$token", 'issued_at' => $row->string('issued_at')];
    }
}
