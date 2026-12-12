<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Consent\Consents;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** An attempt that may be issued for, and the scripted Engine answer that repeats its stored preparation. */
final class Issuance
{
    /** A bound preparation with every immutable field, awaiting consent. */
    public static function prepared(Domain $domain, string $preparationEnds = '10 minutes', string $attemptEnds = '15 minutes', ?string $request = null): string
    {
        $attempt = $domain->attempt($request, ['expires_at' => Domain::in($attemptEnds), 'origin' => Hub::ORIGIN]);
        $domain->reserve($attempt);
        $preparation = (string) Str::uuid7();
        DB::update(
            "UPDATE engine_preparations SET request_state = 'bound', preparation_id = ?, byte_range_digest_b64 = ?, "
            .'signed_attributes_digest_b64 = ?, certificate_sha256 = ?, engine_created_at = date_trunc(\'second\', clock_timestamp()), '
            ."expires_at = date_trunc('second', clock_timestamp() + ?::interval) WHERE attempt_id = ?",
            [$preparation, base64_encode(hash('sha256', 'a', true)), base64_encode(hash('sha256', 'b', true)), str_repeat('c', 64),
                $preparationEnds, $attempt],
        );
        DB::update("UPDATE signing_attempts SET status = 'awaiting_consent', state_version = 1, certificate_sha256 = ?, certificate_label = ? WHERE id = ?",
            [str_repeat('c', 64), 'RSA 2048 certificate issued by Synthetic CA', $attempt]);
        self::answer($attempt);

        return $attempt;
    }

    public static function consented(Domain $domain, string $preparationEnds = '10 minutes', string $attemptEnds = '15 minutes', ?string $request = null): string
    {
        $attempt = self::prepared($domain, $preparationEnds, $attemptEnds, $request);
        $consents = app(Consents::class);
        $consents->record($domain->actor(), $attempt, $consents->preview($domain->actor(), $attempt)->sha256);

        return $attempt;
    }

    /**
     * The next reads of this preparation.
     *
     * @param  array<string, mixed>  $override
     */
    public static function answer(string $attempt, array $override = [], int $status = 200): void
    {
        $utc = "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
        $row = DB::selectOne(
            'SELECT preparation_id, document_version_id, document_sha256, byte_range_digest_b64, signed_attributes_digest_b64, '
            .'digest_algorithm, signature_algorithm, certificate_sha256, policy, '.sprintf($utc, 'engine_created_at').' AS created, '
            .sprintf($utc, 'expires_at').' AS expires FROM engine_preparations WHERE attempt_id = ?',
            [$attempt],
        );
        $body = $status === 200 ? (string) json_encode([...[
            'preparation_id' => $row->preparation_id, 'status' => 'prepared', 'document_version_id' => $row->document_version_id,
            'document_sha256' => $row->document_sha256, 'byte_range_digest_b64' => $row->byte_range_digest_b64,
            'signed_attributes_digest_b64' => $row->signed_attributes_digest_b64, 'digest_algorithm' => $row->digest_algorithm,
            'signature_algorithm' => $row->signature_algorithm, 'certificate_sha256' => $row->certificate_sha256, 'policy' => $row->policy,
            'created_at' => $row->created, 'expires_at' => $row->expires,
        ], ...$override]) : Dispatch::error('SERVICE_UNAVAILABLE', true);
        TransportFixture::get()->script('GET', "/v1/pdf/preparations/{$row->preparation_id}",
            array_fill(0, 12, ['status' => $status, 'body' => $body]));
    }
}
