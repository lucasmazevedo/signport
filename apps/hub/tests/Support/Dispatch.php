<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Engine\EngineDispatcher;
use App\Domain\Engine\EngineTiming;
use App\Domain\Engine\StartAttempt;
use App\Infrastructure\Files\Checkpoints;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Scenario helpers of the A4b dispatch tests: configuration, scripted answers that echo the stored request, and ageing. */
final class Dispatch
{
    public const string TOKEN = 'synthetic-token-0123456789abcdefghijklmnop';

    /** A synthetic DER SEQUENCE: the Hub only checks the envelope, the scripted Engine only echoes the hash. */
    public static function certificate(): string
    {
        return base64_encode("\x30\x03\x02\x01\x01");
    }

    public static function point(string $url, string $token = self::TOKEN, int $lifetime = 600, int $deadline = 120): void
    {
        config()->set('signport.engine.base_url', $url);
        config()->set('signport.engine.service_token', $token);
        app()->instance(EngineTiming::class, new EngineTiming($lifetime, $deadline, 86400));
    }

    public static function dispatcher(?Closure $sleep = null, ?Closure $nanoseconds = null, ?Checkpoints $checkpoints = null): EngineDispatcher
    {
        return app()->make(EngineDispatcher::class, array_filter(['sleep' => $sleep, 'nanoseconds' => $nanoseconds, 'checkpoints' => $checkpoints], static fn ($v) => $v !== null) + ['sleep' => null, 'nanoseconds' => null]);
    }

    public static function inspectAnswer(?string $sha = null, string $der = "\x30\x03\x02\x01\x01"): string
    {
        return (string) json_encode(['certificate_sha256' => $sha ?? hash('sha256', $der), 'subject' => 'S', 'issuer' => 'I', 'serial_number_hex' => '01',
            'not_before' => '2029-01-01T00:00:00Z', 'not_after' => '2031-01-01T00:00:00Z', 'key' => ['algorithm' => 'RSA', 'size_bits' => 2048],
            'key_usage' => ['digitalSignature']]);
    }

    /** Starts an attempt (Tx1) against a fixture that describes the synthetic certificate. @return array{string, string} attempt, request */
    public static function start(Domain $domain, TransportFixture $fixture, ?string $request = null): array
    {
        $fixture->script('POST', '/v1/certificates/inspect', [['status' => 200, 'body' => self::inspectAnswer()]]);
        $request ??= $domain->request();
        $attempt = app(StartAttempt::class)->start($domain->actor(), $request, self::certificate(), [self::certificate()], Hub::ORIGIN);

        return [$attempt, $request];
    }

    /** What the Engine answers to the stored request: a prepared preparation that repeats it. @param array<string, mixed> $override */
    public static function created(string $attempt, string $preparationId, array $override = []): string
    {
        $row = DB::selectOne(
            'SELECT p.document_version_id, p.document_sha256, p.digest_algorithm, p.signature_algorithm, p.policy, a.certificate_sha256, '
            ."to_char(p.requested_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires, "
            ."to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created "
            .'FROM engine_preparations p JOIN signing_attempts a ON a.id = p.attempt_id WHERE p.attempt_id = ?',
            [$attempt],
        );

        return (string) json_encode([...[
            'preparation_id' => $preparationId, 'status' => 'prepared', 'document_version_id' => $row->document_version_id,
            'document_sha256' => $row->document_sha256, 'byte_range_digest_b64' => base64_encode(hash('sha256', 'a', true)),
            'signed_attributes_digest_b64' => base64_encode(hash('sha256', 'b', true)), 'digest_algorithm' => $row->digest_algorithm,
            'signature_algorithm' => $row->signature_algorithm, 'certificate_sha256' => $row->certificate_sha256, 'policy' => $row->policy,
            'created_at' => $row->created, 'expires_at' => $row->expires,
        ], ...$override]);
    }

    public static function error(string $code, bool $retryable = false): string
    {
        return (string) json_encode(['code' => $code, 'message' => 'synthetic', 'correlation_id' => '{{correlation_id}}', 'retryable' => $retryable]);
    }

    public static function newId(): string
    {
        return (string) Str::uuid7();
    }

    /** A claim whose deadline has passed, as after a long pause (the immutability trigger is lifted for this fixture only). */
    public static function age(string $dispatchId): void
    {
        DB::unprepared('ALTER TABLE engine_dispatches DISABLE TRIGGER USER');
        DB::update("UPDATE engine_dispatches SET claimed_at = clock_timestamp() - interval '2 hours', deadline_at = clock_timestamp() - interval '1 hour' WHERE id = ?", [$dispatchId]);
        DB::unprepared('ALTER TABLE engine_dispatches ENABLE TRIGGER USER');
    }

    /** @return list<string> "seq operation outcome", in order */
    public static function dispatches(string $attempt): array
    {
        return array_map(fn (object $row): string => "$row->seq $row->operation $row->outcome",
            DB::select('SELECT seq, operation, outcome FROM engine_dispatches WHERE attempt_id = ? ORDER BY seq', [$attempt]));
    }

    public static function requestState(string $attempt): string
    {
        return (string) DB::selectOne('SELECT request_state FROM engine_preparations WHERE attempt_id = ?', [$attempt])->request_state;
    }

    public static function attemptStatus(string $attempt): string
    {
        return (string) DB::selectOne('SELECT status FROM signing_attempts WHERE id = ?', [$attempt])->status;
    }

    /** @param list<array<string, mixed>> $responses the answers to the next creates */
    public static function script(array $responses): void
    {
        TransportFixture::get()->script('POST', '/v1/pdf/preparations', $responses);
    }

    /** @return list<array<string, mixed>> the POST /v1/pdf/preparations requests the fixture saw */
    public static function creates(TransportFixture $fixture): array
    {
        return array_values(array_filter($fixture->log(), fn (array $r): bool => $r['method'] === 'POST' && $r['path'] === '/v1/pdf/preparations'));
    }
}
