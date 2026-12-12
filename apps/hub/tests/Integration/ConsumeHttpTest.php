<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use Illuminate\Support\Facades\DB;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\TransportFixture;

/**
 * The consume route over real HTTP (plan §22 AC-08, AC-12): independent server processes, each with its own PostgreSQL
 * connection, no rate limiter. HUB-13's 200 runs stay at service level (ConsumeHub13Test); this proves the HTTP
 * answer under the same barrier, and the canonical 503 on a deadlock and on a lock timeout.
 */
const HTTP_CONTENDERS = 32;

const HTTP_ROUNDS = 10;

const HTTP_BARRIER = 0x48545450;

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('consume-http');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
    $this->servers = [];
});

afterEach(function (): void {
    foreach ($this->servers as [$server]) {
        $server->kill();
    }
    $this->hub->destroy();
});

/** A listening `php -S` process of its own. @return string its base URL */
function server(): string
{
    $socket = stream_socket_server('tcp://127.0.0.1:0');
    $address = (string) stream_socket_get_name($socket, false);
    fclose($socket);
    $server = test()->hub->child(['PGAPPNAME' => 'http-consumer', 'CACHE_STORE' => 'array'], '-S', $address,
        base_path('tests/Support/consume-server.php'));
    test()->servers = [...test()->servers, [$server, "http://$address"]];
    for ($i = 0; ($probe = @stream_socket_client("tcp://$address", $code, $message, 1)) === false; $i++) {
        if ($i > 500 || ! $server->isRunning()) {
            throw new RuntimeException('the server did not start: '.$server->output());
        }
        usleep(10_000);
    }
    fclose($probe);

    return "http://$address";
}

/** @param list<string> $headers */
function consumption(string $url, Consumption $issued, array $headers = []): CurlHandle
{
    $handle = curl_init("$url/api/v1/local/authorizations/consume");
    curl_setopt_array($handle, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20,
        CURLOPT_POSTFIELDS => (string) json_encode($issued->body()),
        CURLOPT_HTTPHEADER => ['Host: '.parse_url(Hub::ORIGIN, PHP_URL_HOST), 'Content-Type: application/json', 'Connection: close', ...$headers]]);

    return $handle;
}

/** Drives the requests until $done, or until all have answered. */
function pump(CurlMultiHandle $multi, ?Closure $done = null): void
{
    $deadline = hrtime(true) + 30_000_000_000;
    do {
        curl_multi_exec($multi, $running);
        if ($done !== null && $done()) {
            return;
        }
        if (hrtime(true) > $deadline) {
            throw new RuntimeException('the requests did not get there in time');
        }
        curl_multi_select($multi, 0.002);
    } while ($running > 0 || $done !== null);
}

/** @return array{status: int, body: array<string, mixed>, seconds: float} */
function answer(CurlHandle $handle): array
{
    return ['status' => curl_getinfo($handle, CURLINFO_RESPONSE_CODE),
        'body' => json_decode((string) curl_multi_getcontent($handle), true) ?? [],
        'seconds' => curl_getinfo($handle, CURLINFO_TOTAL_TIME)];
}

/** @return array{string, int, string} the authorization status, its success audit events, the attempt status */
function persisted(Consumption $issued): array
{
    return [
        DB::table('local_authorizations')->where('id', $issued->authorization)->value('status'),
        DB::table('audit_events')->where('event_type', 'authorization.consumed')->where('target_id', $issued->authorization)->count(),
        Domain::status('signing_attempts', $issued->attempt),
    ];
}

function deadlocks(): int
{
    DB::select('SELECT pg_stat_clear_snapshot()');

    return (int) DB::scalar('SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()');
}

/** The canonical refusal of an unavailable consume. @param array{status: int, body: array<string, mixed>, seconds: float} $answer */
function assertUnavailable(array $answer): void
{
    expect($answer['status'])->toBe(503)->and($answer['body']['code'] ?? null)->toBe('SERVICE_UNAVAILABLE')
        ->and($answer['body']['retryable'] ?? null)->toBeFalse()
        ->and(array_keys($answer['body']))->toEqualCanonicalizing(['code', 'correlation_id', 'message', 'retryable']);
}

it('answers exactly one timely 200 to 32 simultaneous HTTP consumptions, run after run', function (): void {
    $urls = array_map(fn (): string => server(), range(1, HTTP_CONTENDERS));
    $base = random_int(1, 1_000_000_000);
    $totals = [];
    for ($run = 0; $run < HTTP_ROUNDS; $run++) {
        $issued = Consumption::issued($this->domain);
        mt_srand($base + $run);
        $multi = curl_multi_init();
        DB::select('SELECT pg_advisory_lock(?)', [HTTP_BARRIER]);
        $handles = array_map(fn (string $url): CurlHandle => consumption($url, $issued,
            ['X-Test-Barrier: '.HTTP_BARRIER, 'X-Test-Delay: '.mt_rand(0, 2000)]), $urls);
        array_map(fn (CurlHandle $handle) => curl_multi_add_handle($multi, $handle), $handles);
        pump($multi, fn (): bool => DB::scalar("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = ? AND NOT granted",
            [HTTP_BARRIER]) === HTTP_CONTENDERS);
        DB::select('SELECT pg_advisory_unlock(?)', [HTTP_BARRIER]);
        pump($multi);

        $answers = array_map(answer(...), $handles);
        $seed = 'seed '.($base + $run);
        $successes = array_values(array_filter($answers, fn (array $a): bool => $a['status'] === 200));
        expect($successes)->toHaveCount(1, $seed)->and($successes[0]['seconds'])->toBeLessThan(10.0)
            ->and($successes[0]['body']['authorization_id'])->toBe($issued->authorization)
            ->and($successes[0]['body']['status'])->toBe('consumed')
            ->and(persisted($issued))->toBe(['consumed', 1, 'signing'], $seed);
        foreach ($answers as $a) {
            $outcome = $a['status'].' '.($a['body']['code'] ?? 'consumed');
            expect($outcome)->toBeIn(['200 consumed', '409 REPLAY', '503 SERVICE_UNAVAILABLE'], $seed);
            expect($a['body']['retryable'] ?? false)->toBeFalse();
            $totals[$outcome] = ($totals[$outcome] ?? 0) + 1;
        }
    }
    fwrite(STDERR, sprintf("\nConsume over HTTP: %d runs x %d server processes, seeds %d..%d, outcomes %s\n",
        HTTP_ROUNDS, HTTP_CONTENDERS, $base, $base + HTTP_ROUNDS - 1, json_encode($totals)));
});

it('answers 503 and commits nothing when PostgreSQL aborts the consumption as a deadlock victim (40P01)', function (): void {
    $issued = Consumption::issued($this->domain);
    $url = server();
    $before = deadlocks();
    $multi = curl_multi_init();

    // This session holds L11; the consumption takes L8 and waits here. Asking for L8 then closes the cycle, and the
    // server aborts the one that began waiting first.
    DB::beginTransaction();
    DB::select('SELECT 1 FROM local_authorizations WHERE id = ? FOR UPDATE', [$issued->authorization]);
    curl_multi_add_handle($multi, $handle = consumption($url, $issued));
    pump($multi, function (): bool {
        DB::select('SELECT pg_stat_clear_snapshot()');

        return DB::scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'http-consumer' AND wait_event_type = 'Lock'") === 1;
    });
    // Each waiter checks for a deadlock once, 1 s into its own wait: keep the two checks well apart.
    usleep(500_000);
    DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$issued->attempt]);
    DB::rollBack();
    pump($multi);

    assertUnavailable(answer($handle));
    for ($i = 0; deadlocks() === $before && $i < 500; $i++) {
        usleep(10_000);
    }
    expect(deadlocks())->toBe($before + 1)->and(persisted($issued))->toBe(['issued', 0, 'awaiting_signature'])
        ->and(DB::table('local_authorizations')->value('consume_request_id'))->toBeNull()
        ->and(DB::selectOne("SELECT details->>'reason' AS reason FROM audit_events WHERE event_type = 'authorization.consume_refused'")?->reason)
        ->toBe('database');
});

it('answers 503 within the lock timeout when a row lock or the keyring fence is held', function (Closure $hold, float $at): void {
    $issued = Consumption::issued($this->domain);
    $url = server();
    $multi = curl_multi_init();
    $release = $hold($issued, $this);
    curl_multi_add_handle($multi, $handle = consumption($url, $issued));
    pump($multi);
    $release();

    $answer = answer($handle);
    assertUnavailable($answer);
    // The 2 s bound, not the 5 s statement timeout or the 8 s response deadline.
    expect($answer['seconds'])->toBeGreaterThan($at)->toBeLessThan(4.5)
        ->and(persisted($issued))->toBe(['issued', 0, 'awaiting_signature']);
})->with([
    'attempt row (55P03)' => [function (Consumption $c): Closure {
        DB::beginTransaction();
        DB::select('SELECT 1 FROM signing_attempts WHERE id = ? FOR UPDATE', [$c->attempt]);

        return fn () => DB::rollBack();
    }, 1.9],
    'keyring fence' => [function (Consumption $c, $test): Closure {
        $lock = fopen($test->hub->keyring('.lock'), 'r+');
        flock($lock, LOCK_EX);

        return fn () => flock($lock, LOCK_UN);
    }, 1.9],
]);

it('maps an expired authorization and an inactive attempt over HTTP', function (string $table, string $change, int $status, string $code): void {
    $issued = Consumption::issued($this->domain);
    DB::unprepared("ALTER TABLE $table DISABLE TRIGGER USER");
    DB::statement($change, [$table === 'signing_attempts' ? $issued->attempt : $issued->authorization]);
    DB::unprepared("ALTER TABLE $table ENABLE TRIGGER USER");
    $multi = curl_multi_init();
    curl_multi_add_handle($multi, $handle = consumption(server(), $issued));
    pump($multi);

    $answer = answer($handle);
    expect([$answer['status'], $answer['body']['code'], $answer['body']['retryable']])->toBe([$status, $code, false]);
})->with([
    'expired' => ['local_authorizations', "UPDATE local_authorizations SET issued_at = clock_timestamp() - interval '200 seconds', "
        ."not_before = clock_timestamp() - interval '200 seconds', expires_at = clock_timestamp() - interval '1 second' WHERE id = ?",
        410, 'AUTHORIZATION_EXPIRED'],
    'held attempt' => ['signing_attempts', 'UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', 409, 'ATTEMPT_NOT_ACTIVE'],
]);
