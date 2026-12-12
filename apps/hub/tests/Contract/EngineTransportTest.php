<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Installation\Mode;
use App\Infrastructure\Engine\BoundedSink;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\EngineTransport;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\TransportFailure;
use App\Infrastructure\Engine\TransportFailureKind;
use GuzzleHttp\Exception\TransferException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\TransferStats;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Carbon;
use Tests\Support\PythonProcess;
use Tests\Support\TransportFixture;

/**
 * AC-43 / A0S-REV-04 (individual-request transport, reproduced in the pinned runtime): every property is observed on a
 * real socket, against a scripted fixture that can misbehave on demand. A synthetic token is used throughout.
 */
const TX_TOKEN = 'synthetic-token-0123456789abcdefghijklmnop';

function txSettings(string $kind = 'plain', array $with = []): EngineSettings
{
    $fixture = TransportFixture::get();
    $files = $fixture->files();

    return new EngineSettings(
        $fixture->url($kind),
        TX_TOKEN,
        Mode::Testing,
        $with['ca'] ?? ($kind === 'plain' ? null : $files['ca']),
        $with['cert'] ?? null,
        $with['key'] ?? null,
        $with['max'] ?? EngineSettings::MAX_RESPONSE_BYTES,
    );
}

function txSend(EngineSettings $settings, string $path = '/t', string $method = 'GET', ?string $body = null, float $budget = 20.0, float $timeout = 10.0)
{
    return (new EngineTransport($settings))->send($method, $path, $body, new MonotonicDeadline($budget), $timeout);
}

function txFails(callable $call): TransportFailureKind
{
    try {
        $call();
    } catch (TransportFailure $failure) {
        return $failure->kind;
    }
    throw new RuntimeException('the request unexpectedly succeeded');
}

it('sends one authenticated request and returns the bounded response', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('POST', '/t', [['status' => 201, 'body' => '{"ok":true}', 'headers' => ['X-Test' => 'a']]]);

    $response = txSend(txSettings(), '/t', 'POST', '{"a":1}');

    expect($response->status)->toBe(201)->and($response->body)->toBe('{"ok":true}')->and($response->header('x-test'))->toBe('a');
    $log = $fixture->log();
    expect($log)->toHaveCount(1);
    $headers = $log[0]['headers'];
    expect($headers['authorization'])->toBe(['Bearer '.TX_TOKEN])
        ->and($headers['accept-encoding'])->toBe(['identity'])
        ->and($headers['content-type'])->toBe(['application/json'])
        ->and($log[0]['body'])->toBe('{"a":1}')
        ->and($log[0]['path'])->not->toContain(TX_TOKEN);
});

it('stops a response at the write-time bound instead of buffering it', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['stream_bytes' => 64 * 1024 * 1024]]);
    $before = memory_get_peak_usage(true);

    $kind = txFails(fn () => txSend(txSettings()));

    expect($kind)->toBe(TransportFailureKind::SizeExceeded)
        ->and(memory_get_peak_usage(true) - $before)->toBeLessThan(8 * 1024 * 1024)
        ->and($fixture->stats()['streamed'] ?? 0)->toBeLessThan(32 * 1024 * 1024);
});

it('refuses a declared Content-Length above the bound before reading the body', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['headers' => ['Content-Length' => (string) (4 * 1024 * 1024)], 'body' => 'x', 'delay_body' => 5]]);
    $started = microtime(true);

    $kind = txFails(fn () => txSend(txSettings()));

    expect($kind)->toBe(TransportFailureKind::SizeExceeded)->and(microtime(true) - $started)->toBeLessThan(3.0);
});

it('applies the bound to the exact limit', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['body' => str_repeat('a', 100)]]);
    expect(txSend(txSettings('plain', ['max' => 100]))->body)->toHaveLength(100);

    $fixture->script('GET', '/t', [['body' => str_repeat('a', 101)]]);
    expect(txFails(fn () => txSend(txSettings('plain', ['max' => 100]))))->toBe(TransportFailureKind::SizeExceeded);
});

it('refuses any content coding, even one that would decompress into a bomb', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['stream_bytes' => 200 * 1024 * 1024, 'gzip' => true]]);
    expect(txFails(fn () => txSend(txSettings())))->toBe(TransportFailureKind::ContentEncoding);

    $fixture->script('GET', '/t', [['headers' => ['Content-Encoding' => 'br'], 'body' => '{}']]);
    expect(txFails(fn () => txSend(txSettings())))->toBe(TransportFailureKind::ContentEncoding);

    $fixture->script('GET', '/t', [['headers' => ['Content-Encoding' => 'identity'], 'body' => '{}']]);
    expect(txSend(txSettings())->body)->toBe('{}');
});

it('never follows a redirect, within the origin or outside it', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['status' => 302, 'headers' => ['Location' => '/elsewhere']]]);
    $fixture->script('GET', '/elsewhere', [['body' => '{}']]);

    expect(txSend(txSettings())->status)->toBe(302);

    $fixture->script('GET', '/t', [['status' => 302, 'headers' => ['Location' => 'http://127.0.0.1:1/x']]]);
    expect(txSend(txSettings())->status)->toBe(302);
    expect(array_column($fixture->log(), 'path'))->not->toContain('/elsewhere');
});

it('classifies a truncated body, a reset and an unreachable port', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['headers' => ['Content-Length' => '1000'], 'body' => str_repeat('a', 100), 'truncate_after' => 100]]);
    expect(txFails(fn () => txSend(txSettings())))->toBe(TransportFailureKind::Truncated);

    $fixture->script('GET', '/t', [['chunked' => true, 'body' => '{"a":', 'truncate_after' => 5]]);
    expect(txFails(fn () => txSend(txSettings())))->toBeIn([TransportFailureKind::Truncated, TransportFailureKind::Reset]);

    $fixture->script('GET', '/t', [['reset' => true]]);
    expect(txFails(fn () => txSend(txSettings())))->toBeIn([TransportFailureKind::Reset, TransportFailureKind::Truncated]);

    $closed = new EngineSettings('http://127.0.0.1:'.PythonProcess::freePort(), TX_TOKEN, Mode::Testing);
    expect(txFails(fn () => txSend($closed)))->toBe(TransportFailureKind::ConnectFailed);
});

it('times out a delayed response and returns control within the budget', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['delay_head' => 6, 'body' => '{}']]);
    $started = microtime(true);

    $kind = txFails(fn () => txSend(txSettings(), '/t', 'GET', null, 20.0, 1.0));

    expect($kind)->toBe(TransportFailureKind::TotalTimeout)->and(microtime(true) - $started)->toBeLessThan(3.0);
});

it('caps every timeout by what is left of the operation deadline', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['hang' => true]]);
    $started = microtime(true);

    $kind = txFails(fn () => txSend(txSettings(), '/t', 'GET', null, 1.0, 10.0));

    expect($kind)->toBe(TransportFailureKind::TotalTimeout)->and(microtime(true) - $started)->toBeLessThan(2.5);
});

it('does not send at all when the budget is gone', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['body' => '{}']]);

    expect(txFails(fn () => txSend(txSettings(), '/t', 'GET', null, 0.0)))->toBe(TransportFailureKind::BudgetExhausted);
    expect($fixture->log())->toBe([]);
    expect(TransportFailureKind::BudgetExhausted->neverSent())->toBeTrue()
        ->and(TransportFailureKind::TotalTimeout->neverSent())->toBeFalse()
        ->and(TransportFailureKind::ConnectFailed->neverSent())->toBeFalse();
});

it('refuses an oversized request before it is sent', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('POST', '/t', [['body' => '{}']]);

    expect(txFails(fn () => txSend(txSettings(), '/t', 'POST', str_repeat('a', EngineSettings::MAX_REQUEST_BYTES + 1))))
        ->toBe(TransportFailureKind::RequestTooLarge);
    expect($fixture->log())->toBe([]);
});

it('measures the deadline on a monotonic clock that the wall clock cannot move', function (): void {
    $now = 1_000_000_000;
    $deadline = new MonotonicDeadline(10.0, function () use (&$now): int {
        return $now;
    });
    expect($deadline->remaining())->toBe(10.0);

    $now += 4_000_000_000;
    // A wall-clock jump, forwards or backwards, is invisible to it.
    Carbon::setTestNow('2001-01-01');
    expect($deadline->remaining())->toBe(6.0);
    Carbon::setTestNow('2099-01-01');
    expect($deadline->remaining())->toBe(6.0)->and($deadline->expired())->toBeFalse();
    Carbon::setTestNow();

    $now += 7_000_000_000;
    expect($deadline->remaining())->toBe(0.0)->and($deadline->expired())->toBeTrue();
    expect(file_get_contents(base_path('app/Infrastructure/Engine/MonotonicDeadline.php')))
        ->toContain('hrtime(true)')->not->toMatch('/\b(microtime|time|date|strtotime)\s*\(|Carbon|DateTime/');
});

it('verifies the certificate and the host name of a TLS peer', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['body' => '{}', 'repeat' => true]]);

    expect(txSend(txSettings('tls'))->body)->toBe('{}');
    // Wrong host name, an unrelated CA and the system store (which does not hold the fixture CA) are all refused.
    expect(txFails(fn () => txSend(txSettings('tls_wrong_host'))))->toBe(TransportFailureKind::Tls);
    expect(txFails(fn () => txSend(txSettings('tls', ['ca' => $fixture->files()['other_ca']]))))->toBe(TransportFailureKind::Tls);
    $system = new EngineSettings($fixture->url('tls'), TX_TOKEN, Mode::Testing);
    expect(txFails(fn () => txSend($system)))->toBe(TransportFailureKind::Tls);
    // Only the first, valid request reached the application layer; no refused handshake did.
    expect($fixture->log())->toHaveCount(1);
});

it('supports optional mutual TLS in addition to the token', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['body' => '{}', 'repeat' => true]]);

    expect(txFails(fn () => txSend(txSettings('mtls'))))->toBeIn([TransportFailureKind::Tls, TransportFailureKind::Reset, TransportFailureKind::Truncated, TransportFailureKind::Other]);

    $files = $fixture->files();
    $with = ['cert' => $files['client_cert'], 'key' => $files['client_key']];
    expect(txSend(txSettings('mtls', $with))->body)->toBe('{}');
    $headers = $fixture->log()[0]['headers'];
    expect($headers['authorization'])->toBe(['Bearer '.TX_TOKEN]);
});

it('ignores environment proxies', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['body' => '{}']]);
    foreach (['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'] as $name) {
        putenv($name.'=http://127.0.0.1:9');
    }
    try {
        expect(txSend(txSettings())->body)->toBe('{}');
    } finally {
        foreach (['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'] as $name) {
            putenv($name);
        }
    }
});

it('never repeats a request by itself', function (): void {
    $fixture = TransportFixture::fresh();
    foreach ([['status' => 503, 'body' => '{}'], ['reset' => true], ['delay_head' => 3], ['status' => 429, 'headers' => ['Retry-After' => '0'], 'body' => '{}']] as $script) {
        $fixture->script('POST', '/t', [$script, ['status' => 201, 'body' => '{}']]);
        try {
            txSend(txSettings(), '/t', 'POST', '{}', 20.0, 1.0);
        } catch (TransportFailure) {
        }
    }
    expect($fixture->log())->toHaveCount(4);
    foreach (['DELETE', 'GET'] as $method) {
        $fixture->script($method, '/u', [['status' => 503, 'body' => '{}'], ['status' => 200, 'body' => '{}']]);
        txSend(txSettings(), '/u', $method);
    }
    expect(array_count_values(array_column($fixture->log(), 'path'))['/u'])->toBe(2);
});

it('keeps the token and the URL out of every failure', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('GET', '/t', [['reset' => true]]);
    try {
        txSend(txSettings());
    } catch (TransportFailure $failure) {
        $text = $failure->getMessage().$failure->getTraceAsString().var_export($failure->kind, true);
        expect($text)->not->toContain(TX_TOKEN)->and($text)->not->toContain('127.0.0.1')->and($failure->getPrevious())->toBeNull();
    }
});

it('validates the channel configuration', function (): void {
    $token = TX_TOKEN;
    foreach ([null, Mode::Production, Mode::Prealpha] as $mode) {
        expect(fn () => new EngineSettings('http://127.0.0.1:8080', $token, $mode))->toThrow(InvalidArgumentException::class);
    }
    foreach (['http://engine.example', 'http://8.8.8.8', 'http://[2001:db8::1]', 'https://u:p@engine.example', 'https://engine.example/x',
        'https://engine.example/?q=1', 'https://engine.example/#f', 'ftp://127.0.0.1', 'engine.example', 'https:///',
        // Reserved but not private: an IPv4-mapped public address, unspecified, link-local and class E (A4R-01).
        'http://[::ffff:8.8.8.8]', 'http://0.0.0.0', 'http://[::]', 'http://169.254.169.254', 'http://[fe80::1]', 'http://240.0.0.1',
        'http://172.32.0.1'] as $url) {
        expect(fn () => new EngineSettings($url, $token, Mode::Testing))->toThrow(InvalidArgumentException::class);
    }
    foreach (['', 'short', str_repeat('a b', 20), str_repeat("a\n", 20)] as $bad) {
        expect(fn () => new EngineSettings('https://engine.example', $bad, Mode::Production))->toThrow(InvalidArgumentException::class);
    }
    expect(fn () => new EngineSettings('https://engine.example', $token, Mode::Production, null, '/c.pem'))->toThrow(InvalidArgumentException::class);
    foreach (['http://127.0.0.1:8080', 'http://localhost', 'http://10.1.2.3', 'http://192.168.1.1', 'http://[::1]:8080', 'http://172.16.0.1', 'http://[fd00::1]'] as $url) {
        expect((new EngineSettings($url, $token, Mode::Development))->scheme)->toBe('http');
    }
    $production = new EngineSettings('https://engine.internal.example:8443', $token, Mode::Production);
    expect($production->origin())->toBe('https://engine.internal.example:8443')
        ->and(print_r($production, true).var_export($production, true).json_encode($production->__debugInfo()))->not->toContain($token);
});

it('stops the curl handler from re-sending a transfer that ended without a response', function (mixed $errno, bool $refused): void {
    $stats = new TransferStats(new Request('POST', 'http://127.0.0.1/v1/pdf/preparations'), null, 0.1, $errno);
    $check = fn () => EngineTransport::refuseRetransmission($stats);

    $refused ? expect($check)->toThrow(RuntimeException::class) : expect($check())->toBeNull();
})->with([
    'curl 0 without response' => [0, true],
    'CURLE_SEND_FAIL_REWIND' => [65, true],
    'no error data' => [null, true],
    'connection refused keeps its own error' => [7, false],
    'timeout keeps its own error' => [28, false],
]);

it('lets a completed transfer through the retransmission guard', function (): void {
    $stats = new TransferStats(new Request('GET', 'http://127.0.0.1/'), new Response(200), 0.1, 0);

    expect(EngineTransport::refuseRetransmission($stats))->toBeNull();
});

it('sends each mutation on its own connection, without Expect, exactly once', function (): void {
    $fixture = TransportFixture::fresh();
    $fixture->script('POST', '/t', [['reset' => true], ['status' => 201, 'body' => '{}']]);
    $fixture->script('DELETE', '/t', [['status' => 200, 'body' => '{}']]);

    expect(txFails(fn () => txSend(txSettings(), '/t', 'POST', str_repeat('{"a":1}', 1), 20.0, 5.0)))->toBe(TransportFailureKind::Reset);
    txSend(txSettings(), '/t', 'DELETE');
    $log = $fixture->log();

    expect($log)->toHaveCount(2)
        ->and(array_map(fn (array $entry) => array_key_exists('expect', $entry['headers']), $log))->toBe([false, false]);
});

it('refuses plain HTTP to the Engine in a production environment, whatever the operating mode says (EXC-01)', function (): void {
    config()->set('signport.engine.base_url', 'http://127.0.0.1:8080');
    config()->set('signport.engine.service_token', TX_TOKEN);
    config()->set('signport.operating_mode', 'development');
    try {
        config()->set('app.env', 'production');
        expect(fn () => app(EngineSettings::class))->toThrow(InvalidArgumentException::class);
        config()->set('app.env', 'testing');
        expect(app(EngineSettings::class))->toBeInstanceOf(EngineSettings::class);
    } finally {
        config()->set('app.env', 'testing');
    }
});

it('wires the retransmission guard into every request', function (): void {
    // A handler stand-in that ends the transfer the way curl does before Guzzle's failed-rewind retry: statistics
    // without a curl error number. With the guard wired, the handler never gets past that report.
    $calls = 0;
    $passed = false;
    $factory = (new Factory)->globalMiddleware(function (callable $handler) use (&$calls, &$passed) {
        return function ($request, array $options) use (&$calls, &$passed) {
            $calls++;
            ($options['on_stats'] ?? fn () => null)(new TransferStats($request, null, 0.1, null));
            $passed = true;

            return Create::rejectionFor(new TransferException('no response', $request));
        };
    });

    $kind = txFails(fn () => (new EngineTransport(txSettings(), $factory))->send('POST', '/t', '{}', new MonotonicDeadline(20.0), 5.0));

    expect($kind)->toBe(TransportFailureKind::Other)->and($calls)->toBe(1)->and($passed)->toBeFalse();
});

it('never classifies a failure without a curl error number as unsent (A4R-04)', function (): void {
    $classify = new ReflectionMethod(EngineTransport::class, 'classify');

    $failure = $classify->invoke(new EngineTransport(txSettings()), new TransferException('no number', new Request('GET', 'http://127.0.0.1/t')), null, new BoundedSink(10));

    expect($failure->kind)->toBe(TransportFailureKind::Other)->and($failure->kind->neverSent())->toBeFalse();
});
