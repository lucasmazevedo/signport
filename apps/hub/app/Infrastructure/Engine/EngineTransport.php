<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\ConnectTimeoutException;
use GuzzleHttp\Exception\NetworkTimeoutException;
use GuzzleHttp\Exception\ResponseTimeoutException;
use GuzzleHttp\Exception\TransferException;
use GuzzleHttp\TransferStats;
use Illuminate\Http\Client\Factory;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * The bounded transport of the Engine channel (plan §16.3, A0S-REV-04, D-A11). It sends exactly one request and
 * returns one complete, size-bounded response or throws a TransportFailure. It never retries: not on a status, not on
 * an error, not through middleware (the handler stack is Guzzle's default, which has no retry). Retrying a
 * state-changing call belongs to the A4b dispatch protocol; retrying a safe read belongs to EngineClient.
 *
 * Properties enforced per request:
 *  - one destination: the configured origin; redirects are never followed (a 3xx comes back as a response and is
 *    refused by the client), and \`protocols\` is restricted to the configured scheme;
 *  - certificate and host-name validation against the system store or an explicit CA bundle, never disabled; optional
 *    mTLS in addition to the mandatory bearer token;
 *  - environment proxies are ignored;
 *  - no content decoding: Accept-Encoding: identity, and a response that declares any other Content-Encoding is refused
 *    as soon as its headers arrive;
 *  - a write-time size bound on the bytes delivered to the application, checked as the data arrives;
 *  - connect and total timeouts, both capped by what is left of the operation-wide deadline;
 *  - one transmission per call: no connection reuse and no "Expect: 100-continue", so libcurl has no reused connection
 *    to replay a request on, and a transfer that ends with no response and curl error 0 or 65 is aborted from the
 *    statistics callback before Guzzle's curl handler can re-send it by itself (its failed-rewind retry).
 */
final class EngineTransport
{
    /** Below this, there is not enough budget to open a connection. */
    private const float MIN_BUDGET = 0.05;

    /** @var array<int, true> curl error numbers that concern the TLS layer */
    private const array TLS_ERRORS = [35 => true, 51 => true, 53 => true, 54 => true, 58 => true, 59 => true, 60 => true,
        64 => true, 66 => true, 77 => true, 80 => true, 82 => true, 83 => true, 90 => true, 91 => true];

    public function __construct(private readonly EngineSettings $settings, private readonly ?Factory $http = null) {}

    /**
     * @param  array<string, string>  $headers  extra request headers (never the Authorization header)
     */
    public function send(
        string $method,
        string $path,
        #[SensitiveParameter] ?string $body,
        MonotonicDeadline $deadline,
        float $timeout,
        array $headers = [],
    ): TransportResponse {
        if ($body !== null && strlen($body) > EngineSettings::MAX_REQUEST_BYTES) {
            throw new TransportFailure(TransportFailureKind::RequestTooLarge);
        }
        $remaining = $deadline->remaining();
        if ($remaining < self::MIN_BUDGET) {
            throw new TransportFailure(TransportFailureKind::BudgetExhausted);
        }
        $total = min($timeout, $remaining);
        $limit = $this->settings->maxResponseBytes;
        $sink = new BoundedSink($limit);
        $refusal = null;

        $options = [
            'timeout' => $total,
            'connect_timeout' => min(EngineSettings::CONNECT_TIMEOUT, $total),
            'decode_content' => false,
            'protocols' => [$this->settings->scheme],
            'proxy' => ['http' => null, 'https' => null, 'no' => ['*']],
            'version' => '1.1',
            'verify' => $this->settings->scheme === 'https' ? ($this->settings->caBundle ?? true) : false,
            'sink' => $sink,
            'expect' => false,
            'on_stats' => self::refuseRetransmission(...),
            'curl' => [CURLOPT_FRESH_CONNECT => true, CURLOPT_FORBID_REUSE => true],
            'on_headers' => static function (ResponseInterface $response) use ($limit, &$refusal): void {
                $encoding = strtolower(trim($response->getHeaderLine('Content-Encoding'), " \t"));
                if ($encoding !== '' && $encoding !== 'identity') {
                    $refusal = TransportFailureKind::ContentEncoding;
                    throw new RuntimeException('content encoding refused');
                }
                $length = $response->getHeaderLine('Content-Length');
                if ($length !== '' && (preg_match('/^[0-9]{1,15}$/D', $length) !== 1 || (int) $length > $limit)) {
                    $refusal = TransportFailureKind::SizeExceeded;
                    throw new RuntimeException('response too large');
                }
            },
        ];
        if ($this->settings->scheme === 'https' && $this->settings->clientCertificate !== null) {
            $options['cert'] = $this->settings->clientCertificate;
            $options['ssl_key'] = $this->settings->clientKey;
        }

        $request = ($this->http ?? new Factory)
            ->withOptions($options)
            ->withoutRedirecting()
            ->withHeaders([
                'Authorization' => $this->settings->authorization(),
                'Accept' => 'application/json',
                'Accept-Encoding' => 'identity',
                ...$headers,
            ]);
        if ($body !== null) {
            $request = $request->withBody($body, 'application/json');
        }

        $started = hrtime(true);
        try {
            $response = $request->send($method, $this->settings->origin().$path);
        } catch (Throwable $failure) {
            throw $this->classify($failure, $refusal, $sink);
        }
        $elapsed = (hrtime(true) - $started) / 1e9;

        $headersOut = [];
        foreach ($response->headers() as $name => $values) {
            $list = [];
            foreach ((array) $values as $value) {
                $list[] = is_scalar($value) ? (string) $value : '';
            }
            $headersOut[strtolower((string) $name)] = $list;
        }

        return new TransportResponse($response->status(), $headersOut, $sink->bytes(), $elapsed);
    }

    /**
     * Guzzle's curl handler re-sends a request by itself when a transfer ends without a response and with curl error
     * 0 or 65 (CURLE_SEND_FAIL_REWIND), reporting the statistics just before. Throwing here turns that hidden re-send
     * into a transport failure (unknown outcome for a mutation); any other failure keeps its own curl error.
     */
    public static function refuseRetransmission(TransferStats $stats): void
    {
        $errno = $stats->getHandlerErrorData();
        if (! $stats->hasResponse() && (! is_int($errno) || $errno === 0 || $errno === 65)) {
            throw new RuntimeException('the transfer ended without a response');
        }
    }

    /** No message, URL, header or trace of the underlying exception is kept: only the class of failure. */
    private function classify(Throwable $failure, ?TransportFailureKind $refusal, BoundedSink $sink): TransportFailure
    {
        if ($refusal !== null) {
            return new TransportFailure($refusal);
        }
        if ($sink->exceeded) {
            return new TransportFailure(TransportFailureKind::SizeExceeded);
        }
        $guzzle = null;
        for ($e = $failure; $e !== null; $e = $e->getPrevious()) {
            if ($e instanceof TransferException) {
                $guzzle = $e;
                break;
            }
        }
        if ($guzzle === null) {
            return new TransportFailure(TransportFailureKind::Other);
        }
        // Guzzle 8 reports the curl error number only in its message; only the number is read, nothing is kept.
        $errno = preg_match('/^cURL error ([0-9]{1,3}):/', $guzzle->getMessage(), $match) === 1 ? (int) $match[1] : null;
        if ($errno === null) {
            // No curl number is no proof of anything: some such failures happen after the request left (A4R-04).
            return new TransportFailure(TransportFailureKind::Other);
        }
        $kind = match (true) {
            $guzzle instanceof ConnectTimeoutException => TransportFailureKind::ConnectTimeout,
            $guzzle instanceof NetworkTimeoutException, $guzzle instanceof ResponseTimeoutException => TransportFailureKind::TotalTimeout,
            isset(self::TLS_ERRORS[$errno]) => TransportFailureKind::Tls,
            $errno === 6 || $errno === 7 => TransportFailureKind::ConnectFailed,
            $errno === 18 => TransportFailureKind::Truncated,
            $errno === 52 || $errno === 56 || $errno === 55 => TransportFailureKind::Reset,
            $guzzle instanceof ConnectException => TransportFailureKind::ConnectFailed,
            default => TransportFailureKind::Other,
        };

        return new TransportFailure($kind, $errno);
    }
}
