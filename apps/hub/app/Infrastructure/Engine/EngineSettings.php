<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Domain\Installation\Mode;
use Closure;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

/**
 * Validated configuration of the private Hub-to-Engine channel (plan §16.3, D-A11, SPEC §10 EXC-01).
 *
 * The base URL comes only from ENGINE_BASE_URL. HTTPS is mandatory; plain HTTP is accepted only in development and
 * testing, and only towards a loopback or private IP literal (or "localhost"): a name that merely resolves somewhere
 * cannot be proven private here. The bearer service token is mandatory in every mode and never appears in
 * diagnostics. Nothing in this class opens a connection.
 */
final readonly class EngineSettings
{
    public const int MIN_TOKEN_LENGTH = 32;

    public const int MAX_RESPONSE_BYTES = 1 << 20;

    public const int MAX_REQUEST_BYTES = 262144;

    public const float CONNECT_TIMEOUT = 2.0;

    /** GET, DELETE and certificate inspection (plan §16.3). */
    public const float SHORT_TIMEOUT = 10.0;

    public string $scheme;

    public string $host;

    public ?int $port;

    /** Held in a closure so that var_export(), print_r() and serialization cannot show it. */
    /** @var Closure(): string */
    private Closure $authorizationHeader;

    public function __construct(
        string $baseUrl,
        #[SensitiveParameter] string $token,
        ?Mode $mode,
        public ?string $caBundle = null,
        public ?string $clientCertificate = null,
        #[SensitiveParameter] public ?string $clientKey = null,
        public int $maxResponseBytes = self::MAX_RESPONSE_BYTES,
        public float $createTimeout = 130.0,
    ) {
        $parts = parse_url($baseUrl);
        if ($parts === false || ! isset($parts['scheme'], $parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])
            || ! in_array($parts['path'] ?? '', ['', '/'], true)) {
            throw new InvalidArgumentException('ENGINE_BASE_URL must be an absolute origin without credentials, path, query or fragment');
        }
        $scheme = $parts['scheme'];
        $host = trim($parts['host'], '[]');
        if ($scheme === 'http') {
            if (! in_array($mode, [Mode::Development, Mode::Testing, Mode::Staging], true)) {
                throw new InvalidArgumentException('ENGINE_BASE_URL must be https outside development, testing and staging (EXC-01)');
            }
            if ($mode === Mode::Staging && ! self::isPrivateLiteral($host)) {
                throw new InvalidArgumentException('in staging, plain http is accepted only towards a private address (ADR-0026)');
            }
            if (! self::isLoopbackOrPrivate($host)) {
                throw new InvalidArgumentException('plain http is accepted only towards loopback or private addresses (EXC-01)');
            }
        } elseif ($scheme !== 'https') {
            throw new InvalidArgumentException('ENGINE_BASE_URL must be https');
        }
        if (strlen($token) < self::MIN_TOKEN_LENGTH || preg_match('/^[\x21-\x7e]+$/D', $token) !== 1) {
            throw new InvalidArgumentException('ENGINE_SERVICE_TOKEN is mandatory (at least 32 printable characters, no spaces)');
        }
        if (($clientCertificate === null) !== ($clientKey === null)) {
            throw new InvalidArgumentException('mTLS needs both the client certificate and its key');
        }
        if ($maxResponseBytes < 1 || $maxResponseBytes > self::MAX_RESPONSE_BYTES * 8 || $createTimeout <= 0.0) {
            throw new InvalidArgumentException('invalid transport bounds');
        }
        $header = 'Bearer '.$token;
        $this->authorizationHeader = static fn (): string => $header;
        $this->scheme = $scheme;
        $this->host = $host;
        $this->port = $parts['port'] ?? null;
    }

    public function origin(): string
    {
        $host = str_contains($this->host, ':') ? '['.$this->host.']' : $this->host;

        return $this->scheme.'://'.$host.($this->port === null ? '' : ':'.$this->port);
    }

    /** The only place the token leaves the object: the Authorization header of a request. */
    public function authorization(): string
    {
        return ($this->authorizationHeader)();
    }

    /** ADR-0026: the Engine of a staging server is on an internal network of its own, never on this host or by name. */
    private static function isPrivateLiteral(string $host): bool
    {
        return filter_var($host, FILTER_VALIDATE_IP) !== false && self::isLoopbackOrPrivate($host)
            && ! str_starts_with($host, '127.') && inet_pton($host) !== inet_pton('::1');
    }

    /**
     * EXC-01: an explicit allow-list of loopback and private ranges (127/8, 10/8, 172.16/12, 192.168/16, ::1, fc00::/7)
     * or "localhost". PHP's reserved-range flag would also admit 0.0.0.0/8, 169.254/16, 240/4, ::, fe80::/10 and
     * IPv4-mapped addresses such as ::ffff:8.8.8.8, which reach a public host over IPv4 (review A4R-01).
     */
    public static function isLoopbackOrPrivate(string $host): bool
    {
        if ($host === 'localhost') {
            return true;
        }
        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $bytes = (string) inet_pton($host);
        if (strlen($bytes) === 4) {
            [$a, $b] = [ord($bytes[0]), ord($bytes[1])];

            return $a === 127 || $a === 10 || ($a === 172 && $b >= 16 && $b <= 31) || ($a === 192 && $b === 168);
        }

        return $bytes === str_repeat("\0", 15)."\1" || (ord($bytes[0]) & 0xFE) === 0xFC;
    }

    public function __serialize(): never
    {
        throw new LogicException('the Engine settings hold a credential and are never serialized');
    }

    /** @return array<string, mixed> never contains the token or the key */
    public function __debugInfo(): array
    {
        return ['origin' => $this->origin()];
    }
}
