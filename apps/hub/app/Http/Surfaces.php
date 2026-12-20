<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http;

/**
 * The origins of the web surfaces (ADR-0020, MD-02). The App is the issuer origin. The Console has its own origin, or,
 * when none is configured (single-domain profile), lives under /console on the issuer origin. Each answers only on its
 * own host and has its own session cookie.
 */
final readonly class Surfaces
{
    public const string APP = 'app';

    public const string CONSOLE = 'console';

    public function appOrigin(): string
    {
        return self::origin(config('signport.issuer_origin')) ?? throw new \UnexpectedValueException('SIGNPORT_ISSUER_ORIGIN is not set');
    }

    public function consoleOrigin(): string
    {
        $console = self::configured('signport.console_origin', 'SIGNPORT_CONSOLE_ORIGIN') ?? $this->appOrigin();
        if ($console !== $this->appOrigin() && explode(':', self::host($console))[0] === $this->appHostname()) {
            throw new \UnexpectedValueException('SIGNPORT_CONSOLE_ORIGIN must differ from SIGNPORT_ISSUER_ORIGIN by host name, or be unset');
        }

        return $console;
    }

    public function consoleHost(): string
    {
        return self::host($this->consoleOrigin());
    }

    public function appHost(): string
    {
        return self::host($this->appOrigin());
    }

    /** The host name without the port, as the router matches domains. */
    public function appHostname(): string
    {
        return explode(':', $this->appHost())[0];
    }

    public function consoleHostname(): string
    {
        return explode(':', $this->consoleHost())[0];
    }

    /** '' when the Console has its own host, '/console' when it shares the App's. */
    public function consolePrefix(): string
    {
        return $this->consoleOrigin() === $this->appOrigin() ? '/console' : '';
    }

    public function consoleUrl(): string
    {
        return $this->consoleOrigin().$this->consolePrefix();
    }

    public function cookieName(string $surface): string
    {
        return $surface === self::CONSOLE ? 'signport_console_session' : 'signport_session';
    }

    private static function host(string $origin): string
    {
        return substr($origin, strlen('https://'));
    }

    /**
     * The API's own origin, or null when it is served from the issuer origin (single-domain profile).
     *
     * @throws \UnexpectedValueException when it shares a host name with another surface under a different origin
     */
    public function apiOrigin(): ?string
    {
        $api = self::configured('signport.api_origin', 'SIGNPORT_API_ORIGIN');
        if ($api === null || $api === $this->appOrigin()) {
            return $api;
        }
        $hostname = explode(':', self::host($api))[0];
        if ($hostname === $this->appHostname() || ($this->consoleOrigin() !== $this->appOrigin() && $hostname === $this->consoleHostname())) {
            throw new \UnexpectedValueException('SIGNPORT_API_ORIGIN must have its own host name, or be unset or equal to SIGNPORT_ISSUER_ORIGIN');
        }

        return $api;
    }

    /** Where the public API answers: its own origin, or the issuer origin. */
    public function apiServedOrigin(): string
    {
        return $this->apiOrigin() ?? $this->appOrigin();
    }

    public function apiHost(): string
    {
        return self::host($this->apiServedOrigin());
    }

    public function apiHostname(): string
    {
        return explode(':', $this->apiHost())[0];
    }

    /** @return string|null null when not set; an exception when set to something that is not an https origin */
    private static function configured(string $key, string $name): ?string
    {
        $value = config($key);
        if ($value === null || $value === '') {
            return null;
        }

        return self::origin($value) ?? throw new \UnexpectedValueException("$name is not an https origin");
    }

    private static function origin(mixed $value): ?string
    {
        return is_string($value) && preg_match('#\Ahttps://[a-z0-9.-]+(:[0-9]{1,5})?\z#', $value) === 1 ? $value : null;
    }
}
