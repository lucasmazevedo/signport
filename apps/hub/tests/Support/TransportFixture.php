<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use Illuminate\Http\Client\Factory;

/** The scripted HTTP/TLS fixture (transport_fixture.py), one per test process. */
final class TransportFixture
{
    private static ?self $instance = null;

    private PythonProcess $process;

    private string $directory;

    private function __construct()
    {
        $this->directory = sys_get_temp_dir().'/signport-fixture-'.bin2hex(random_bytes(6));
        $this->process = new PythonProcess(__DIR__.'/transport_fixture.py', ['--dir', $this->directory]);
        register_shutdown_function(fn () => $this->process->stop());
    }

    /** The shared instance, without touching its scripts. */
    public static function get(): self
    {
        return self::$instance ??= new self;
    }

    /** The shared instance with no script and an empty log: what a test starts from. */
    public static function fresh(): self
    {
        $instance = self::get();
        $instance->control('/__reset', []);

        return $instance;
    }

    /** @return array<string, string> certificate files: ca, other_ca, client_cert, client_key, ... */
    public function files(): array
    {
        /** @var array<string, string> $files */
        $files = $this->process->info['files'];

        return $files;
    }

    public function port(string $kind = 'plain'): int
    {
        return (int) $this->process->info[$kind];
    }

    public function url(string $kind = 'plain'): string
    {
        return ($kind === 'plain' ? 'http' : 'https').'://127.0.0.1:'.$this->port($kind);
    }

    /** @param  list<array<string, mixed>>  $responses */
    public function script(string $method, string $path, array $responses): void
    {
        $this->control('/__script', ['method' => $method, 'path' => $path, 'responses' => $responses]);
    }

    /** @return list<array<string, mixed>> */
    public function log(): array
    {
        /** @var list<array<string, mixed>> $log */
        $log = $this->control('/__log', null);

        return $log;
    }

    /** @return array<string, int> */
    public function stats(): array
    {
        /** @var array<string, int> $stats */
        $stats = $this->control('/__stats', null);

        return $stats;
    }

    /** @param  array<string, mixed>|null  $body */
    private function control(string $path, ?array $body): mixed
    {
        $http = (new Factory)->withOptions(['proxy' => ['http' => null, 'https' => null, 'no' => ['*']]])->timeout(10);
        $response = $body === null ? $http->get($this->url().$path) : $http->post($this->url().$path, $body);

        return $response->json();
    }
}
