<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use RuntimeException;

/**
 * A Python helper process of the test-suite (the scripted transport fixture, the real Engine) that prints one JSON line
 * when it is ready. The interpreter is the one that `uv sync --locked` made for the Engine: a missing one fails the test,
 * it never skips (the same rule as the Node peer).
 */
final class PythonProcess
{
    /** @var resource */
    private $process;

    /** @var array<int, resource> */
    private array $pipes = [];

    /** @var resource */
    private $errors;

    /** @var array<string, mixed> */
    public readonly array $info;

    /**
     * @param  list<string>  $arguments
     * @param  array<string, string>  $environment
     */
    public function __construct(string $script, array $arguments, array $environment = [])
    {
        $python = getenv('SIGNPORT_ENGINE_PYTHON');
        $root = getenv('SIGNPORT_ENGINE_ROOT');
        if ($python === false || $python === '' || $root === false || $root === '') {
            throw new RuntimeException('SIGNPORT_ENGINE_PYTHON and SIGNPORT_ENGINE_ROOT are required: the Engine tests do not skip');
        }
        $this->errors = tmpfile();
        $process = proc_open(
            [$python, '-I', $script, ...$arguments],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => $this->errors],
            $this->pipes,
            null,
            [...self::inherited(), 'SIGNPORT_ENGINE_ROOT' => $root, ...$environment],
        );
        $this->process = $process !== false ? $process : throw new RuntimeException('cannot start the Python helper');
        $this->info = $this->awaitReady();
    }

    public function stop(): void
    {
        if (is_resource($this->process)) {
            $status = proc_get_status($this->process);
            if ($status['running']) {
                // Terminate the helper and anything it started (the Engine's workers) by its own pid only.
                proc_terminate($this->process, 15);
                $deadline = microtime(true) + 5;
                while (microtime(true) < $deadline && proc_get_status($this->process)['running']) {
                    usleep(50_000);
                }
                if (proc_get_status($this->process)['running']) {
                    proc_terminate($this->process, 9);
                }
            }
            proc_close($this->process);
        }
    }

    /** A crash: no graceful shutdown. */
    public function kill(): void
    {
        if (is_resource($this->process)) {
            proc_terminate($this->process, 9);
            proc_close($this->process);
        }
    }

    public function errors(): string
    {
        rewind($this->errors);

        return (string) stream_get_contents($this->errors);
    }

    /** @return array<string, mixed> */
    private function awaitReady(): array
    {
        $deadline = microtime(true) + 90;
        $buffer = '';
        while (microtime(true) < $deadline) {
            $read = [$this->pipes[1]];
            $none = null;
            if (stream_select($read, $none, $none, 1) === 1) {
                $chunk = fgets($this->pipes[1]);
                if ($chunk === false) {
                    break;
                }
                $buffer = $chunk;
                break;
            }
            if (! proc_get_status($this->process)['running']) {
                break;
            }
        }
        $doc = json_decode($buffer, true);
        if (! is_array($doc) || ($doc['ready'] ?? false) !== true) {
            $this->kill();
            throw new RuntimeException('the Python helper did not become ready: '.$this->errors());
        }

        return $doc;
    }

    /** @return array<string, string> */
    private static function inherited(): array
    {
        $out = [];
        foreach (['PATH', 'HOME', 'LANG', 'TMPDIR'] as $name) {
            $value = getenv($name);
            if ($value !== false) {
                $out[$name] = $value;
            }
        }

        return $out;
    }

    public static function freePort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0', $code, $message);
        if ($socket === false) {
            throw new RuntimeException('no free port');
        }
        $port = (int) substr((string) stream_socket_get_name($socket, false), strrpos((string) stream_socket_get_name($socket, false), ':') + 1);
        fclose($socket);

        return $port;
    }
}
