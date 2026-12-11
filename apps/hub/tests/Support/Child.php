<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use RuntimeException;

/** A child process spoken to one line at a time. Every wait is bounded. */
final class Child
{
    /** @var resource */
    private $process;

    /** @var array<int, resource> */
    private array $pipes = [];

    /** @var resource */
    private $errors;

    private ?int $status = null;

    /**
     * @param  list<string>  $command
     * @param  array<string, string>  $environment
     */
    public function __construct(array $command, array $environment)
    {
        $this->errors = tmpfile();
        $process = proc_open($command, [['pipe', 'r'], ['pipe', 'w'], $this->errors], $this->pipes, base_path(), $environment);
        $this->process = $process !== false ? $process : throw new RuntimeException('cannot start a child process');
    }

    public function ask(string $line): string
    {
        $this->send($line);

        return $this->line();
    }

    public function send(string $line): void
    {
        fwrite($this->pipes[0], "$line\n");
        fflush($this->pipes[0]);
    }

    public function line(): string
    {
        $read = [$this->pipes[1]];
        $none = null;
        if (stream_select($read, $none, $none, 30) !== 1) {
            throw new RuntimeException('the child process did not answer: '.$this->errors());
        }
        $line = fgets($this->pipes[1]);

        return $line !== false ? rtrim($line, "\n") : throw new RuntimeException('the child process ended: '.$this->errors());
    }

    /** Waits for the end; a process ended by a signal reports 128 + signal. */
    public function wait(): int
    {
        $deadline = hrtime(true) + 60_000_000_000;
        while ($this->status === null) {
            $state = proc_get_status($this->process);
            if (! $state['running']) {
                $this->status = $state['signaled'] ? 128 + $state['termsig'] : $state['exitcode'];
            } elseif (hrtime(true) > $deadline) {
                $this->kill();
                throw new RuntimeException('the child process did not end');
            } else {
                usleep(5_000);
            }
        }

        return $this->status;
    }

    public function output(): string
    {
        $this->wait();

        return stream_get_contents($this->pipes[1]).$this->errors();
    }

    public function isRunning(): bool
    {
        return proc_get_status($this->process)['running'];
    }

    public function kill(): void
    {
        proc_terminate($this->process, 9);
    }

    private function errors(): string
    {
        rewind($this->errors);

        return (string) stream_get_contents($this->errors);
    }
}
