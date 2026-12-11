<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

/**
 * The real Engine application behind uvicorn on loopback, synthetic PKI and synthetic normative basis (engine_server.py).
 * restart() brings back the same instance (same data, token and idempotency records); kill() is a crash.
 */
final class RealEngine
{
    private PythonProcess $process;

    public readonly string $state;

    public readonly int $port;

    /** @param  array<string, string>  $options  e.g. ['--operation-deadline' => '5', '--lease' => '15'] */
    public function __construct(public readonly string $storage, private readonly array $options = [], ?string $state = null, ?int $port = null)
    {
        $this->state = $state ?? sys_get_temp_dir().'/signport-engine-'.bin2hex(random_bytes(6));
        $this->port = $port ?? PythonProcess::freePort();
        $this->process = $this->launch();
    }

    public function url(): string
    {
        return 'http://127.0.0.1:'.$this->port;
    }

    public function token(): string
    {
        return (string) $this->process->info['token'];
    }

    public function signerDerBase64(): string
    {
        return (string) $this->process->info['signer_der_b64'];
    }

    public function otherSignerDerBase64(): string
    {
        return (string) $this->process->info['other_signer_der_b64'];
    }

    /** @return list<string> */
    public function chainDerBase64(): array
    {
        /** @var list<string> $chain */
        $chain = $this->process->info['chain_der_b64'];

        return $chain;
    }

    public function stop(): void
    {
        $this->process->stop();
    }

    public function kill(): void
    {
        $this->process->kill();
    }

    /** Same state directory and port: the same Engine, back from a stop or a crash. */
    public function restart(bool $crash = false): self
    {
        $crash ? $this->process->kill() : $this->process->stop();

        return new self($this->storage, $this->options, $this->state, $this->port);
    }

    public function errors(): string
    {
        return $this->process->errors();
    }

    private function launch(): PythonProcess
    {
        $arguments = ['--state', $this->state, '--storage', $this->storage, '--port', (string) $this->port];
        foreach ($this->options as $name => $value) {
            $arguments[] = $name;
            $arguments[] = $value;
        }

        return new PythonProcess(__DIR__.'/engine_server.py', $arguments);
    }
}
