<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Finalization\CompletionResult;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\Finalization\ValidationState;
use Closure;
use SensitiveParameter;

/**
 * A scripted Engine for the finalization tests: each call takes the next scripted answer (the last one repeats), is
 * logged, and may run a hook after it to model a crash or a race at that exact point. The reports it gives are FIXTURES:
 * a scripted `valid` proves the Hub's own checks, never that the Engine would say so (that is the 44.1 profile's job).
 */
final class FinalizationFake implements FinalizationEngine
{
    /** @var array<string, list<CompletionResult|ValidationStart|ValidationRead>> */
    private array $script = ['complete' => [], 'start' => [], 'read' => []];

    /** @var list<array{string, array<string, string>}> */
    public array $calls = [];

    /** A decided fixture names the asked digest and a synthetic bundle, unless a test wants a report without them. */
    public bool $stampsEvidence = true;

    /** @var array<string, Closure> */
    private array $after = [];

    public function script(string $call, CompletionResult|ValidationStart|ValidationRead ...$answers): self
    {
        $this->script[$call] = array_values($answers);

        return $this;
    }

    /** Runs after the named call has been answered and before the Hub sees the answer (a crash or a race). */
    public function after(string $call, Closure $hook): self
    {
        $this->after[$call] = $hook;

        return $this;
    }

    public function count(string $call): int
    {
        return count(array_filter($this->calls, static fn (array $c): bool => $c[0] === $call));
    }

    public function complete(string $preparationId, string $attemptId, #[SensitiveParameter] string $signature, string $certificateSha256, string $key): CompletionResult
    {
        $this->calls[] = ['complete', ['key' => $key, 'signature_sha256' => hash('sha256', $signature)]];

        return $this->next('complete');
    }

    public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart
    {
        $this->calls[] = ['start', ['key' => $key, 'sha256' => $sha256, 'policy' => $policy, 'certificate' => $certificateSha256]];

        return $this->next('start');
    }

    public function readValidation(string $validationId, string $sha256): ValidationRead
    {
        $this->calls[] = ['read', ['id' => $validationId, 'sha256' => $sha256]];

        $answer = $this->next('read');
        if ($this->stampsEvidence && $answer->state === ValidationState::Completed && $answer->artifactSha256 === null) {
            return $answer->withEvidence($sha256, 'synthetic-1');
        }

        return $answer;
    }

    private function next(string $call): CompletionResult|ValidationStart|ValidationRead
    {
        $answers = $this->script[$call];
        $answer = count($answers) > 1 ? array_shift($this->script[$call]) : ($answers[0] ?? throw new \LogicException("nothing scripted for $call"));
        if (isset($this->after[$call])) {
            ($this->after[$call])();
        }

        return $answer;
    }
}
