<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Domain\Finalization\CompletionResult;
use App\Domain\Finalization\ContextualFinalizationEngine;
use App\Domain\Finalization\EngineCallContext;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Infrastructure\Engine\Dto\CompletedPreparation;
use App\Infrastructure\Engine\Dto\CompletePreparationRequest;
use App\Infrastructure\Engine\Dto\CreateValidationRequest;
use App\Infrastructure\Engine\Dto\ValidationAccepted;
use App\Infrastructure\Engine\Dto\ValidationReport;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * The finalization port over the typed Engine client: it sorts each answer by what the Hub may do next. Not bound in the
 * container yet. It sends nothing until `within()` gives it a call context, never repeats a mutation itself (the client
 * sends each once, the Finalizer decides a repeat), logs nothing and keeps no signature.
 */
final readonly class EngineFinalizationAdapter implements ContextualFinalizationEngine
{
    /** The only algorithm a preparation is created with (StartAttempt). */
    private const string SIGNATURE_ALGORITHM = 'RSA_PKCS1_V1_5';

    private const string LABORATORY_PREFIX = 'lab-';

    public function __construct(
        private EngineClient $client,
        private OperatingMode $operatingMode,
        private ?EngineCallContext $context = null,
        private ?MonotonicDeadline $deadline = null,
    ) {}

    /** The same adapter bound to one call: the deadline starts now. */
    public function within(EngineCallContext $context): self
    {
        return new self($this->client, $this->operatingMode, $context, new MonotonicDeadline($context->budgetSeconds()));
    }

    public function complete(string $preparationId, string $attemptId, #[SensitiveParameter] string $signature, string $certificateSha256, string $key): CompletionResult
    {
        if ($this->deadline === null) {
            return CompletionResult::misconfigured();
        }
        if ($this->deadline->expired()) {
            return CompletionResult::later();
        }
        try {
            $reply = $this->client->completePreparation($preparationId,
                new CompletePreparationRequest($attemptId, base64_encode($signature), self::SIGNATURE_ALGORITHM, $certificateSha256),
                $key, $this->deadline);
        } catch (TransportFailure $failure) {
            // An Engine that is down for a moment must not use up the bounded retries of an unknown outcome.
            return self::neverReached($failure) ? CompletionResult::later() : CompletionResult::unknown();
        } catch (InvalidArgumentException) {
            // A value of the Hub itself breaks the contract: nothing was sent and repeating cannot help.
            return CompletionResult::contradiction('INVALID_REQUEST');
        }
        if ($reply->succeeded() && $reply->value instanceof CompletedPreparation) {
            return CompletionResult::completed($reply->value->artifactRef, $reply->value->artifactSha256, $reply->value->sizeBytes);
        }
        if ($reply->kind !== ReplyKind::Rejected) {
            return CompletionResult::unknown();
        }
        $code = (string) $reply->error?->code;

        return match ($reply->status) {
            401, 403 => CompletionResult::misconfigured(),
            410, 413, 422 => CompletionResult::refused($code),
            429, 503 => CompletionResult::later(),
            404, 409 => CompletionResult::contradiction($code),
            default => CompletionResult::unknown(),
        };
    }

    public function startValidation(string $artifactRef, string $sha256, string $policy, string $certificateSha256, string $key): ValidationStart
    {
        if ($this->deadline === null || $this->deadline->expired()) {
            return ValidationStart::later();
        }
        // Both expectations are mandatory: without them the Engine answers `valid` for any signer and no policy.
        if ($policy === '' || ! self::isSha256($certificateSha256)
            || $this->context?->expectedPolicy !== $policy
            || $this->context->expectedCertificateSha256 !== $certificateSha256) {
            return ValidationStart::refused();
        }
        try {
            $reply = $this->client->createValidation(new CreateValidationRequest($artifactRef, $sha256, $policy, $certificateSha256), $key, $this->deadline);
        } catch (TransportFailure $failure) {
            return self::neverReached($failure) ? ValidationStart::later() : ValidationStart::unknown();
        } catch (InvalidArgumentException) {
            return ValidationStart::refused();
        }
        if ($reply->succeeded() && $reply->value instanceof ValidationAccepted) {
            return ValidationStart::accepted($reply->value->validationId);
        }
        if ($reply->kind !== ReplyKind::Rejected) {
            return ValidationStart::unknown();
        }
        if (in_array($reply->status, [401, 403, 429, 503], true)) {
            return ValidationStart::later();
        }

        return $reply->status === 422 && in_array($reply->error?->code, ['DOCUMENT_HASH_MISMATCH', 'STORAGE_REF_INVALID'], true)
            ? ValidationStart::refused()
            : ValidationStart::unknown();
    }

    public function readValidation(string $validationId, string $sha256): ValidationRead
    {
        if ($this->deadline === null || $this->deadline->expired()) {
            return ValidationRead::later();
        }
        $policy = $this->context?->expectedPolicy;
        $certificate = $this->context?->expectedCertificateSha256;
        if ($policy === null || $policy === '' || $certificate === null || ! self::isSha256($certificate)) {
            return ValidationRead::unknown();
        }
        try {
            $reply = $this->client->getValidation($validationId, $sha256, $this->deadline);
        } catch (TransportFailure $failure) {
            return self::neverReached($failure) ? ValidationRead::later() : ValidationRead::unknown();
        } catch (InvalidArgumentException) {
            return ValidationRead::unknown();
        }
        if ($reply->kind === ReplyKind::Rejected && in_array($reply->status, [401, 403, 429, 503], true)) {
            return ValidationRead::later();
        }
        $report = $reply->value;
        if (! $reply->succeeded() || ! $report instanceof ValidationReport || $report->artifactSha256 !== $sha256) {
            return ValidationRead::unknown();
        }

        return match ($report->status) {
            'pending' => ValidationRead::running(),
            'failed' => ValidationRead::failed(),
            'completed' => $this->decided($report, $policy, $certificate),
            default => ValidationRead::unknown(),
        };
    }

    private function decided(ValidationReport $report, string $policy, string $certificate): ValidationRead
    {
        $decision = $report->decision;
        if (! in_array($decision, ['valid', 'invalid', 'indeterminate'], true) || $report->policy !== $policy) {
            return ValidationRead::unknown();
        }
        // A laboratory trust bundle never speaks for a Hub outside development and testing.
        if (str_starts_with(strtolower($report->trustBundleVersion), self::LABORATORY_PREFIX)
            && ! in_array($this->operatingMode->mode(), [Mode::Development, Mode::Testing], true)) {
            return ValidationRead::unknown();
        }
        $matches = [];
        foreach ($report->signatures as $signature) {
            if ($signature->signerCertificateSha256 === $certificate) {
                $matches[] = $signature;
            }
        }
        $entry = count($matches) === 1 ? $matches[0] : null;
        $signatureValid = $entry !== null && $entry->decision === 'valid';
        $policyPassed = $entry !== null && ($entry->checks['policy']['status'] ?? null) === 'passed';
        if ($decision === 'valid' && ! ($signatureValid && $policyPassed)) {
            return ValidationRead::unknown();
        }
        $dimensions = [];
        $codes = [];
        foreach ($entry === null ? [] : $entry->checks as $name => $check) {
            $dimensions[$name] = $check['status'];
            if ($check['code'] !== null && preg_match('/^[A-Z0-9_]{1,64}$/D', $check['code']) === 1) {
                $codes[] = $check['code'];
            }
        }

        return ValidationRead::decided($decision, $signatureValid, $entry !== null, $policyPassed, $dimensions,
            array_slice(array_values(array_unique($codes)), 0, 16), $report->artifactSha256, $report->trustBundleVersion);
    }

    private static function neverReached(TransportFailure $failure): bool
    {
        return in_array($failure->kind, [TransportFailureKind::ConnectFailed, TransportFailureKind::ConnectTimeout, TransportFailureKind::BudgetExhausted], true);
    }

    private static function isSha256(string $value): bool
    {
        return preg_match('/^[0-9a-f]{64}$/D', $value) === 1;
    }
}
