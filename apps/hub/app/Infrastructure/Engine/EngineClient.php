<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Infrastructure\Engine;

use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Sealing\Uuid;
use App\Infrastructure\Engine\Dto\CancelPreparationResponse;
use App\Infrastructure\Engine\Dto\Capabilities;
use App\Infrastructure\Engine\Dto\CertificateInfo;
use App\Infrastructure\Engine\Dto\CompletedPreparation;
use App\Infrastructure\Engine\Dto\CompletePreparationRequest;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\Dto\CreateValidationRequest;
use App\Infrastructure\Engine\Dto\EngineError;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Engine\Dto\ValidationAccepted;
use App\Infrastructure\Engine\Dto\ValidationReport;
use Closure;
use Illuminate\Support\Str;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;

/**
 * The typed Engine client of P1.5 (plan §16.2–16.3). It speaks only the operations the plan lists, validates every
 * response against the canonical schema before a DTO exists, and classifies the answer; it makes no domain decision.
 *
 * MVP-5 preparation adds completePreparation, createValidation and getValidation. Nothing calls them yet.
 *
 * Retries. State-changing calls (createPreparation, cancelPreparation, completePreparation, createValidation) are sent
 * exactly once per invocation; their retry and reconciliation belong to the dispatch protocol, which commits a row before
 * each send. A failure after the request may have left (timeout, reset, truncation, an Invalid or Undeclared answer) is
 * an unknown outcome, never a refusal. Safe reads and certificate inspection (no state effect) may be retried at most twice, only on a connect failure, 503 or
 * 429, honoring Retry-After, and never past the operation deadline.
 *
 * The client never opens a database transaction and must never be called inside one.
 */
final class EngineClient
{
    private const string API = 'engine/api.schema.json#/$defs/';

    private const string ERROR = 'errors.schema.json#/$defs/HttpError';

    private const int SAFE_RETRIES = 2;

    /** Declared error statuses per operation (OpenAPI), plus 429 with a valid body (plan §15.3, rate limiting). */
    private const array COMMON_ERRORS = [401, 403, 422, 429, 500];

    /** @var Closure(float): void */
    private readonly Closure $sleep;

    /** @param  (Closure(float): void)|null  $sleep  seconds; tests inject a recorder */
    public function __construct(
        private readonly EngineTransport $transport,
        private readonly SchemaValidator $schemas,
        private readonly EngineSettings $settings,
        ?Closure $sleep = null,
    ) {
        $this->sleep = $sleep ?? static function (float $seconds): void {
            usleep((int) ($seconds * 1_000_000));
        };
    }

    /** One send. The Idempotency-Key is the attempt's stable key (plan §15.3); the body is the canonical request. */
    public function createPreparation(
        CreatePreparationRequest $request,
        string $idempotencyKey,
        MonotonicDeadline $deadline,
        ?string $correlationId = null,
    ): EngineReply {
        $this->requireKey($idempotencyKey);
        $body = $request->canonicalJson();
        $this->requireValid('CreatePreparationRequest', $body);

        return $this->once('POST', '/v1/pdf/preparations', $body, $deadline, $this->settings->createTimeout,
            [201], [...self::COMMON_ERRORS, 409, 413, 503], 'Preparation', $correlationId, ['Idempotency-Key' => $idempotencyKey]);
    }

    public function getPreparation(string $preparationId, MonotonicDeadline $deadline, ?string $correlationId = null): EngineReply
    {
        return $this->safe('GET', $this->preparationPath($preparationId), null, $deadline, [200],
            [...self::COMMON_ERRORS, 404, 503], 'Preparation', $correlationId);
    }

    /** One send (DELETE is a state change): retried only by the A4b dispatch protocol. */
    public function cancelPreparation(string $preparationId, MonotonicDeadline $deadline, ?string $correlationId = null): EngineReply
    {
        return $this->once('DELETE', $this->preparationPath($preparationId), null, $deadline, EngineSettings::SHORT_TIMEOUT,
            [200], [...self::COMMON_ERRORS, 404, 409, 503], 'CancelPreparationResponse', $correlationId);
    }

    /** @param  string  $certificateDerBase64  already checked by CertificateInspector */
    public function inspectCertificate(string $certificateDerBase64, MonotonicDeadline $deadline, ?string $correlationId = null): EngineReply
    {
        $body = StrictJsonSerializer::object(['certificate_der_b64' => $certificateDerBase64]);
        $this->requireValid('InspectCertificateRequest', $body);

        return $this->safe('POST', '/v1/certificates/inspect', $body, $deadline, [200],
            [...self::COMMON_ERRORS, 413, 503], 'CertificateInfo', $correlationId);
    }

    /**
     * One send. A success is bound to what was asked: this preparation, this attempt and the Engine's artifact reference
     * for this preparation and digest. The same request may be sent again (the Engine is idempotent for it), but only
     * by a caller that recorded the first send; a different signature is never sent for the same attempt.
     */
    public function completePreparation(
        string $preparationId,
        CompletePreparationRequest $request,
        string $idempotencyKey,
        MonotonicDeadline $deadline,
        ?string $correlationId = null,
    ): EngineReply {
        $path = $this->preparationPath($preparationId).'/complete';
        $this->requireKey($idempotencyKey);
        $body = $request->canonicalJson();
        $this->requireValid('CompletePreparationRequest', $body);

        return $this->once('POST', $path, $body, $deadline, $this->settings->createTimeout,
            [200], [...self::COMMON_ERRORS, 404, 409, 410, 413, 503], 'CompletePreparationResponse', $correlationId,
            ['Idempotency-Key' => $idempotencyKey],
            static fn (object $value): bool => $value instanceof CompletedPreparation
                && $value->preparationId === $preparationId && $value->attemptId === $request->attemptId
                && $value->artifactRef === 'artifacts/'.$preparationId.'/'.$value->artifactSha256.'.bin');
    }

    /** One send. The contract declares no 409 here, so an idempotency conflict arrives as Undeclared. */
    public function createValidation(
        CreateValidationRequest $request,
        string $idempotencyKey,
        MonotonicDeadline $deadline,
        ?string $correlationId = null,
    ): EngineReply {
        $this->requireKey($idempotencyKey);
        $body = $request->canonicalJson();
        $this->requireValid('CreateValidationRequest', $body);

        return $this->once('POST', '/v1/pdf/validations', $body, $deadline, $this->settings->createTimeout,
            [202], [...self::COMMON_ERRORS, 413, 503], 'ValidationAccepted', $correlationId, ['Idempotency-Key' => $idempotencyKey]);
    }

    /** A safe read. A report about another validation or other bytes than asked is Invalid. */
    public function getValidation(
        string $validationId,
        string $expectedArtifactSha256,
        MonotonicDeadline $deadline,
        ?string $correlationId = null,
    ): EngineReply {
        if (! Uuid::isCanonical($validationId)) {
            throw new InvalidArgumentException('invalid validation id');
        }

        return $this->safe('GET', '/v1/pdf/validations/'.$validationId, null, $deadline, [200],
            [...self::COMMON_ERRORS, 404, 503], 'ValidationReport', $correlationId,
            static fn (object $value): bool => $value instanceof ValidationReport
                && $value->validationId === $validationId && $value->artifactSha256 === $expectedArtifactSha256);
    }

    public function capabilities(MonotonicDeadline $deadline, ?string $correlationId = null): EngineReply
    {
        return $this->safe('GET', '/v1/capabilities', null, $deadline, [200], self::COMMON_ERRORS, 'Capabilities', $correlationId);
    }

    /** Success means ready; NotReady is a 503 with a valid "not_ready" document. */
    public function readiness(MonotonicDeadline $deadline, ?string $correlationId = null): EngineReply
    {
        $correlationId ??= (string) Str::uuid7();
        $response = $this->transport->send('GET', '/health/ready', null, $deadline, EngineSettings::SHORT_TIMEOUT,
            ['X-Correlation-Id' => $correlationId]);
        $json = $this->parse($response);
        if ($json === null || ! $this->schemas->accepts(self::API.'Readiness', $json)) {
            return new EngineReply(ReplyKind::Invalid, $response->status, $correlationId);
        }
        $ready = $json->get('status') === 'ready';
        if ($response->status === 200 && $ready) {
            return new EngineReply(ReplyKind::Success, 200, $correlationId, $json);
        }
        if ($response->status === 503 && ! $ready) {
            return new EngineReply(ReplyKind::NotReady, 503, $correlationId, $json);
        }

        return new EngineReply(ReplyKind::Undeclared, $response->status, $correlationId);
    }

    /**
     * @param  list<int>  $successStatuses
     * @param  list<int>  $errorStatuses
     * @param  array<string, string>  $headers
     * @param  (Closure(object): bool)|null  $bound  whether the value answers this very request
     */
    private function once(
        string $method,
        string $path,
        #[SensitiveParameter] ?string $body,
        MonotonicDeadline $deadline,
        float $timeout,
        array $successStatuses,
        array $errorStatuses,
        string $schema,
        ?string $correlationId,
        array $headers = [],
        ?Closure $bound = null,
    ): EngineReply {
        $correlationId = $this->correlation($correlationId);
        $response = $this->transport->send($method, $path, $body, $deadline, $timeout,
            ['X-Correlation-Id' => $correlationId, ...$headers]);

        return $this->classify($response, $correlationId, $successStatuses, $errorStatuses, $schema, $bound);
    }

    /**
     * No state effect: at most SAFE_RETRIES more sends, on a connect failure, 503 or 429 only.
     *
     * @param  list<int>  $successStatuses
     * @param  list<int>  $errorStatuses
     * @param  (Closure(object): bool)|null  $bound
     */
    private function safe(
        string $method,
        string $path,
        ?string $body,
        MonotonicDeadline $deadline,
        array $successStatuses,
        array $errorStatuses,
        string $schema,
        ?string $correlationId,
        ?Closure $bound = null,
    ): EngineReply {
        $correlationId = $this->correlation($correlationId);
        $backoff = [0.2, 0.5];
        $pending = null;
        for ($attempt = 0; ; $attempt++) {
            $reply = null;
            try {
                $response = $this->transport->send($method, $path, $body, $deadline, EngineSettings::SHORT_TIMEOUT,
                    ['X-Correlation-Id' => $correlationId]);
                $reply = $this->classify($response, $correlationId, $successStatuses, $errorStatuses, $schema, $bound);
                $retryable = $reply->kind === ReplyKind::Rejected && in_array($reply->status, [429, 503], true);
                $wait = $reply->retryAfterSeconds ?? ($backoff[$attempt] ?? 0.5);
            } catch (TransportFailure $failure) {
                if (! in_array($failure->kind, [TransportFailureKind::ConnectFailed, TransportFailureKind::ConnectTimeout], true)) {
                    throw $failure;
                }
                $retryable = true;
                $wait = $backoff[$attempt] ?? 0.5;
                $pending = $failure;
            }
            if (! $retryable || $attempt >= self::SAFE_RETRIES || $wait >= $deadline->remaining()) {
                return $reply ?? throw ($pending ?? new TransportFailure(TransportFailureKind::Other));
            }
            ($this->sleep)($wait);
        }
    }

    /**
     * @param  list<int>  $successStatuses
     * @param  list<int>  $errorStatuses
     * @param  (Closure(object): bool)|null  $bound
     */
    private function classify(TransportResponse $response, string $correlationId, array $successStatuses, array $errorStatuses, string $schema, ?Closure $bound = null): EngineReply
    {
        $status = $response->status;
        $retryAfter = self::retryAfter($response);
        $declaredSuccess = in_array($status, $successStatuses, true);
        $declaredError = in_array($status, $errorStatuses, true);
        if (! $declaredSuccess && ! $declaredError) {
            return new EngineReply(ReplyKind::Undeclared, $status, $correlationId, retryAfterSeconds: $retryAfter);
        }
        $json = $this->parse($response);
        if ($json === null) {
            return new EngineReply(ReplyKind::Invalid, $status, $correlationId, retryAfterSeconds: $retryAfter);
        }
        if ($declaredSuccess) {
            if (! $this->schemas->accepts(self::API.$schema, $json)) {
                return new EngineReply(ReplyKind::Invalid, $status, $correlationId);
            }
            try {
                $value = match ($schema) {
                    'Preparation' => Preparation::fromValidated($json),
                    'CancelPreparationResponse' => CancelPreparationResponse::fromValidated($json),
                    'CertificateInfo' => CertificateInfo::fromValidated($json),
                    'Capabilities' => Capabilities::fromValidated($json),
                    'CompletePreparationResponse' => CompletedPreparation::fromValidated($json),
                    'ValidationAccepted' => ValidationAccepted::fromValidated($json),
                    'ValidationReport' => ValidationReport::fromValidated($json),
                    default => null,
                };
            } catch (Throwable) {
                return new EngineReply(ReplyKind::Invalid, $status, $correlationId);
            }

            return $value === null || ($bound !== null && ! $bound($value))
                ? new EngineReply(ReplyKind::Invalid, $status, $correlationId)
                : new EngineReply(ReplyKind::Success, $status, $correlationId, $value);
        }
        if (! $this->schemas->accepts(self::ERROR, $json)) {
            return new EngineReply(ReplyKind::Invalid, $status, $correlationId, retryAfterSeconds: $retryAfter);
        }
        $error = EngineError::fromValidated($json);
        // The Engine echoes the correlation id of the request; another id is not an answer to this request.
        if ($error->correlationId !== $correlationId) {
            return new EngineReply(ReplyKind::Invalid, $status, $correlationId, retryAfterSeconds: $retryAfter);
        }

        return new EngineReply(ReplyKind::Rejected, $status, $correlationId, error: $error, retryAfterSeconds: $retryAfter);
    }

    private function parse(TransportResponse $response): ?JsonObject
    {
        $type = $response->header('content-type');
        if ($type === null || preg_match('#^application/json(?:\s*;\s*charset=utf-8)?$#Di', trim($type)) !== 1) {
            return null;
        }
        try {
            $json = StrictJson::decode($response->body, JsonProfile::generic($this->settings->maxResponseBytes));
        } catch (StrictJsonException) {
            return null;
        }

        return $json instanceof JsonObject ? $json : null;
    }

    /** Delta-seconds only (an HTTP-date is ignored); never trusted beyond a day. */
    private static function retryAfter(TransportResponse $response): ?float
    {
        $value = $response->header('retry-after');
        if ($value === null || preg_match('/^[0-9]{1,6}$/D', trim($value)) !== 1) {
            return null;
        }

        return min((float) $value, 86400.0);
    }

    private function preparationPath(string $id): string
    {
        if (! Uuid::isCanonical($id)) {
            throw new InvalidArgumentException('invalid preparation id');
        }

        return '/v1/pdf/preparations/'.$id;
    }

    private function correlation(?string $given): string
    {
        if ($given !== null && ! Uuid::isCanonical($given)) {
            throw new InvalidArgumentException('invalid correlation id');
        }

        return $given ?? (string) Str::uuid7();
    }

    private function requireKey(string $idempotencyKey): void
    {
        if (preg_match('/^[A-Za-z0-9_-]{16,128}$/D', $idempotencyKey) !== 1) {
            throw new InvalidArgumentException('invalid idempotency key');
        }
    }

    private function requireValid(string $schema, #[SensitiveParameter] string $body): void
    {
        $json = StrictJson::decode($body, JsonProfile::generic(EngineSettings::MAX_REQUEST_BYTES));
        if (! $this->schemas->accepts(self::API.$schema, $json)) {
            throw new InvalidArgumentException('the request does not satisfy the canonical contract');
        }
    }
}
