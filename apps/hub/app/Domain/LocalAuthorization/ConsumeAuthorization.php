<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Jws\JwsRejection;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use App\Infrastructure\Cryptography\Jws\VerifiedJws;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Files\Checkpoints;
use Closure;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use LogicException;
use PDOException;
use Throwable;

/**
 * The atomic single use of a local authorization (plan §12). Nothing about persisted state is revealed before the
 * caller proves possession of a validly signed, currently trusted, persisted token. The replay identity is the
 * authenticated `jti` and the SHA-256 of the decoded payload, never the signature or the token bytes (RS-08). The
 * decision holds F0 shared through its database outcome, takes L0, L1, L3 … L11, samples one instant and only then
 * changes anything. The mutation is never retried; a COMMIT without an answer is resolved by reading.
 */
final readonly class ConsumeAuthorization
{
    /** Below the host's 10 s consume deadline (plan §12.2). */
    public const int RESPONSE_SECONDS = 8;

    private const float RESOLUTION_SECONDS = 3.0;

    private const string AUDIENCE = 'org.signport.nativehost';

    private const string RESPONSE_SCHEMA = 'authorization/api.schema.json#/$defs/ConsumeAuthorizationResponse';

    /** @param Closure(): Connection $resolution a new connection to the configured primary */
    public function __construct(
        private Connection $database,
        private Closure $resolution,
        private SigningKeyring $keys,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private TenantContext $tenancy,
        private AuthorizationRevocation $authorizations,
        private AttemptOutcomes $attempts,
        private AuditRecorder $audit,
        private StringEncrypter $encrypter,
        private SchemaValidator $schemas,
        private JwsVerifier $verifier,
        private DecisionClock $clock,
        private Checkpoints $checkpoints,
    ) {}

    /**
     * @param  MonotonicDeadline  $deadline  of the response, started with the request
     * @return string the exact response body
     *
     * @throws ConsumeRefused
     */
    public function consume(ConsumeRequest $request, MonotonicDeadline $deadline): string
    {
        $this->operatingMode->require(AuthorizationAction::Consume);
        try {
            $this->requireOpenService();
            $token = $this->authenticate($request);
            $marker = (string) Str::uuid();
            $outcome = $this->keys->decide(fn (): string|ConsumeRefused => $this->decide($request, $token, $marker, $deadline));
        } catch (ConsumeRefused $refused) {
            $outcome = $refused;
        } catch (PDOException) {
            // Before COMMIT: a lock or statement timeout, a deadlock or a lost connection. Nothing committed.
            $outcome = new ConsumeRefused(ConsumeRefusal::Unavailable, '0', 'database');
        }
        if ($outcome instanceof ConsumeRefused) {
            $this->auditRefusal($request, $outcome);
            throw $outcome;
        }

        return $outcome;
    }

    /** Phase 0: the installation serves and no global incident is uncleared. Repeated under L1. */
    private function requireOpenService(): void
    {
        $this->keys->requireReadableMetadata();
        if ($this->identity->current()->serviceState !== ServiceState::Serving
            || $this->database->selectOne("SELECT 1 FROM engine_integrity_incidents WHERE scope = 'global' AND status <> 'cleared' LIMIT 1") !== null) {
            throw new ConsumeRefused(ConsumeRefusal::Unavailable, '0', 'service_gate');
        }
    }

    /** Phases 1a to 1e. Every refusal here is the same 401. */
    private function authenticate(ConsumeRequest $request): VerifiedJws
    {
        try {
            $token = $this->verifier->verify($request->jws, fn (string $kid): ?Es256PublicKey => $this->keys->verificationKey($kid));
        } catch (JwsRejected $rejected) {
            throw new ConsumeRefused(ConsumeRefusal::Invalid, match ($rejected->reason) {
                JwsRejection::UnknownKey => '1c',
                JwsRejection::Signature => '1d',
                JwsRejection::PayloadJson, JwsRejection::ClaimsSchema => '1e',
                default => '1a',
            }, 'token');
        }
        $installation = $this->identity->current();
        $claims = $token->claims;
        if ($claims->iss !== $installation->issuerOrigin || $claims->instanceId !== $installation->instanceId
            || $claims->aud !== self::AUDIENCE || $claims->attemptId !== $request->attemptId
            || $claims->certificateSha256 !== $request->certificateSha256
            || $claims->signedAttributesDigestB64 !== $request->signedAttributesDigestB64) {
            throw new ConsumeRefused(ConsumeRefusal::Invalid, '1e', 'claims_or_echo');
        }

        return $token;
    }

    /** Inside decide(): one transaction and its outcome. */
    private function decide(ConsumeRequest $request, VerifiedJws $token, string $marker, MonotonicDeadline $deadline): string|ConsumeRefused
    {
        $this->database->beginTransaction();
        try {
            Locks::enter($this->database);
            // Captured on the connection that will change the row: a resolution must find the same history.
            $continuity = DatabaseContinuity::of($this->database);
            $outcome = $this->decideLocked($request, $token, $continuity, $marker);
            if ($outcome instanceof ConsumeRefused) {
                $this->database->commit(); // the refusal changed state

                return $outcome;
            }
            $this->checkpoints->reached('consume:decided');
        } catch (Throwable $failure) {
            $this->abandon();
            throw $failure;
        }
        try {
            $this->database->commit();
            $this->checkpoints->reached('consume:committed');
        } catch (Throwable) {
            // Sent, or possibly sent, and no answer: find out, never repeat.
            $this->abandon();
            $this->checkpoints->reached('consume:resolving');

            return $this->resolve($continuity, $token->claims->jti, $marker, $outcome, $deadline);
        }
        $this->clock->advance($outcome['micros']);

        return $deadline->expired()
            ? new ConsumeRefused(ConsumeRefusal::Unavailable, '3', 'consume_response_late', $outcome['id'], $outcome['tenant'])
            : $outcome['body'];
    }

    private function abandon(): void
    {
        try {
            $this->database->rollBack(0);
        } catch (Throwable) {
            // The server ends the transaction with the session.
        }
        $this->database->disconnect();
    }

    /**
     * L3 … L11, one decision instant, then every predicate in the order of plan §12.1. A refusal that changed state
     * is returned, so that the change commits; every other one is thrown and rolls back.
     *
     * @return ConsumeRefused|array{body: string, id: string, tenant: string, micros: int}
     */
    private function decideLocked(
        ConsumeRequest $request,
        VerifiedJws $token,
        DatabaseContinuity $continuity,
        string $marker,
    ): ConsumeRefused|array {
        $installation = $this->identity->current();
        if ($this->operatingMode->refusalReason(AuthorizationAction::Consume) !== null
            || $installation->serviceState !== ServiceState::Serving || $installation->restoreEpoch !== $continuity->restoreEpoch
            || ($installation->recoveryId ?? '') !== $continuity->recoveryId
            || $this->database->selectOne("SELECT 1 FROM engine_integrity_incidents WHERE scope = 'global' AND status <> 'cleared' LIMIT 1") !== null) {
            throw new ConsumeRefused(ConsumeRefusal::Unavailable, '0', 'service_gate');
        }
        $claims = $token->claims;

        // L3, and the tombstone again under the lock.
        $key = $this->database->selectOne('SELECT id FROM authorization_signing_keys WHERE kid = ?', [$token->kid]);
        $keyId = $key === null ? null : Row::of($key)->string('id');
        if ($keyId === null || $this->keys->lockVerificationKey($keyId) === null) {
            throw new ConsumeRefused(ConsumeRefusal::Invalid, '1c', 'key_not_trusted');
        }

        // 1f: the persisted authorization of exactly these claims. It only names what to lock.
        $found = $this->database->selectOne(
            'SELECT l.id, l.tenant_id, l.attempt_id, a.signing_request_id FROM local_authorizations l '
            .'JOIN signing_attempts a ON a.tenant_id = l.tenant_id AND a.id = l.attempt_id '
            .'WHERE l.jti = ? AND l.kid = ? AND l.signing_key_id = ? AND l.claims_sha256 = ?',
            [$claims->jti, $token->kid, $keyId, $token->claimsSha256()],
        ) ?? throw new ConsumeRefused(ConsumeRefusal::Invalid, '1f', 'not_persisted');
        $found = Row::of($found);
        $id = $found->string('id');
        $tenant = $found->string('tenant_id');
        $attempt = $found->string('attempt_id');

        // L3 again: the key of the accepted selection of the request, if it was issued under one. Judged at 2g.
        $selection = $this->database->selectOne(
            "SELECT signing_key_id FROM selection_authorizations WHERE tenant_id = ? AND signing_request_id = ? AND status = 'accepted'",
            [$tenant, $found->string('signing_request_id')],
        );
        $selectionKeyId = $selection === null ? null : Row::of($selection)->nullableString('signing_key_id');
        $selectionKeyUsable = $selectionKeyId === null || $this->keys->lockUsableKey($selectionKeyId);

        // L4 … L6: locked here, judged in its place (2e).
        try {
            $membershipId = $this->tenancy->requireActiveMembership(new Actor($tenant, $claims->userId))->id;
        } catch (DomainRefused) {
            $membershipId = null;
        }
        $application = $this->database->selectOne(
            'SELECT p.status FROM application_signing_requests a JOIN applications p ON p.tenant_id = a.tenant_id AND p.id = a.application_id '
            .'WHERE a.tenant_id = ? AND a.request_id = ? FOR SHARE OF p',
            [$tenant, $found->string('signing_request_id')],
        );
        $applicationActive = $application === null || Row::of($application)->string('status') === 'active';
        $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$tenant, $found->string('signing_request_id')]);
        $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenant, $attempt]);
        $this->database->select('SELECT 1 FROM consents WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$tenant, $attempt]);
        $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$tenant, $attempt]);
        $this->database->select('SELECT 1 FROM local_authorizations WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenant, $id]);

        // t_d, after the last lock, with the row every predicate reads.
        $row = Row::of($this->database->selectOne(
            'WITH d AS (SELECT clock_timestamp() AS t) '
            .'SELECT d.t::text AS instant, (extract(epoch FROM d.t) * 1000000)::bigint AS instant_micros, '
            .'l.status, l.restore_epoch, l.manifest_sha256, d.t < l.issued_at AS regressed, d.t >= l.not_before AS started, '
            .'d.t < l.expires_at AS running, '
            .'a.status AS attempt_status, a.integrity_hold, a.restore_epoch AS attempt_epoch, a.integrity_generation, '
            .'d.t < a.expires_at AS unexpired, r.status AS request_status, r.signer_membership_id, '
            .'c.manifest_sha256 AS consent_sha256, c.restore_epoch AS consent_epoch, c.withdrawn_at IS NOT NULL AS withdrawn, '
            ."convert_from(c.manifest_enc, 'UTF8') AS manifest_enc, p.request_state, coalesce(d.t < p.expires_at, false) AS preparation_running "
            .'FROM d CROSS JOIN local_authorizations l '
            .'JOIN signing_attempts a ON a.tenant_id = l.tenant_id AND a.id = l.attempt_id '
            .'LEFT JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'AND r.document_version_id = a.document_version_id '
            .'LEFT JOIN consents c ON c.tenant_id = a.tenant_id AND c.attempt_id = a.id '
            .'LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
            .'AND p.signing_request_id = a.signing_request_id AND p.document_version_id = a.document_version_id '
            .'WHERE l.tenant_id = ? AND l.id = ?',
            [$tenant, $id],
        ));
        $instant = $row->string('instant');
        $refuse = static fn (ConsumeRefusal $refusal, string $phase, string $reason): ConsumeRefused => new ConsumeRefused($refusal, $phase, $reason, $id, $tenant);

        if ($row->string('status') === 'consumed') {
            throw $refuse(ConsumeRefusal::Replay, '2a', 'consumed');
        }
        if ($row->string('status') === 'revoked') {
            throw $refuse(ConsumeRefusal::Revoked, '2b', 'revoked');
        }
        if ($row->bool('regressed')) {
            throw $refuse(ConsumeRefusal::Unavailable, '2c', 'clock_regression');
        }
        if ($row->string('status') === 'expired') {
            throw $refuse(ConsumeRefusal::Expired, '2d', 'expired');
        }
        if (! $row->bool('running')) {
            $this->authorizations->expire($tenant, $attempt, $instant);

            return $refuse(ConsumeRefusal::Expired, '2d', 'expired');
        }
        if (! $row->bool('started')) {
            throw $refuse(ConsumeRefusal::Expired, '2d', 'not_yet_valid');
        }
        if ($membershipId === null) {
            $this->authorizations->ofAuthorization($tenant, $id, AuthorizationRevocationReason::AuthorityRevoked, $instant);

            return $refuse(ConsumeRefusal::Revoked, '2e', 'authority_revoked');
        }
        if ($row->int('restore_epoch') !== $installation->restoreEpoch) {
            $this->authorizations->ofAuthorization($tenant, $id, AuthorizationRevocationReason::RestoreRecovery, $instant);

            return $refuse(ConsumeRefusal::AttemptNotActive, '2f', 'restore_epoch');
        }
        if ($row->string('attempt_status') !== 'awaiting_signature' || ! $row->bool('unexpired') || $row->bool('integrity_hold')
            || $row->int('attempt_epoch') !== $installation->restoreEpoch
            || $row->int('integrity_generation') !== $installation->integrityGeneration
            || $this->attempts->hasUnclearedIncident($tenant, $attempt)) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2g', 'attempt_not_eligible');
        }
        if (! $selectionKeyUsable) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2g', 'selection_key_not_usable');
        }
        if (! $applicationActive) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2h', 'application_not_active');
        }
        if ($row->nullableString('request_status') !== 'open' || $row->nullableString('signer_membership_id') !== $membershipId) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2h', 'request_not_eligible');
        }
        if ($row->nullableString('consent_sha256') === null || $row->bool('withdrawn')
            || $row->int('consent_epoch') !== $installation->restoreEpoch) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2i', 'no_consent');
        }
        if (! $this->consentIntact($row)) {
            $this->attempts->openIncident($tenant, $attempt, 'consent_integrity');
            $this->audit->record(AuditEvent::AuthorizationIntegrityFailed, ActorType::Capability, $attempt,
                ['reason' => 'consent_damaged'], null, $tenant, 'refused', 'ATTEMPT_NOT_ACTIVE');

            return $refuse(ConsumeRefusal::AttemptNotActive, '2i', 'consent_damaged');
        }
        if ($row->nullableString('request_state') !== 'bound' || ! $row->bool('preparation_running')) {
            throw $refuse(ConsumeRefusal::AttemptNotActive, '2j', 'preparation_not_eligible');
        }

        // Phase 3. The statement repeats the state and refuses a clock that stepped back since t_d.
        $consumed = $this->database->selectOne(
            "UPDATE local_authorizations SET status = 'consumed', consumed_at = ?::timestamptz, consume_request_id = ?, "
            .'sealed_response = NULL, sealed_response_key_id = NULL '
            ."WHERE tenant_id = ? AND id = ? AND status = 'issued' AND expires_at > ?::timestamptz AND clock_timestamp() >= ?::timestamptz "
            .'RETURNING to_char(consumed_at AT TIME ZONE \'UTC\', \'YYYY-MM-DD"T"HH24:MI:SS"Z"\') AS at',
            [$instant, $marker, $tenant, $id, $instant, $instant],
        );
        $signing = $this->database->update(
            "UPDATE signing_attempts SET status = 'signing', state_version = state_version + 1 "
            ."WHERE tenant_id = ? AND id = ? AND status = 'awaiting_signature'",
            [$tenant, $attempt],
        );
        if ($consumed === null || $signing !== 1) {
            throw new LogicException('a locked authorization could not be consumed');
        }
        $body = JsonObject::fromMap([
            'authorization_id' => $id, 'attempt_id' => $attempt, 'jti' => $claims->jti, 'status' => 'consumed',
            'consumed_at' => Row::of($consumed)->string('at'),
        ]);
        if (! $this->schemas->accepts(self::RESPONSE_SCHEMA, $body)) {
            throw new LogicException('the consume response does not satisfy its contract');
        }
        $this->audit->record(AuditEvent::AuthorizationConsumed, ActorType::Capability, $id, [
            'attempt_id' => $attempt, 'jti' => $claims->jti, 'phase' => '3',
            ...($request->sourcePrefix === null ? [] : ['source_prefix' => $request->sourcePrefix]),
        ], null, $tenant);

        return ['body' => Jcs::canonicalize($body), 'id' => $id, 'tenant' => $tenant, 'micros' => $row->int('instant_micros')];
    }

    private function consentIntact(Row $row): bool
    {
        $sha256 = $row->string('consent_sha256');
        if ($sha256 !== $row->string('manifest_sha256')) {
            return false;
        }
        try {
            $canonical = $this->encrypter->decryptString($row->string('manifest_enc'));

            return hash('sha256', $canonical) === $sha256
                && StrictJson::decode($canonical, JsonProfile::generic(1 << 16)) instanceof JsonObject;
        } catch (DecryptException|StrictJsonException) {
            return false;
        }
    }

    /**
     * What happened to a COMMIT that got no answer (plan §12.2): a read on a new connection, under F0 (still held),
     * L0, L1 and the row lock, which waits for the original transaction to end. Success only for this execution's
     * marker, in the same database history, while still usable.
     *
     * @param  array{body: string, id: string, tenant: string, micros: int}  $decided
     */
    private function resolve(
        DatabaseContinuity $original,
        string $jti,
        string $marker,
        array $decided,
        MonotonicDeadline $deadline,
    ): string|ConsumeRefused {
        $refuse = static fn (ConsumeRefusal $refusal, string $reason): ConsumeRefused => new ConsumeRefused($refusal, '3', $reason, $decided['id'], $decided['tenant']);
        $window = new MonotonicDeadline(min(self::RESOLUTION_SECONDS, $deadline->remaining()));
        $database = null;
        try {
            if ($window->expired()) {
                return $refuse(ConsumeRefusal::Unavailable, 'consume_outcome_unknown');
            }
            $database = ($this->resolution)();
            $database->beginTransaction();
            $milliseconds = max(1, (int) ($window->remaining() * 1000));
            $database->select("SELECT set_config('lock_timeout', ?, true), set_config('statement_timeout', ?, true)",
                [(string) min(2000, $milliseconds), (string) $milliseconds]);
            $database->select('SELECT pg_advisory_xact_lock_shared(?)', [Locks::L0]);
            $database->select('SELECT 1 FROM installation FOR SHARE');
            $found = $database->selectOne(
                'SELECT status, consume_request_id::text AS marker, clock_timestamp() < expires_at AS usable '
                .'FROM local_authorizations WHERE jti = ? FOR NO KEY UPDATE',
                [$jti],
            );
            $now = DatabaseContinuity::of($database);
        } catch (Throwable) {
            return $refuse(ConsumeRefusal::Unavailable, 'consume_outcome_unknown');
        } finally {
            // A failed statement leaves the session holding its locks until it is rolled back.
            try {
                $database?->rollBack();
            } catch (Throwable) {
                // The connection is already gone, and its locks with it.
            }
            $database?->disconnect();
        }
        if ($found === null || ! $now->equals($original) || $window->expired()) {
            return $refuse(ConsumeRefusal::Unavailable, 'consume_outcome_unknown');
        }
        $row = Row::of($found);
        if ($row->string('status') !== 'consumed') {
            return $refuse(ConsumeRefusal::Unavailable, 'consume_not_committed');
        }
        if ($row->nullableString('marker') !== $marker) {
            return $refuse(ConsumeRefusal::Replay, 'consumed_by_another');
        }
        $this->clock->advance($decided['micros']);

        return $row->bool('usable') && ! $deadline->expired() ? $decided['body']
            : $refuse(ConsumeRefusal::Unavailable, 'consume_response_late');
    }

    /** Best effort, after the outcome (plan §11): an unavailable database leaves only the operational log. */
    private function auditRefusal(ConsumeRequest $request, ConsumeRefused $refused): void
    {
        $unknown = $refused->reason === 'consume_outcome_unknown';
        try {
            $this->database->transaction(function () use ($request, $refused, $unknown): void {
                $this->audit->record(
                    $unknown ? AuditEvent::AuthorizationConsumeOutcomeUnknown : AuditEvent::AuthorizationConsumeRefused,
                    ActorType::Capability, $refused->authorizationId, [
                        'phase' => $refused->phase, 'reason' => $refused->reason,
                        ...($request->sourcePrefix === null ? [] : ['source_prefix' => $request->sourcePrefix]),
                    ], null, $refused->tenantId, $unknown ? 'unknown' : 'refused', $refused->refusal->value,
                );
            });
        } catch (Throwable) {
            logger()->warning('consume refusal not audited', ['code' => $refused->refusal->value, 'reason' => $refused->reason]);
        }
    }
}
