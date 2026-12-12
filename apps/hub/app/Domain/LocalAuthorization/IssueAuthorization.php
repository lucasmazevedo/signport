<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Engine\EngineObservations;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\Installation;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\LocalAuthorization\Secrets\SecretStore;
use App\Domain\Signatures\Purpose;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Base64\StrictBase64Url;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Json\JsonObject;
use App\Infrastructure\Cryptography\Json\JsonProfile;
use App\Infrastructure\Cryptography\Json\StrictJson;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\JwsIssuanceFailed;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Jws\JwsSigner;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use App\Infrastructure\Cryptography\Sealing\ResponseSealer;
use App\Infrastructure\Cryptography\Sealing\SealingContext;
use App\Infrastructure\Cryptography\Sealing\SealingFailure;
use App\Infrastructure\Cryptography\Sealing\SealingKey;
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
use SensitiveParameter;
use Throwable;

/**
 * Issuance of a single-use local authorization and the replay of its response (plan §11, §15.1). Every bound value
 * comes from persisted rows. The order is fixed: a fresh Engine observation outside any transaction, then F0 shared
 * held through the database outcome, then L0, L1, L2 … L11 (§12.3), one decision instant, every predicate, and only
 * then the signature.
 */
final readonly class IssueAuthorization
{
    public const int DEFAULT_TTL = 120;

    private const float ENGINE_SECONDS = 5.0;

    private const string METHOD = 'POST';

    private const string PATH = '/api/v1/local/authorizations';

    private const string RESPONSE_SCHEMA = 'authorization/api.schema.json#/$defs/IssueAuthorizationResponse';

    /** @param Closure(): EngineObservations $observations built on first use: it needs the Engine configuration */
    public function __construct(
        private Connection $database,
        private SigningKeyring $keys,
        private SecretStore $secrets,
        private Closure $observations,
        private AttemptSigner $signers,
        private TenantContext $tenancy,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private AuthorizationRevocation $authorizations,
        private AuditRecorder $audit,
        private StringEncrypter $encrypter,
        private SchemaValidator $schemas,
        private JwsSigner $signer,
        private JwsVerifier $verifier,
        private ResponseSealer $sealer,
        private DecisionClock $clock,
        private Checkpoints $checkpoints,
        private int $ttl,
    ) {
        if ($ttl < 30 || $ttl > 300) {
            throw new LogicException('the authorization lifetime is 30 to 300 seconds');
        }
    }

    /**
     * @param  string  $userId  the authenticated user of the session
     * @param  string|null  $clientKey  the Idempotency-Key header, already validated
     * @return string the exact response body
     *
     * @throws IssuanceRefused
     */
    public function issue(string $userId, string $attemptId, #[SensitiveParameter] ?string $clientKey): string
    {
        $this->operatingMode->require(AuthorizationAction::Issue);
        try {
            [$tenantId, $membershipId, $requestId] = $this->signers->of($userId, $attemptId);
        } catch (DomainRefused) {
            throw new IssuanceRefused(IssuanceRefusal::NotFound, 'not_visible');
        }
        $request = new IssuanceRequest($userId, $tenantId, $membershipId, $requestId, $attemptId, $clientKey, hash('sha256', Jcs::canonicalize(JsonObject::fromMap([
            'scope' => 'issue', 'tenant_id' => $tenantId, 'membership_id' => $membershipId, 'method' => self::METHOD, 'path' => self::PATH,
            'body' => JsonObject::fromMap(['attempt_id' => $attemptId]),
        ]))));
        try {
            $continuity = $this->identity->current();
            // A different request under a known key is refused before any state is revealed.
            $replay = $clientKey !== null && $this->keys->decide(fn (): bool => $this->record($request) !== null);
            $observation = $this->observe($request, $replay);
            $outcome = $this->keys->decide(fn (): string|IssuanceRefused => Locks::decision(
                $this->database,
                fn (): string|IssuanceRefused => $this->decideLocked($request, $continuity, $observation),
            ));
        } catch (PDOException $failure) {
            // Includes a lock or statement timeout, a deadlock and a COMMIT whose outcome is unknown.
            $outcome = new IssuanceRefused(
                $failure->getCode() === '23505' ? IssuanceRefusal::Conflict : IssuanceRefusal::Unavailable,
                'database',
            );
        } catch (IssuanceRefused $refused) {
            $outcome = $refused;
        } catch (IssuanceIntegrityFailure $failure) {
            $this->auditRefusal($request, AuditEvent::AuthorizationIntegrityFailed, 'INTERNAL_ERROR', $failure->reason);
            throw $failure;
        }
        if ($outcome instanceof IssuanceRefused) {
            $this->auditRefusal($request, AuditEvent::AuthorizationIssueRefused, $outcome->refusal->value, $outcome->reason);
            throw $outcome;
        }

        return $outcome;
    }

    /** A fresh Engine observation, persisted by the §17.3 path. @return string its id */
    private function observe(IssuanceRequest $request, bool $replay): string
    {
        try {
            return ($this->observations)()->read($request->tenantId, $request->attemptId, new MonotonicDeadline(self::ENGINE_SECONDS));
        } catch (DomainRefused $refused) {
            throw new IssuanceRefused(match (true) {
                $refused->refusal->value !== 'conflict' => IssuanceRefusal::Unavailable,
                $replay => IssuanceRefusal::Conflict,
                default => IssuanceRefusal::AttemptNotActive,
            }, 'no_observation');
        }
    }

    /**
     * The idempotency record of this client key, under every secret a live record may name. Refuses a different
     * request under the same key.
     */
    private function record(IssuanceRequest $request, bool $lock = false): ?Row
    {
        $hashes = $this->secrets->hashes((string) $request->clientKey);
        $values = [$request->tenantId, $request->membershipId];
        foreach ($hashes as $secretId => $hash) {
            array_push($values, $secretId, $hash);
        }
        $found = $this->database->selectOne(
            "SELECT id, request_fingerprint, authorization_id FROM idempotency_records WHERE scope = 'issue' AND tenant_id = ? AND membership_id = ? AND expires_at > clock_timestamp() AND ("
            .implode(' OR ', array_fill(0, count($hashes), '(hmac_key_id = ? AND key_hash = ?)')).') ORDER BY id LIMIT 1'
            .($lock ? ' FOR NO KEY UPDATE' : ''),
            $values,
        );
        if ($found === null) {
            return null;
        }
        $row = Row::of($found);

        return hash_equals($row->string('request_fingerprint'), $request->fingerprint) ? $row
            : throw new IssuanceRefused(IssuanceRefusal::IdempotencyConflict, 'fingerprint');
    }

    /**
     * L2. Returns the earlier record of this key, or inserts one for this request.
     *
     * @return array{?Row, ?string} the earlier record, or the id of the new one
     */
    private function claim(IssuanceRequest $request): array
    {
        if ($request->clientKey === null) {
            return [null, null];
        }
        $record = $this->record($request, lock: true);
        if ($record !== null) {
            return [$record, null];
        }
        $hashes = $this->secrets->hashes($request->clientKey);
        // A record past its 24 hours no longer is this key's identity; it would block the unique key.
        foreach ($hashes as $secretId => $hash) {
            $this->database->delete(
                "DELETE FROM idempotency_records WHERE scope = 'issue' AND tenant_id = ? AND membership_id = ? "
                .'AND hmac_key_id = ? AND key_hash = ? AND expires_at <= clock_timestamp()',
                [$request->tenantId, $request->membershipId, $secretId, $hash],
            );
        }
        $id = (string) Str::uuid7();
        $inserted = $this->database->affectingStatement(
            'INSERT INTO idempotency_records (id, scope, tenant_id, membership_id, hmac_key_id, key_hash, request_fingerprint, expires_at) '
            ."VALUES (?, 'issue', ?, ?, ?, ?, ?, clock_timestamp() + interval '24 hours') "
            .'ON CONFLICT (scope, membership_id, hmac_key_id, key_hash) DO NOTHING',
            [$id, $request->tenantId, $request->membershipId, array_key_first($hashes), reset($hashes), $request->fingerprint],
        );

        // A concurrent request with the same key committed first: its record is now visible.
        return $inserted === 1 ? [null, $id]
            : [$this->record($request, lock: true) ?? throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'idempotency'), null];
    }

    private function decideLocked(IssuanceRequest $request, Installation $continuity, string $observation): string|IssuanceRefused
    {
        [$earlier, $recordId] = $this->claim($request);

        return $earlier === null
            ? $this->issueLocked($request, $continuity, $observation, $recordId)
            : $this->replayLocked($request, $continuity, $observation, $earlier);
    }

    private function issueLocked(IssuanceRequest $request, Installation $continuity, string $observation, ?string $recordId): string
    {
        [$keyId, $key] = $this->keys->lockSigningKey(); // L3
        $this->requireMembership($request, IssuanceRefusal::NotFound);
        $context = $this->lockContext($request);
        $installation = $this->requireServing(AuthorizationAction::Issue, $continuity);
        $this->refuseIncident($request);

        $row = $context->row;
        if ($row->string('request_status') !== 'open') {
            throw new IssuanceRefused(IssuanceRefusal::AttemptNotActive, 'request_not_open');
        }
        if ($row->string('status') === 'awaiting_consent') {
            throw new IssuanceRefused(IssuanceRefusal::ConsentRequired, 'no_consent');
        }
        if ($row->string('status') !== 'awaiting_signature' || ! $row->bool('unexpired') || $row->bool('integrity_hold')
            || $row->int('restore_epoch') !== $installation->restoreEpoch
            || $row->int('integrity_generation') !== $installation->integrityGeneration
            || in_array('consumed', $context->authorizationStatuses, true)) {
            throw new IssuanceRefused(IssuanceRefusal::AttemptNotActive, 'attempt_not_eligible');
        }
        $consent = $this->consent($context, IssuanceRefusal::ConsentRequired);
        $this->requirePreparation($context);
        $this->requireFreshObservation($request, $observation, IssuanceRefusal::PreparationExpired);
        $instant = $row->int('instant_micros');
        if ($instant < $context->newestIssuedMicros || $this->clock->regressed($instant)) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'clock_regression');
        }

        // Plan §9.3: whole seconds, and never past the preparation or the attempt.
        $issuedAt = $row->int('instant_second');
        $byPreparation = $row->int('preparation_end') - 30;
        $byAttempt = $row->int('attempt_end') - 10;
        $expiresAt = min($issuedAt + $this->ttl, $byPreparation, $byAttempt);
        if ($expiresAt - $issuedAt < 30) {
            throw $byPreparation <= $byAttempt
                ? new IssuanceRefused(IssuanceRefusal::PreparationExpired, 'preparation_too_short')
                : new IssuanceRefused(IssuanceRefusal::AttemptNotActive, 'attempt_too_short');
        }

        $authorizationId = (string) Str::uuid7();
        $jti = (string) Str::uuid();
        $claims = $this->claims($installation, $request, $row, $consent, $jti, $issuedAt, $expiresAt);
        try {
            $jws = $this->signer->sign($claims, $key);
        } catch (JwsIssuanceFailed) {
            throw new IssuanceIntegrityFailure('claims_rejected');
        }
        $claimsSha256 = hash('sha256', StrictBase64Url::decode(explode('.', $jws)[1]));
        $body = JsonObject::fromMap([
            'authorization_id' => $authorizationId, 'attempt_id' => $request->attemptId, 'jws' => $jws, 'kid' => $key->kid,
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', $expiresAt), 'consent' => $consent,
        ]);
        if (! $this->schemas->accepts(self::RESPONSE_SCHEMA, $body)) {
            throw new IssuanceIntegrityFailure('response_contract');
        }
        $response = Jcs::canonicalize($body);

        $sealed = null;
        $sealingKeyId = null;
        if ($recordId !== null) {
            $sealingKey = $this->secrets->activeSealingKey();
            $sealingKeyId = $sealingKey->id;
            $sealed = base64_encode($this->sealer->seal($response, $this->sealingContext(
                $installation, $row->int('restore_epoch'), $authorizationId, $jti, $request, $recordId,
            ), $sealingKey));
        }

        // t_d, once, for every timestamp this decision records (plan §9.3): the superseded rows' and issued_at.
        $decision = Row::of($this->database->selectOne(
            'SELECT d.t::text AS instant, (extract(epoch FROM d.t) * 1000000)::bigint AS micros FROM (SELECT clock_timestamp() AS t) AS d',
        ));
        $this->authorizations->supersede($request->tenantId, $request->attemptId, $request->userId, $decision->string('instant'));
        // The guarded INSERT: bounded signing time, and no clock step back since t_s or t_d.
        $inserted = $this->database->affectingStatement(
            'INSERT INTO local_authorizations (id, tenant_id, attempt_id, restore_epoch, jti, signing_key_id, kid, claims_sha256, '
            .'manifest_sha256, status, issued_at, not_before, expires_at, sealed_response, sealed_response_key_id) '
            ."SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued', d.t, to_timestamp(?), to_timestamp(?), decode(?, 'base64'), ? "
            .'FROM (SELECT ?::timestamptz AS t) AS d WHERE clock_timestamp() >= d.t AND d.t >= ?::timestamptz '
            ."AND d.t < ?::timestamptz + interval '5 seconds' AND d.t <= to_timestamp(?) - interval '20 seconds'",
            [$authorizationId, $request->tenantId, $request->attemptId, $row->int('restore_epoch'), $jti, $keyId, $key->kid, $claimsSha256,
                $row->string('manifest_sha256'), $issuedAt, $expiresAt, $sealed, $sealingKeyId,
                $decision->string('instant'), $row->string('instant'), $row->string('instant'), $expiresAt],
        );
        if ($inserted !== 1) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'decision_window');
        }
        if ($recordId !== null) {
            $this->database->update('UPDATE idempotency_records SET authorization_id = ?, response_status = 201 WHERE tenant_id = ? AND id = ?',
                [$authorizationId, $request->tenantId, $recordId]);
        }
        $this->audit->record(AuditEvent::AuthorizationIssued, ActorType::User, $authorizationId, [
            'attempt_id' => $request->attemptId, 'jti' => $jti, 'kid' => $key->kid, 'claims_sha256' => $claimsSha256,
            'manifest_sha256' => $row->string('manifest_sha256'),
        ], $request->userId, $request->tenantId);
        $this->clock->advance($decision->int('micros'));
        $this->checkpoints->reached('issue:decided');

        return $response;
    }

    /** The replay path: the original bytes, only while a new issuance would still be allowed (plan §15.1). */
    private function replayLocked(
        IssuanceRequest $request,
        Installation $continuity,
        string $observation,
        Row $record,
    ): string|IssuanceRefused {
        $authorizationId = $record->nullableString('authorization_id')
            ?? throw new IssuanceRefused(IssuanceRefusal::Conflict, 'no_authorization');
        $keyId = Row::of($this->database->selectOne(
            'SELECT signing_key_id FROM local_authorizations WHERE tenant_id = ? AND id = ? AND attempt_id = ?',
            [$request->tenantId, $authorizationId, $request->attemptId],
        ) ?? throw new IssuanceRefused(IssuanceRefusal::Conflict, 'no_authorization'))->string('signing_key_id');
        $originalKey = $this->keys->lockVerificationKey($keyId) // L3, the original key
            ?? throw new IssuanceRefused(IssuanceRefusal::Conflict, 'key_not_trusted');
        $this->requireMembership($request, IssuanceRefusal::Conflict);
        $context = $this->lockContext($request);
        $authorization = Row::of($this->database->selectOne(
            'SELECT status, restore_epoch, jti, kid, claims_sha256, manifest_sha256, sealed_response_key_id, '
            ."encode(sealed_response, 'base64') AS sealed, extract(epoch FROM expires_at)::bigint AS expires_second, "
            .'(extract(epoch FROM issued_at) * 1000000)::bigint AS issued_micros, '
            .'?::timestamptz >= not_before AS started, ?::timestamptz < expires_at AS running '
            .'FROM local_authorizations WHERE tenant_id = ? AND id = ?',
            [$context->row->string('instant'), $context->row->string('instant'), $request->tenantId, $authorizationId],
        ));

        $installation = $this->requireServing(AuthorizationAction::Replay, $continuity);
        $row = $context->row;
        if ($installation->restoreEpoch !== $authorization->int('restore_epoch')
            || $row->int('integrity_generation') !== $installation->integrityGeneration) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'stale_generation');
        }
        $this->refuseIncident($request);
        if ($row->string('request_status') !== 'open' || $row->string('status') !== 'awaiting_signature' || ! $row->bool('unexpired')
            || $row->bool('integrity_hold') || $row->int('restore_epoch') !== $installation->restoreEpoch) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'not_eligible');
        }
        $this->consent($context, IssuanceRefusal::Conflict);
        if ($row->nullableString('manifest_sha256') !== $authorization->string('manifest_sha256')) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'consent_changed');
        }
        $this->requirePreparation($context, IssuanceRefusal::Conflict);
        if ($row->int('preparation_end') < $authorization->int('expires_second')) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'preparation_too_short');
        }
        $this->requireFreshObservation($request, $observation, IssuanceRefusal::Conflict);
        if ($authorization->string('status') !== 'issued' || ! $authorization->bool('started')) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'not_issued');
        }
        if (! $authorization->bool('running')) {
            // The refusal changes state, so it is returned and the change commits (plan §10).
            $this->authorizations->expire($request->tenantId, $request->attemptId, $row->string('instant'));

            return new IssuanceRefused(IssuanceRefusal::Conflict, 'expired');
        }
        if ($row->int('instant_micros') < $authorization->int('issued_micros')) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'clock_regression');
        }
        $sealed = $authorization->nullableString('sealed') ?? throw new IssuanceRefused(IssuanceRefusal::Conflict, 'no_stored_response');

        $response = $this->open((string) base64_decode($sealed, true), $this->sealingContext(
            $installation, $authorization->int('restore_epoch'), $authorizationId, $authorization->string('jti'), $request, $record->string('id'),
        ));
        if ($response === null || ! $this->isTheResponseOf($response, $authorization, $authorizationId, $request, $originalKey)) {
            $this->authorizations->ofAuthorization($request->tenantId, $authorizationId, AuthorizationRevocationReason::Security,
                $row->string('instant'));
            $this->audit->record(AuditEvent::SecretOpenFailed, ActorType::System, $authorizationId,
                ['attempt_id' => $request->attemptId], null, $request->tenantId, 'refused', null, false, 'authorization');

            return new IssuanceRefused(IssuanceRefusal::Conflict, 'stored_response_invalid');
        }
        $this->checkpoints->reached('replay:decided');

        return $response;
    }

    private function open(string $envelope, SealingContext $context): ?string
    {
        try {
            return $this->sealer->open($envelope, $context, fn (string $id): ?SealingKey => $this->secrets->sealingKey($id));
        } catch (SealingFailure) {
            return null;
        }
    }

    /** The AEAD authenticates the bytes; this checks what they mean (plan §15.1). */
    private function isTheResponseOf(
        #[SensitiveParameter] string $response,
        Row $authorization,
        string $authorizationId,
        IssuanceRequest $request,
        Es256PublicKey $originalKey,
    ): bool {
        try {
            $body = StrictJson::decode($response, JsonProfile::generic(1 << 16));
            if (! $body instanceof JsonObject || ! $this->schemas->accepts(self::RESPONSE_SCHEMA, $body)) {
                return false;
            }
            $jws = $body->get('jws');
            if (! is_string($jws)) {
                return false;
            }
            $verified = $this->verifier->verify($jws, fn (string $kid): ?Es256PublicKey => $kid === $originalKey->kid ? $originalKey : null);
        } catch (StrictJsonException|JwsRejected) {
            return false;
        }
        $consent = $body->get('consent');

        return $consent instanceof JsonObject
            && $body->get('authorization_id') === $authorizationId
            && $body->get('attempt_id') === $request->attemptId
            && $body->get('kid') === $authorization->string('kid') && $originalKey->kid === $authorization->string('kid')
            && $body->get('expires_at') === gmdate('Y-m-d\TH:i:s\Z', $authorization->int('expires_second'))
            && $verified->claimsSha256() === $authorization->string('claims_sha256')
            && $verified->claims->jti === $authorization->string('jti')
            && $verified->claims->attemptId === $request->attemptId
            && $verified->claims->exp === $authorization->int('expires_second')
            && $verified->claims->consentManifestSha256 === $authorization->string('manifest_sha256')
            && $verified->claims->consent instanceof JsonObject
            && Jcs::canonicalize($consent) === Jcs::canonicalize($verified->claims->consent);
    }

    private function requireMembership(IssuanceRequest $request, IssuanceRefusal $refusal): void
    {
        try {
            $membership = $this->tenancy->requireActiveMembership(new Actor($request->tenantId, $request->userId));
        } catch (DomainRefused) {
            throw new IssuanceRefused($refusal, 'inactive_authority');
        }
        if ($membership->id !== $request->membershipId) {
            throw new IssuanceRefused($refusal, 'inactive_authority');
        }
    }

    /** L7, L8, L9, L10, L11, and only then the decision instant. */
    private function lockContext(IssuanceRequest $request): IssuanceContext
    {
        $tenant = $request->tenantId;
        $attempt = $request->attemptId;
        $this->database->select('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$tenant, $request->requestId]);
        $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenant, $attempt]);
        $this->database->select('SELECT 1 FROM consents WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$tenant, $attempt]);
        $this->database->select('SELECT 1 FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR SHARE', [$tenant, $attempt]);
        $authorizations = $this->database->select(
            'SELECT status, (extract(epoch FROM issued_at) * 1000000)::bigint AS issued_micros FROM local_authorizations '
            .'WHERE tenant_id = ? AND attempt_id = ? ORDER BY id FOR NO KEY UPDATE',
            [$tenant, $attempt],
        );
        $row = Row::of($this->database->selectOne(
            'WITH d AS (SELECT clock_timestamp() AS t) '
            .'SELECT d.t::text AS instant, (extract(epoch FROM d.t) * 1000000)::bigint AS instant_micros, '
            .'floor(extract(epoch FROM d.t))::bigint AS instant_second, '
            .'a.status, a.integrity_hold, a.restore_epoch, a.integrity_generation, a.origin, a.certificate_sha256, '
            .'d.t < a.expires_at AS unexpired, floor(extract(epoch FROM a.expires_at))::bigint AS attempt_end, '
            .'r.id AS request_id, r.status AS request_status, r.purpose_code, r.signer_membership_id, '
            .'v.id AS version_id, v.document_id, v.sha256, v.immutable_at IS NOT NULL AS immutable, '
            .'c.manifest_sha256, c.restore_epoch AS consent_epoch, c.withdrawn_at IS NOT NULL AS withdrawn, '
            ."convert_from(c.manifest_enc, 'UTF8') AS manifest_enc, "
            .'p.request_state, p.preparation_id, p.certificate_sha256 AS preparation_certificate, p.document_sha256, '
            .'p.signed_attributes_digest_b64, p.digest_algorithm, p.signature_algorithm, '
            .'coalesce(d.t < p.expires_at, false) AS preparation_running, '
            .'coalesce(floor(extract(epoch FROM p.expires_at))::bigint, 0) AS preparation_end '
            .'FROM d CROSS JOIN signing_attempts a '
            .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'AND r.document_version_id = a.document_version_id '
            .'JOIN document_versions v ON v.tenant_id = a.tenant_id AND v.id = a.document_version_id '
            .'LEFT JOIN consents c ON c.tenant_id = a.tenant_id AND c.attempt_id = a.id '
            .'LEFT JOIN engine_preparations p ON p.tenant_id = a.tenant_id AND p.attempt_id = a.id '
            .'AND p.signing_request_id = a.signing_request_id AND p.document_version_id = a.document_version_id '
            .'WHERE a.tenant_id = ? AND a.id = ? AND r.signer_membership_id = ?',
            [$tenant, $attempt, $request->membershipId],
        ) ?? throw new IssuanceRefused(IssuanceRefusal::NotFound, 'not_visible'));
        $statuses = [];
        $newest = 0;
        foreach ($authorizations as $found) {
            $authorization = Row::of($found);
            $statuses[] = $authorization->string('status');
            $newest = max($newest, $authorization->int('issued_micros'));
        }

        return new IssuanceContext($row, $statuses, $newest);
    }

    private function requireServing(AuthorizationAction $action, Installation $continuity): Installation
    {
        $reason = $this->operatingMode->refusalReason($action);
        if ($reason !== null) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'gate');
        }
        $installation = $this->identity->current();
        if ($installation->serviceState !== ServiceState::Serving || $installation->restoreEpoch !== $continuity->restoreEpoch
            || $installation->recoveryId !== $continuity->recoveryId) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'recovery');
        }

        return $installation;
    }

    /** A global incident closes the service; an attempt incident refuses that attempt. */
    private function refuseIncident(IssuanceRequest $request): void
    {
        $found = $this->database->selectOne(
            "SELECT scope FROM engine_integrity_incidents WHERE status <> 'cleared' AND (scope = 'global' OR (tenant_id = ? AND attempt_id = ?)) "
            ."ORDER BY scope = 'global' DESC LIMIT 1",
            [$request->tenantId, $request->attemptId],
        );
        if ($found !== null) {
            $global = Row::of($found)->string('scope') === 'global';
            throw new IssuanceRefused($global ? IssuanceRefusal::Unavailable : IssuanceRefusal::Conflict, 'integrity_incident');
        }
    }

    /** The recorded manifest, only while it is intact: its hash is recomputed after decryption. */
    private function consent(IssuanceContext $context, IssuanceRefusal $refusal): JsonObject
    {
        $row = $context->row;
        $sha256 = $row->nullableString('manifest_sha256');
        $encrypted = $row->nullableString('manifest_enc');
        if ($sha256 === null || $encrypted === null || $row->bool('withdrawn') || $row->int('consent_epoch') !== $row->int('restore_epoch')) {
            throw new IssuanceRefused($refusal, 'no_consent');
        }
        try {
            $canonical = $this->encrypter->decryptString($encrypted);
            $manifest = hash('sha256', $canonical) === $sha256 ? StrictJson::decode($canonical, JsonProfile::generic(1 << 16)) : null;
        } catch (DecryptException|StrictJsonException) {
            $manifest = null;
        }

        return $manifest instanceof JsonObject ? $manifest
            : throw new IssuanceRefused(IssuanceRefusal::Conflict, 'consent_damaged');
    }

    private function requirePreparation(IssuanceContext $context, IssuanceRefusal $expired = IssuanceRefusal::PreparationExpired): void
    {
        $row = $context->row;
        if ($row->nullableString('request_state') !== 'bound' || ! $row->bool('immutable')
            || $row->nullableString('preparation_certificate') !== $row->nullableString('certificate_sha256')
            || $row->nullableString('document_sha256') !== $row->string('sha256')) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'preparation_not_bound');
        }
        if (! $row->bool('preparation_running')) {
            throw new IssuanceRefused($expired, 'preparation_expired');
        }
    }

    /**
     * The observation of this request says `prepared`, and nothing ordered after it or overlapping it says
     * otherwise. An unavailable reading contradicts nothing.
     */
    private function requireFreshObservation(IssuanceRequest $request, string $observation, IssuanceRefusal $expired): void
    {
        $mine = Row::of($this->database->selectOne(
            'SELECT outcome, observed_status, request_seq FROM engine_observations WHERE id = ? AND tenant_id = ? AND attempt_id = ?',
            [$observation, $request->tenantId, $request->attemptId],
        ));
        if (in_array($mine->string('outcome'), ['unavailable', 'invalid'], true)) {
            throw new IssuanceRefused(IssuanceRefusal::Unavailable, 'engine_unavailable');
        }
        if ($mine->nullableString('observed_status') === 'expired') {
            throw new IssuanceRefused($expired, 'engine_expired');
        }
        $contradicted = $this->database->selectOne(
            'SELECT 1 FROM engine_observations WHERE tenant_id = ? AND attempt_id = ? AND response_seq > ? '
            ."AND outcome <> 'unavailable' AND (outcome <> 'observed' OR observed_status IS DISTINCT FROM 'prepared') LIMIT 1",
            [$request->tenantId, $request->attemptId, $mine->int('request_seq')],
        );
        if ($mine->string('outcome') !== 'observed' || $mine->nullableString('observed_status') !== 'prepared' || $contradicted !== null) {
            throw new IssuanceRefused(IssuanceRefusal::Conflict, 'engine_not_prepared');
        }
    }

    /** Claims from persisted rows only, and the consistency rules that the schema cannot express. */
    private function claims(
        Installation $installation,
        IssuanceRequest $request,
        Row $row,
        JsonObject $consent,
        string $jti,
        int $issuedAt,
        int $expiresAt,
    ): JsonObject {
        $purpose = Purpose::from($row->string('purpose_code'))->label();
        $instance = $consent->get('instance');
        $document = $consent->get('document');
        $certificate = $consent->get('certificate');
        if (! $instance instanceof JsonObject || ! $document instanceof JsonObject || ! $certificate instanceof JsonObject
            || $instance->get('instance_id') !== $installation->instanceId || $instance->get('origin') !== $installation->issuerOrigin
            || $document->get('document_sha256') !== $row->string('sha256')
            || $certificate->get('certificate_sha256') !== $row->string('certificate_sha256')
            || $consent->get('purpose') !== $purpose) {
            throw new IssuanceIntegrityFailure('consent_inconsistent');
        }

        // `origin` derives from the configured issuer origin (plan §13); an attempt recorded for another is inconsistent.
        if ($row->string('origin') !== $installation->issuerOrigin) {
            throw new IssuanceIntegrityFailure('origin_inconsistent');
        }

        return JsonObject::fromMap([
            'iss' => $installation->issuerOrigin,
            'aud' => 'org.signport.nativehost',
            'iat' => $issuedAt,
            'nbf' => $issuedAt,
            'exp' => $expiresAt,
            'jti' => $jti,
            'instance_id' => $installation->instanceId,
            'tenant_id' => $request->tenantId,
            'user_id' => $request->userId,
            'transaction_id' => $row->string('request_id'),
            'attempt_id' => $request->attemptId,
            'preparation_id' => $row->string('preparation_id'),
            'origin' => $installation->issuerOrigin,
            'document' => JsonObject::fromMap([
                'document_id' => $row->string('document_id'),
                'version_id' => $row->string('version_id'),
                'document_sha256' => $row->string('sha256'),
            ]),
            'certificate_sha256' => $row->string('certificate_sha256'),
            'signed_attributes_digest_b64' => $row->string('signed_attributes_digest_b64'),
            'digest_algorithm' => $row->string('digest_algorithm'),
            'signature_algorithm' => $row->string('signature_algorithm'),
            'purpose' => $purpose,
            'consent' => $consent,
            'consent_manifest_sha256' => $row->string('manifest_sha256'),
        ]);
    }

    private function sealingContext(
        Installation $installation,
        int $restoreEpoch,
        string $authorizationId,
        string $jti,
        IssuanceRequest $request,
        string $recordId,
    ): SealingContext {
        return new SealingContext($installation->instanceId, $restoreEpoch, $authorizationId, $jti,
            $request->tenantId, $request->membershipId, $recordId);
    }

    /** Best effort, after the rollback (plan §11): an unavailable database leaves only the operational log. */
    private function auditRefusal(IssuanceRequest $request, AuditEvent $event, string $code, string $reason): void
    {
        try {
            $this->database->transaction(function () use ($request, $event, $code, $reason): void {
                $this->audit->record($event, ActorType::User, $request->attemptId,
                    ['reason' => $reason], $request->userId, $request->tenantId, 'refused', $code);
            });
        } catch (Throwable) {
            logger()->warning('issuance refusal not audited', ['code' => $code, 'reason' => $reason]);
        }
    }
}
