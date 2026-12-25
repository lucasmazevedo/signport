<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\DomainRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\OperatingMode;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\CertificateInspector;
use App\Infrastructure\Engine\CertificateRefused;
use App\Infrastructure\Engine\Dto\CreatePreparationRequest;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Str;
use InvalidArgumentException;

/**
 * StartAttempt, Tx1 (plan §15.3): one transaction creates the attempt (`preparing`) and its Engine reservation with the
 * persisted request material, the stable Engine idempotency key and T0. Nothing is sent here: the create goes out only
 * through {@see EngineDispatcher}, after its claim has committed. The certificate is described by the Engine before
 * the transaction (outside any lock); the Hub does not parse it.
 */
final readonly class StartAttempt
{
    /** Below this there is no time left to consent and sign (seconds). */
    private const int SHORTEST_LIFETIME = 60;

    public function __construct(
        private Connection $database,
        private TenantContext $tenancy,
        private OperatingMode $operatingMode,
        private CertificateInspector $inspector,
        private RequestMaterial $material,
        private EngineTiming $timing,
        private Checkpoints $checkpoints,
        private IntegrityIncidents $incidents,
    ) {}

    /**
     * @param  list<string>  $chainDerBase64  ordered, as the Engine expects it
     * @return string the attempt id
     *
     * @throws CertificateRefused the certificate could not be described or does not match
     */
    public function start(Actor $actor, string $requestId, string $certificateDerBase64, array $chainDerBase64, string $origin): string
    {
        $this->operatingMode->require(AuthorizationAction::StartAttempt);
        if (preg_match('#\Ahttps://[a-z0-9.-]{1,240}(:[0-9]{1,5})?\z#D', $origin) !== 1) {
            throw new InvalidArgumentException('the origin is not an https origin');
        }
        CertificateInspector::chain($chainDerBase64);
        $info = $this->inspector->inspect($certificateDerBase64, new MonotonicDeadline(30.0));
        if (preg_match('/\A[A-Za-z0-9_-]{1,32}\z/D', $info->keyAlgorithm) !== 1 || $info->keySizeBits < 1 || $info->keySizeBits > 65535) {
            throw new CertificateRefused('invalid_engine_response');
        }
        // A controlled label (plan §18.2.1): no subject text, no issuer text until an operator list exists.
        $label = sprintf('%s %d certificate • issued by unlisted CA • fingerprint %s', $info->keyAlgorithm, $info->keySizeBits, substr($info->certificateSha256, 0, 16));
        $sealed = $this->material->seal($certificateDerBase64, $chainDerBase64);

        try {
            $attemptId = Locks::decision($this->database, fn (): string => $this->reserve(
                $actor, $requestId, $info->certificateSha256, $label, $origin, $certificateDerBase64, $chainDerBase64, $sealed,
            ));
        } catch (QueryException $failure) {
            // The one-active-attempt index: another attempt of this request is already running.
            throw $failure->getCode() === '23505' ? DomainRefused::conflict('the request already has an active attempt') : $failure;
        }
        $this->checkpoints->reached('engine.after_reserve');

        return $attemptId;
    }

    /** @param  list<string>  $chain */
    private function reserve(Actor $actor, string $requestId, string $certificateSha256, string $label, string $origin, string $certificate, array $chain, string $sealed): string
    {
        $membership = $this->tenancy->requireActiveMembership($actor);
        $request = Row::of($this->database->selectOne(
            'SELECT status, document_version_id, policy FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ? FOR SHARE',
            [$actor->tenantId, $requestId, $membership->id],
        ) ?? throw DomainRefused::notFound());
        if ($request->string('status') !== 'open') {
            throw DomainRefused::conflict('the signing request is not open');
        }
        $version = Row::of($this->database->selectOne(
            'SELECT storage_ref, sha256 FROM document_versions WHERE tenant_id = ? AND id = ? AND immutable_at IS NOT NULL',
            [$actor->tenantId, $request->string('document_version_id')],
        ) ?? throw DomainRefused::notFound());
        $installation = Row::of($this->database->selectOne('SELECT service_state, restore_epoch, integrity_generation FROM installation'));
        if ($installation->string('service_state') !== 'serving') {
            throw DomainRefused::unavailable('the installation is recovering');
        }
        // Issuance takes FOR NO KEY UPDATE on this same request. Under our share lock a new
        // selection cannot race the decision to reserve. Legacy requests have no selection history.
        $selection = $this->database->selectOne(
            'SELECT 1 FROM selection_authorizations WHERE tenant_id = ? AND signing_request_id = ?',
            [$actor->tenantId, $requestId],
        );
        if ($selection !== null) {
            $this->database->selectOne(
                'SELECT 1 FROM selection_authorizations a '
                .'JOIN selection_receipts r USING (tenant_id, signing_request_id, jti) '
                .'JOIN installation i ON i.instance_id = a.instance_id AND i.restore_epoch = a.restore_epoch AND i.issuer_origin = a.origin '
                ."WHERE a.tenant_id = ? AND a.signing_request_id = ? AND a.status = 'accepted' "
                .'AND a.origin = ? AND r.certificate_sha256 = ?',
                [$actor->tenantId, $requestId, $origin, $certificateSha256],
            ) ?? throw DomainRefused::conflict('the selection does not authorize this certificate');
        }
        if ($this->incidents->globalGateClosed()) {
            throw DomainRefused::unavailable('an Engine integrity incident is open');
        }
        // T0 and the deadline, in whole seconds so that the body's expires_at is exactly the stored one. An invitation's
        // own deadline also bounds the attempt, so nothing later (issuance, consumption, admission) outlives it.
        $times = Row::of($this->database->selectOne(
            "WITH t AS (SELECT date_trunc('second', clock_timestamp()) AS t0), e AS (SELECT t0, least(t0 + make_interval(secs => ?), "
            ."(SELECT date_trunc('second', expires_at) FROM application_signing_requests WHERE tenant_id = ? AND request_id = ?)) AS ends FROM t) "
            .'SELECT t0, ends AS expires, extract(epoch FROM ends - t0)::int AS lifetime, '
            ."to_char(ends AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_rfc3339 FROM e",
            [$this->timing->lifetime, $actor->tenantId, $requestId],
        ));
        if ($times->int('lifetime') < min(self::SHORTEST_LIFETIME, $this->timing->lifetime)) {
            throw DomainRefused::conflict('the signing request is about to expire');
        }
        $attemptId = (string) Str::uuid7();
        $key = 'att-'.str_replace('-', '', $attemptId);
        $body = new CreatePreparationRequest(
            $request->string('document_version_id'), $version->string('storage_ref'), $version->string('sha256'),
            $certificate, $chain, $request->string('policy'), 'SHA-256', 'RSA_PKCS1_V1_5', $times->string('expires_rfc3339'),
        );
        $this->database->insert(
            'INSERT INTO signing_attempts (id, tenant_id, signing_request_id, document_version_id, restore_epoch, integrity_generation, '
            ."status, certificate_sha256, certificate_label, origin, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'preparing', ?, ?, ?, ?)",
            [$attemptId, $actor->tenantId, $requestId, $request->string('document_version_id'), $installation->int('restore_epoch'),
                $installation->int('integrity_generation'), $certificateSha256, $label, $origin, $times->string('expires')],
        );
        $this->database->insert(
            'INSERT INTO engine_preparations (attempt_id, tenant_id, signing_request_id, document_version_id, restore_epoch, engine_idempotency_key, '
            .'request_state, request_body_sha256, request_material_enc, storage_ref, document_sha256, policy, digest_algorithm, signature_algorithm, '
            ."requested_expires_at, first_requested_at) VALUES (?, ?, ?, ?, ?, ?, 'reserved', ?, decode(?, 'base64'), ?, ?, ?, 'SHA-256', 'RSA_PKCS1_V1_5', ?, ?)",
            [$attemptId, $actor->tenantId, $requestId, $request->string('document_version_id'), $installation->int('restore_epoch'), $key,
                $body->bodySha256(), base64_encode($sealed), $version->string('storage_ref'), $version->string('sha256'),
                $request->string('policy'), $times->string('expires'), $times->string('t0')],
        );

        return $attemptId;
    }
}
