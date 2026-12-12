<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Engine;

use App\Domain\DomainRefused;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Engine\Dto\Preparation;
use App\Infrastructure\Engine\EngineClient;
use App\Infrastructure\Engine\MonotonicDeadline;
use App\Infrastructure\Engine\ReplyKind;
use App\Infrastructure\Engine\TransportFailure;
use Illuminate\Database\Connection;
use LogicException;

final readonly class EngineObservations
{
    public function __construct(
        private Connection $database,
        private EngineClient $client,
        private AttemptOutcomes $outcomes,
        private IntegrityIncidents $incidents,
    ) {}

    /** Read and durably classify an observation before handing it back to the decision caller. */
    public function read(string $tenantId, string $attemptId, MonotonicDeadline $deadline): string
    {
        if ($this->database->transactionLevel() !== 0) {
            throw new LogicException('an Engine observation starts outside any decision transaction');
        }

        $start = Locks::decision($this->database, function () use ($tenantId, $attemptId): Row {
            return Row::of($this->database->selectOne(
                "SELECT preparation_id, i.restore_epoch, i.recovery_id, nextval('engine_observation_seq') AS seq
                 FROM engine_preparations p CROSS JOIN installation i
                 WHERE p.tenant_id = ? AND p.attempt_id = ? AND p.request_state = 'bound'
                    AND p.restore_epoch = i.restore_epoch AND i.service_state = 'serving'",
                [$tenantId, $attemptId],
            ) ?? throw DomainRefused::conflict('no current Engine binding'));
        });

        $answer = null;
        try {
            $reply = $this->client->getPreparation($start->string('preparation_id'), $deadline);
            $answer = $reply->value instanceof Preparation ? $reply->value : null;
            $outcome = match (true) {
                $answer !== null => 'observed',
                $reply->kind === ReplyKind::Rejected && $reply->status === 404 && $reply->error?->code === 'NOT_FOUND' => 'not_found',
                $reply->kind === ReplyKind::Rejected && in_array($reply->status, [429, 503], true) => 'unavailable',
                default => 'invalid',
            };
        } catch (TransportFailure) {
            $outcome = 'unavailable';
        }
        $response = $this->sequence();

        return Locks::decision($this->database, function () use ($tenantId, $attemptId, $start, $response, $answer, $outcome): string {
            $installation = Row::of($this->database->selectOne('SELECT restore_epoch, recovery_id, service_state FROM installation'));
            $epoch = $start->int('restore_epoch');
            if ($installation->int('restore_epoch') !== $epoch || $installation->nullableString('recovery_id') !== $start->nullableString('recovery_id')
                || $installation->string('service_state') !== 'serving' || $response <= $start->int('seq')) {
                throw DomainRefused::unavailable('Engine observation crossed a recovery boundary');
            }
            $this->database->selectOne('SELECT id FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenantId, $attemptId])
                ?? throw DomainRefused::notFound();
            $prep = Row::of($this->database->selectOne(
                'SELECT * FROM engine_preparations WHERE tenant_id = ? AND attempt_id = ? FOR NO KEY UPDATE',
                [$tenantId, $attemptId],
            ));

            return $this->record($prep, $start->int('seq'), $response, $outcome, $answer?->status, $answer);
        }, writeInstallation: true);
    }

    public function sequence(): int
    {
        return Row::of($this->database->selectOne("SELECT nextval('engine_observation_seq') AS seq"))->int('seq');
    }

    /** Caller holds L1 NKU, L8 and L10 and has validated the preparation and observation epochs. */
    public function record(Row $prep, int $request, int $response, string $outcome, ?string $status, ?Preparation $answer = null): string
    {
        $immutable = $answer === null ? [] : $this->immutableFields($answer);
        $fields = $this->differences($prep, $immutable);
        // A response naming another resource is binding evidence, but supplies no state of this preparation.
        if (in_array('preparation_id', $fields, true)) {
            $outcome = 'invalid';
            $status = null;
        }

        return $this->persist($prep, $request, $response, $outcome, $status, $immutable, $fields);
    }

    /** A 201 can diverge from Tx1 even when no preparation id or digests have been bound yet. */
    public function recordDivergentCreate(Row $prep, Row $attempt, int $request, int $response, Preparation $answer): void
    {
        $immutable = $this->immutableFields($answer);
        if ($prep->string('request_state') === 'bound') {
            $fields = $this->differences($prep, $immutable);
        } else {
            $fields = $this->differences($prep, array_diff_key($immutable, array_flip([
                'preparation_id', 'byte_range_digest_b64', 'signed_attributes_digest_b64', 'certificate_sha256', 'engine_created_at', 'expires_at',
            ])));
            if ($attempt->nullableString('certificate_sha256') !== $answer->certificateSha256) {
                $fields[] = 'certificate_sha256';
            }
            if (! $this->sameInstant($prep->string('requested_expires_at'), $answer->expiresAt)) {
                $fields[] = 'expires_at';
            }
        }
        $this->persist($prep, $request, $response, 'invalid', null, $immutable, $fields);
    }

    /**
     * @param  array<string, string>  $immutable
     * @param  list<string>  $fields
     */
    private function persist(Row $prep, int $request, int $response, string $outcome, ?string $status, array $immutable, array $fields): string
    {
        $tenantId = $prep->string('tenant_id');
        $attemptId = $prep->string('attempt_id');
        $epoch = $prep->int('restore_epoch');
        $id = Row::of($this->database->selectOne(
            'INSERT INTO engine_observations (tenant_id, attempt_id, restore_epoch, request_seq, response_seq, outcome, observed_status, immutable_fields_sha256)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id',
            [$tenantId, $attemptId, $epoch, $request, $response, $outcome, $status,
                $immutable === [] ? null : hash('sha256', json_encode($immutable, JSON_THROW_ON_ERROR))],
        ))->string('id');

        $state = $status ?? ($outcome === 'not_found' ? 'not_found' : null);
        if ($state !== null) {
            $this->summarize($tenantId, $attemptId, $epoch, $state, $id, $request, $response);
        }
        $this->detect($tenantId, $attemptId, $epoch, $state, $id, $request, $response, $fields);

        return $id;
    }

    /** @return array<string, string> */
    private function immutableFields(Preparation $answer): array
    {
        return [
            'preparation_id' => $answer->preparationId,
            'document_version_id' => $answer->documentVersionId,
            'document_sha256' => $answer->documentSha256,
            'byte_range_digest_b64' => $answer->byteRangeDigestBase64,
            'signed_attributes_digest_b64' => $answer->signedAttributesDigestBase64,
            'digest_algorithm' => $answer->digestAlgorithm,
            'signature_algorithm' => $answer->signatureAlgorithm,
            'certificate_sha256' => $answer->certificateSha256,
            'policy' => $answer->policy,
            'engine_created_at' => $answer->createdAt,
            'expires_at' => $answer->expiresAt,
        ];
    }

    /**
     * @param  array<string, string>  $immutable
     * @return list<string>
     */
    private function differences(Row $prep, array $immutable): array
    {
        $different = [];
        foreach ($immutable as $field => $value) {
            $expected = $prep->string($field);
            $matches = match ($field) {
                'expires_at', 'engine_created_at' => $this->sameInstant($expected, $value),
                default => hash_equals($expected, $value),
            };
            if (! $matches) {
                $different[] = $field;
            }
        }

        return $different;
    }

    private function sameInstant(string $expected, string $returned): bool
    {
        return Row::of($this->database->selectOne(
            'SELECT ?::timestamptz = ?::timestamptz AS same', [$expected, $returned],
        ))->bool('same');
    }

    private function summarize(string $tenant, string $attempt, int $epoch, string $state, string $id, int $request, int $response): void
    {
        $this->database->statement(
            'INSERT INTO engine_observation_state_summary AS s
                (tenant_id, attempt_id, restore_epoch, state, earliest_response_seq, earliest_witness_id, latest_request_seq, latest_witness_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (attempt_id, restore_epoch, state) DO UPDATE SET
                earliest_witness_id = CASE WHEN excluded.earliest_response_seq < s.earliest_response_seq THEN excluded.earliest_witness_id ELSE s.earliest_witness_id END,
                earliest_response_seq = least(excluded.earliest_response_seq, s.earliest_response_seq),
                latest_witness_id = CASE WHEN excluded.latest_request_seq > s.latest_request_seq THEN excluded.latest_witness_id ELSE s.latest_witness_id END,
                latest_request_seq = greatest(excluded.latest_request_seq, s.latest_request_seq)',
            [$tenant, $attempt, $epoch, $state, $response, $id, $request, $id],
        );
    }

    /** @param list<string> $fields */
    private function detect(string $tenant, string $attempt, int $epoch, ?string $state, string $id, int $request, int $response, array $fields): void
    {
        if ($state === null && $fields === []) {
            return;
        }
        $ordered = $state === null ? [] : $this->database->select(
            'SELECT state AS earlier, ?::text AS later, earliest_witness_id AS witness
             FROM engine_observation_state_summary WHERE tenant_id = ? AND attempt_id = ? AND restore_epoch = ? AND earliest_response_seq < ?
             UNION ALL
             SELECT ?::text, state, latest_witness_id
             FROM engine_observation_state_summary WHERE tenant_id = ? AND attempt_id = ? AND restore_epoch = ? AND latest_request_seq > ?
             ORDER BY earlier, later',
            [$state, $tenant, $attempt, $epoch, $request, $state, $tenant, $attempt, $epoch, $response],
        );
        $pairs = [];
        $hold = $fields !== [];
        foreach ($ordered as $candidate) {
            $row = Row::of($candidate);
            $earlier = $row->string('earlier');
            $later = $row->string('later');
            $kind = ObservationOrder::incident($earlier, $later);
            if ($kind !== null) {
                $pairs[] = [$kind, $earlier, $later, $row->string('witness')];
                $hold = $hold || $kind !== 'state_regression';
            }
        }
        $firstAbsence = $state === 'not_found' && $this->database->selectOne(
            "SELECT 1 FROM engine_observation_state_summary WHERE tenant_id = ? AND attempt_id = ? AND restore_epoch = ? AND state <> 'not_found' LIMIT 1",
            [$tenant, $attempt, $epoch],
        ) === null;
        if ($firstAbsence) {
            foreach ($ordered as $candidate) {
                $row = Row::of($candidate);
                if ($row->string('earlier') === 'not_found' && $row->string('later') === 'not_found') {
                    $pairs[] = ['unexplained_absence', 'not_found', 'not_found', $row->string('witness')];
                    break;
                }
            }
        }
        if ($hold || $firstAbsence) {
            $this->outcomes->requireReconciliation($tenant, $attempt, 'engine_observation');
        }

        $consumed = $this->database->selectOne(
            "SELECT 1 FROM local_authorizations WHERE tenant_id = ? AND attempt_id = ? AND status = 'consumed' LIMIT 1",
            [$tenant, $attempt],
        ) !== null;
        foreach ($pairs as [$kind, $earlier, $later, $witness]) {
            $global = $kind === 'state_regression';
            $discriminator = $global ? "$earlier:$later" : ($kind === 'unexplained_absence' ? 'absence' : 'reappearance');
            $this->incidents->record($kind, $discriminator, $global ? null : $tenant, $global ? null : $attempt, [$id, $witness], [
                'from_state' => $earlier, 'to_state' => $later, 'consumed_before_detection' => $consumed,
            ]);
        }
        foreach ($fields as $field) {
            $this->incidents->record('immutable_divergence', $field, $tenant, $attempt, [$id], [
                'field' => $field, 'consumed_before_detection' => $consumed,
            ]);
        }
        if ($fields !== []) {
            $this->escalateDivergence($tenant, $attempt, $id);
        }
    }

    private function escalateDivergence(string $tenant, string $attempt, string $id): void
    {
        // P1.5 has one configured Engine per installation. Preserve divergence evidence across incident clearance.
        $other = $this->database->selectOne(
            "SELECT e.observation_id FROM engine_incident_evidence e JOIN engine_integrity_incidents i ON i.id = e.incident_id
             WHERE i.kind = 'immutable_divergence' AND (i.tenant_id, i.attempt_id) <> (?, ?)
                 AND e.observation_id IS NOT NULL ORDER BY e.id LIMIT 1",
            [$tenant, $attempt],
        );
        if ($other !== null) {
            $this->incidents->record('immutable_divergence', 'multiple_attempts', null, null, [$id, Row::of($other)->string('observation_id')], []);
        }
    }
}
