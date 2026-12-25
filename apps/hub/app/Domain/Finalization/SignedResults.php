<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Finalization;

use App\Domain\Applications\ApplicationAccess;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Applications\Scope;
use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Documents\VersionContent;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\ServiceState;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SignerAccess;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Storage\SignedArtifactStorage;
use App\Infrastructure\Storage\StorageProblem;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Database\Connection;

/**
 * Who may see the outcome of a signing request, and what they see: the assigned signer (only the request bound to
 * them), a member of the owning tenant's library, the application that created the request, and, for metadata only,
 * the developer of the workspace of that application. A door only returns a `ResultRef`; every read decides the
 * authority again, under locks held until it commits. A signed file is served only when it was published, the request
 * is closed with a signed attempt, no incident is open, and the stored bytes still match their size and SHA-256.
 */
final readonly class SignedResults
{
    private const string EVENTS = "'signature.result_received', 'signature.completed', 'signature.validated', 'signature.published', 'signature.failed', 'signature.held'";

    public function __construct(
        private Connection $database,
        private SignerAccess $signer,
        private TenantContext $tenancy,
        private SignedArtifactStorage $storage,
        private AuditRecorder $audit,
        private AttemptOutcomes $outcomes,
        private InstallationIdentity $identity,
        private ApplicationAccess $access,
        private DeveloperAccess $developers,
    ) {}

    public function forSigner(string $userId, string $requestId): ResultRef
    {
        // Active user, tenant and membership, and the request bound to that membership: the narrow access of MVP-4a.
        $this->signer->find($userId, $requestId);
        $tenantId = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId]) ?? throw DomainRefused::notFound())->string('tenant_id');

        return new ResultRef($tenantId, $requestId, 'signer', $userId);
    }

    /** A member with library access of the tenant that owns the request. */
    public function forLibrary(Actor $actor, string $requestId): ResultRef
    {
        $this->tenancy->requireLibraryAccess($actor);
        $this->database->selectOne('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ?', [$actor->tenantId, $requestId]) ?? throw DomainRefused::notFound();

        return new ResultRef($actor->tenantId, $requestId, 'library', $actor->userId);
    }

    /** The application that created the request, and no other. */
    public function forApplication(string $tenantId, string $applicationId, string $requestId): ResultRef
    {
        $this->database->selectOne(
            'SELECT 1 FROM application_signing_requests WHERE tenant_id = ? AND application_id = ? AND request_id = ?',
            [$tenantId, $applicationId, $requestId],
        ) ?? throw DomainRefused::notFound();

        return new ResultRef($tenantId, $requestId, 'application', $applicationId);
    }

    /** The developer of the workspace, for a request that an application of the workspace created. */
    public function forConsole(string $tenantId, string $developerId, string $requestId): ResultRef
    {
        // A request of an application: an invitation made in the App is not the Console's to see.
        $this->database->selectOne('SELECT 1 FROM application_signing_requests WHERE tenant_id = ? AND request_id = ? AND application_id IS NOT NULL', [$tenantId, $requestId])
            ?? throw DomainRefused::notFound();

        return new ResultRef($tenantId, $requestId, 'console', $developerId);
    }

    /** The outcome without the file, authorized again in the transaction that reads it. */
    public function view(ResultRef $ref, ?ApplicationIdentity $who = null): SignedResult
    {
        return Locks::decision($this->database, function () use ($ref, $who): SignedResult {
            $this->reauthorize($ref, $who, metadata: true);

            return $this->read($ref);
        });
    }

    private function read(ResultRef $ref): SignedResult
    {
        $row = $this->database->selectOne(
            'SELECT r.id, r.status, r.purpose_code, v.version_number, d.id AS document_id, d.file_name, '
            ."to_char(i.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, COALESCE(i.expires_at <= clock_timestamp(), false) AS lapsed, "
            .'s.id AS attempt_id, s.status AS attempt_status, s.failure_code AS attempt_failure, f.state AS finalization, '
            .'a.size_bytes, a.published_at IS NOT NULL AS published, '
            ."to_char(a.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS published_at "
            .'FROM signing_requests r '
            .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
            .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
            .'LEFT JOIN application_signing_requests i ON i.tenant_id = r.tenant_id AND i.request_id = r.id '
            .'LEFT JOIN LATERAL (SELECT id, status, failure_code FROM signing_attempts WHERE tenant_id = r.tenant_id AND signing_request_id = r.id ORDER BY id DESC LIMIT 1) s ON true '
            .'LEFT JOIN signing_finalizations f ON f.tenant_id = r.tenant_id AND f.attempt_id = s.id '
            .'LEFT JOIN signed_artifacts a ON a.tenant_id = r.tenant_id AND a.attempt_id = s.id '
            .'WHERE r.tenant_id = ? AND r.id = ?',
            [$ref->tenantId, $ref->requestId],
        ) ?? throw DomainRefused::notFound();
        $found = Row::of($row);
        $state = ResultState::of($found->string('status'), $found->bool('lapsed'), $found->nullableString('attempt_status'), $found->nullableString('attempt_failure'), $found->nullableString('finalization'));
        // The file is offered only when it can be served: an open incident of its attempt closes it, as the download does.
        $available = $state === 'signed' && $found->bool('published')
            && ! $this->outcomes->hasUnclearedIncident($ref->tenantId, $found->string('attempt_id'));

        return new SignedResult(
            $found->string('id'), $ref->tenantId, $found->string('document_id'), $found->string('file_name'), $found->int('version_number'),
            Purpose::tryFrom($found->string('purpose_code'))?->label() ?? 'Assinatura', $state, $found->nullableString('expires_at'),
            $available, $available ? $found->int('size_bytes') : null, $available ? $found->nullableString('published_at') : null,
            $found->nullableString('attempt_id') === null ? null : $this->validation($ref->tenantId, $found->string('attempt_id')),
            $this->timeline($ref->tenantId, $ref->requestId),
        );
    }

    /**
     * The signed bytes, or a refusal. "Not found" for anything not published; "unavailable" when the installation is
     * recovering, an incident is open, or the stored file no longer matches its record (the file is never served).
     */
    public function content(ResultRef $ref, ?ApplicationIdentity $who = null, string $phase = 'download'): VersionContent
    {
        // What the client declared it asks the bytes for. It is recorded, and proves nothing about a person's gesture.
        if (! in_array($phase, ['preview', 'download'], true)) {
            throw new \InvalidArgumentException('unknown phase of a read');
        }

        return Locks::decision($this->database, function () use ($ref, $who, $phase): VersionContent {
            // Read under L0: recovery takes it exclusively, so it cannot begin while these bytes are read.
            if ($this->identity->current()->serviceState !== ServiceState::Serving) {
                throw DomainRefused::unavailable('the installation is recovering');
            }
            // A reference says who asked, not that they still may: decided again and locked until the commit.
            $this->reauthorize($ref, $who);
            $this->database->selectOne('SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? FOR SHARE', [$ref->tenantId, $ref->requestId])
                ?? throw DomainRefused::notFound();
            $row = $this->database->selectOne(
                'SELECT a.attempt_id, a.storage_ref, a.sha256, a.size_bytes, v.version_number, d.file_name '
                .'FROM signing_requests r JOIN signing_attempts s ON s.tenant_id = r.tenant_id AND s.signing_request_id = r.id AND s.status = \'signed\' '
                .'JOIN signed_artifacts a ON a.tenant_id = s.tenant_id AND a.attempt_id = s.id AND a.published_at IS NOT NULL '
                .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
                .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
                ."WHERE r.tenant_id = ? AND r.id = ? AND r.status = 'closed' FOR SHARE OF s",
                [$ref->tenantId, $ref->requestId],
            ) ?? throw DomainRefused::notFound();
            $found = Row::of($row);
            if ($this->outcomes->hasUnclearedIncident($ref->tenantId, $found->string('attempt_id'))) {
                throw DomainRefused::unavailable('the result is under review');
            }
            try {
                $bytes = $this->storage->read($found->string('storage_ref'), $found->string('sha256'), $found->int('size_bytes'));
            } catch (StorageProblem $problem) {
                report($problem);
                throw DomainRefused::unavailable('the signed file is not available');
            }
            $this->audit->record(AuditEvent::SignatureDownloaded, $ref->party === 'application' ? ActorType::Application : ActorType::User, $found->string('attempt_id'),
                ['kind' => $ref->party, 'phase' => $phase], $ref->actorId, $ref->tenantId);

            return new VersionContent($bytes, $found->string('sha256'), $found->int('version_number'),
                preg_replace('/\.pdf\z/iu', '', $found->string('file_name')).'-assinado-v'.$found->int('version_number').'.pdf');
        });
    }

    /** Inside the transaction of a read: tenant, user, membership and application are locked before the request. */
    private function reauthorize(ResultRef $ref, ?ApplicationIdentity $who, bool $metadata = false): void
    {
        if ($who !== null && $ref->party !== 'application') {
            throw DomainRefused::notFound();
        }

        switch ($ref->party) {
            case 'signer':
                $this->signer->find($ref->actorId, $ref->requestId);
                break;
            case 'library':
                $this->tenancy->requireLibraryAccess(new Actor($ref->tenantId, $ref->actorId));
                break;
            case 'application':
                if ($who === null || $who->tenantId !== $ref->tenantId || $who->applicationId !== $ref->actorId) {
                    throw DomainRefused::notFound();
                }
                $this->access->require($who, Scope::ArtifactsRead);
                $this->forApplication($ref->tenantId, $ref->actorId, $ref->requestId);
                break;
            case 'console':
                // The Console sees the outcome, never the file.
                if (! $metadata) {
                    throw DomainRefused::notFound();
                }
                $this->developers->requireStill(new DeveloperContext($ref->tenantId, $ref->actorId));
                $this->forConsole($ref->tenantId, $ref->actorId, $ref->requestId);
                break;
            default:
                throw DomainRefused::notFound();
        }
    }

    /** @return ?array{decision: ?string, executionStatus: string, validatedAt: string, signatureValid: bool, certificateBound: bool, policyPassed: bool, dimensions: array<string, string>, reasonCodes: list<string>} */
    private function validation(string $tenantId, string $attemptId): ?array
    {
        $row = $this->database->selectOne(
            'SELECT decision, execution_status, signature_valid, certificate_bound, policy_passed, dimensions::text AS dimensions, array_to_string(reason_codes, \',\') AS reasons, '
            ."to_char(validated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS validated_at "
            .'FROM validation_reports WHERE tenant_id = ? AND attempt_id = ? ORDER BY round DESC LIMIT 1',
            [$tenantId, $attemptId],
        );
        if ($row === null) {
            return null;
        }
        $found = Row::of($row);
        $dimensions = [];
        foreach ((array) json_decode($found->string('dimensions'), true) as $name => $status) {
            // Only the fixed vocabulary of the report: a name or a status that does not look like one is dropped.
            if (is_string($name) && is_string($status) && preg_match('/\A[a-z_]{1,32}\z/', $name) === 1 && preg_match('/\A[a-z_]{1,32}\z/', $status) === 1) {
                $dimensions[$name] = $status;
            }
        }
        $reasons = array_values(array_filter(explode(',', $found->string('reasons')), static fn (string $c): bool => preg_match('/\A[A-Z0-9_]{1,64}\z/', $c) === 1));

        return [
            'decision' => $found->nullableString('decision'), 'executionStatus' => $found->string('execution_status'), 'validatedAt' => $found->string('validated_at'),
            'signatureValid' => $found->bool('signature_valid'), 'certificateBound' => $found->bool('certificate_bound'), 'policyPassed' => $found->bool('policy_passed'),
            'dimensions' => $dimensions, 'reasonCodes' => $reasons,
        ];
    }

    /** @return list<array{kind: string, at: string}> recorded events only, in time order */
    private function timeline(string $tenantId, string $requestId): array
    {
        $events = [];
        foreach ($this->database->select(
            "SELECT event_type, occurred_at FROM audit_events WHERE tenant_id = ? AND ((target_type = 'signing_request' AND target_id = ? "
            ."AND event_type IN ('signing_request.created', 'signing_request.signer_claimed', 'signing_request.cancelled', 'signing_request.expired')) "
            ."OR (target_type = 'attempt' AND target_id IN (SELECT id::text FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ?) "
            .'AND event_type IN ('.self::EVENTS.'))) ORDER BY occurred_at, id',
            [$tenantId, $requestId, $tenantId, $requestId],
        ) as $event) {
            $found = Row::of($event);
            $type = $found->string('event_type');
            $events[] = ['kind' => str_replace('.', '_', $type), 'at' => (new DateTimeImmutable($found->string('occurred_at')))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z')];
        }

        return $events;
    }
}
