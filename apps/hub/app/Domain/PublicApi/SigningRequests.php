<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\PublicApi;

use App\Domain\Applications\ApplicationAccess;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Applications\Scope;
use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\DomainRefused;
use App\Domain\Installation\Capability;
use App\Domain\Installation\OperatingMode;
use App\Domain\Signatures\Invitations;
use App\Domain\Signatures\Purpose;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;
use SensitiveParameter;

/**
 * Signing requests asked for by an application (MD-05): a document version, an intended signer and a single-use link.
 * The request waits for its signer in `awaiting_signer`; nothing here binds a signer, consents or signs, and holding
 * the link authorizes nothing. Every change locks the request row, so cancellation, expiry and a new link are ordered.
 */
final readonly class SigningRequests
{
    public const int DEFAULT_LIFETIME = 604800;

    private const string POLICY = 'icpbr-pades-rb';

    private const string TIME = "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";

    public function __construct(
        private Connection $database,
        private ApplicationAccess $access,
        private DeveloperAccess $developers,
        private Idempotency $idempotency,
        private InstallationSecrets $secrets,
        private Entitlements $entitlements,
        private AuditRecorder $audit,
        private OperatingMode $operatingMode,
        private Invitations $invitations,
        private TenantContext $tenancy,
    ) {}

    /**
     * @param  array{document_version_id: string, signer_email: string, purpose_code: string, policy: string, external_reference?: string|null, expires_in_seconds?: int, return_url?: string|null}  $input  accepted by the CreateSigningRequest schema
     * @return array{replayed: bool, body: array<string, mixed>} a first answer carries the signing URL; a repeat never does
     */
    public function create(ApplicationIdentity $who, string $key, #[SensitiveParameter] array $input): array
    {
        $email = mb_strtolower($input['signer_email']);
        $lifetime = $input['expires_in_seconds'] ?? self::DEFAULT_LIFETIME;
        $reference = $input['external_reference'] ?? null;
        $returnUrl = $input['return_url'] ?? null;
        // The identity of the content is the validated fields, not the bytes: key order and spacing change nothing.
        $content = $this->secrets->hmac('api-idempotency', json_encode([
            $input['document_version_id'], $email, $input['purpose_code'], $input['policy'], $reference, $lifetime, $returnUrl,
        ], JSON_THROW_ON_ERROR));

        return Locks::decision($this->database, function () use ($who, $key, $input, $email, $lifetime, $reference, $returnUrl, $content): array {
            $this->access->require($who, Scope::RequestsWrite);
            $stored = $this->idempotency->claim($who, 'signing_requests.create', $key, $content);
            if ($stored !== null) {
                return ['replayed' => true, 'body' => $stored + ['replayed' => true]];
            }
            $mode = $this->operatingMode->capabilityRefusalReason(Capability::Requests);
            if ($mode !== null) {
                throw DomainRefused::unavailable($mode);
            }
            $purpose = Purpose::tryFrom($input['purpose_code']) ?? throw new RequestInvalid('unknown purpose');
            if ($input['policy'] !== self::POLICY) {
                throw new RequestInvalid('unknown policy');
            }
            $version = Row::of($this->database->selectOne(
                'SELECT v.document_id, d.archived_at FROM application_documents l
                 JOIN documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
                 JOIN document_versions v ON v.tenant_id = d.tenant_id AND v.document_id = d.id
                 WHERE l.tenant_id = ? AND l.application_id = ? AND v.id = ? AND v.immutable_at IS NOT NULL FOR SHARE OF d',
                [$who->tenantId, $who->applicationId, $input['document_version_id']],
            ) ?? throw DomainRefused::notFound());
            if ($version->nullableString('archived_at') !== null) {
                throw DomainRefused::conflict('the document is archived');
            }
            if ($returnUrl !== null && $this->database->selectOne(
                'SELECT 1 FROM application_return_urls WHERE tenant_id = ? AND application_id = ? AND url = ?',
                [$who->tenantId, $who->applicationId, $returnUrl],
            ) === null) {
                throw new RequestInvalid('the return URL is not registered');
            }
            $id = (string) Str::uuid7();
            $this->database->insert(
                'INSERT INTO signing_requests (id, tenant_id, document_version_id, signer_membership_id, purpose_code, policy, status) '
                ."VALUES (?, ?, ?, NULL, ?, ?, 'awaiting_signer')",
                [$id, $who->tenantId, $input['document_version_id'], $purpose->value, self::POLICY],
            );
            $this->database->insert(
                'INSERT INTO application_signing_requests (request_id, tenant_id, application_id, credential_id, external_reference, return_url, '
                ."signer_email_sealed, signer_email_hmac, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, decode(?, 'hex'), clock_timestamp() + make_interval(secs => ?))",
                [$id, $who->tenantId, $who->applicationId, $who->credentialId, $reference, $returnUrl,
                    $this->secrets->seal($email), $this->secrets->hmac('signer-email', $email), $lifetime],
            );
            $link = $this->invitations->replace($who->tenantId, $id);
            $this->entitlements->reserve($who->tenantId, $id);
            $this->audit->record(AuditEvent::SigningRequestCreated, ActorType::Application, $id, [], $who->applicationId, $who->tenantId);

            $view = $this->view($who->tenantId, $id);
            $stable = array_diff_key($view, ['status' => 1, 'expires_at' => 1, 'cancelled_at' => 1]);
            $this->idempotency->store($who, 'signing_requests.create', $key, $content, $stable);

            return ['replayed' => false, 'body' => $view + ['signing_url' => $link['signing_url']]];
        });
    }

    /** @return array<string, mixed> the public SigningRequest */
    public function find(ApplicationIdentity $who, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($who, $requestId): array {
            $this->access->require($who, Scope::RequestsRead);
            $this->owned($who, $requestId, lock: false);

            return $this->view($who->tenantId, $requestId);
        });
    }

    /** The public status of a request the caller has already been shown to own. */
    public function statusOf(string $tenantId, string $requestId): string
    {
        $status = $this->view($tenantId, $requestId)['status'];

        return is_string($status) ? $status : throw new \LogicException('a request has a status');
    }

    /** @return array<string, mixed> */
    public function cancel(ApplicationIdentity $who, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($who, $requestId): array {
            $this->access->require($who, Scope::RequestsWrite);
            $this->owned($who, $requestId, lock: true);
            $this->cancelLocked($who->tenantId, $requestId, 'application', ActorType::Application, $who->applicationId);

            return $this->view($who->tenantId, $requestId);
        });
    }

    /** Cancellation by the workspace's developer in the Console, under the same rules. */
    public function cancelFromConsole(DeveloperContext $context, string $requestId): void
    {
        Locks::decision($this->database, function () use ($context, $requestId): void {
            $this->developers->requireStill($context);
            // The Console manages what applications asked for; a person's invitation from the App is not one of them.
            $this->lockRequest($context->tenantId, $requestId, ofApplication: true);
            $this->cancelLocked($context->tenantId, $requestId, 'user', ActorType::User, $context->userId);
        });
    }

    /** Cancellation by the person who invited from the App: their own invitation only, under the same rules. */
    public function cancelFromApp(Actor $actor, string $requestId): void
    {
        Locks::decision($this->database, function () use ($actor, $requestId): void {
            $this->tenancy->requireLibraryAccess($actor);
            $this->sentBy($actor, $requestId);
            $this->lockRequest($actor->tenantId, $requestId);
            $this->cancelLocked($actor->tenantId, $requestId, 'user', ActorType::User, $actor->userId);
        });
    }

    private function sentBy(Actor $actor, string $requestId): void
    {
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $requestId) !== 1
            || $this->database->selectOne(
                'SELECT 1 FROM application_signing_requests WHERE tenant_id = ? AND created_by_user_id = ? AND request_id = ?',
                [$actor->tenantId, $actor->userId, $requestId],
            ) === null) {
            throw DomainRefused::notFound();
        }
    }

    /**
     * A new link for a request that still waits for its signer; the previous one stops working. Creates no request and
     * no new use.
     *
     * @return array{signing_url: string, issued_at: string, expires_at: string}
     */
    public function issueUrl(ApplicationIdentity $who, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($who, $requestId): array {
            $this->access->require($who, Scope::RequestsWrite);
            $this->owned($who, $requestId, lock: true);
            $mode = $this->operatingMode->capabilityRefusalReason(Capability::Requests);
            if ($mode !== null) {
                throw DomainRefused::unavailable($mode);
            }
            $state = $this->state($who->tenantId, $requestId);
            if ($state->string('status') !== 'awaiting_signer' || $state->bool('expired')) {
                throw DomainRefused::conflict('the request no longer waits for its signer');
            }
            // No new way in to a document that was archived since.
            if ($this->database->selectOne(
                'SELECT 1 FROM signing_requests r JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id
                 JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id
                 WHERE r.tenant_id = ? AND r.id = ? AND d.archived_at IS NULL FOR SHARE OF d',
                [$who->tenantId, $requestId],
            ) === null) {
                throw DomainRefused::conflict('the document is archived');
            }
            $link = $this->invitations->replace($who->tenantId, $requestId);
            $this->audit->record(AuditEvent::SigningRequestLinkIssued, ActorType::Application, $requestId, [], $who->applicationId, $who->tenantId);

            return $link + ['expires_at' => $state->string('expires_text')];
        });
    }

    /**
     * The newest requests of the workspace, for the Console.
     *
     * @return list<array<string, mixed>>
     */
    public function listForConsole(DeveloperContext $context, int $limit = 100): array
    {
        return Locks::decision($this->database, function () use ($context, $limit): array {
            $this->developers->requireStill($context);
            $tenantId = $context->tenantId;
            $rows = $this->database->select($this->select().' WHERE a.tenant_id = ? ORDER BY a.request_id DESC LIMIT ?', [$tenantId, $limit]);

            return array_values(array_map(fn (mixed $row): array => $this->shape(Row::of($row), console: true), $rows));
        });
    }

    /** @return array<string, mixed>|null a request with its timeline, built only from recorded facts */
    public function findForConsole(DeveloperContext $context, string $requestId): ?array
    {
        return Locks::decision($this->database, function () use ($context, $requestId): ?array {
            $this->developers->requireStill($context);
            $tenantId = $context->tenantId;
            $row = $this->database->selectOne($this->select().' WHERE a.tenant_id = ? AND a.request_id = ?', [$tenantId, $requestId]);
            if ($row === null) {
                return null;
            }
            $found = Row::of($row);
            $request = $this->shape($found, console: true);
            $timeline = [['event' => 'created', 'at' => $request['created_at']]];
            $links = $this->database->select(
                'SELECT '.sprintf(self::TIME, 'issued_at').' AS at FROM signing_invitations WHERE tenant_id = ? AND request_id = ? ORDER BY issued_at, id',
                [$tenantId, $requestId],
            );
            foreach (array_slice($links, 1) as $link) {
                $timeline[] = ['event' => 'link_issued', 'at' => Row::of($link)->string('at')];
            }
            $claimed = $this->database->selectOne(
                'SELECT '.sprintf(self::TIME, 'claimed_at').' AS at FROM signing_invitations WHERE tenant_id = ? AND request_id = ? AND claimed_at IS NOT NULL',
                [$tenantId, $requestId],
            );
            if ($claimed !== null) {
                $timeline[] = ['event' => 'signer_claimed', 'at' => Row::of($claimed)->string('at')];
            }
            if ($request['cancelled_at'] !== null) {
                $timeline[] = ['event' => 'cancelled_by_'.$found->string('cancelled_by'), 'at' => $request['cancelled_at']];
            }
            if ($request['status'] === 'expired') {
                $timeline[] = ['event' => 'expired', 'at' => $request['expires_at']];
            }

            return $request + ['timeline' => $timeline];
        });
    }

    /** The application's own request, else "not found": another application or tenant is indistinguishable. */
    private function owned(ApplicationIdentity $who, string $requestId, bool $lock): void
    {
        $found = $this->database->selectOne(
            'SELECT 1 FROM application_signing_requests WHERE tenant_id = ? AND application_id = ? AND request_id = ?',
            [$who->tenantId, $who->applicationId, $requestId],
        );
        if ($found === null) {
            throw DomainRefused::notFound();
        }
        if ($lock) {
            $this->lockRequest($who->tenantId, $requestId);
        }
    }

    private function lockRequest(string $tenantId, string $requestId, bool $ofApplication = false): void
    {
        $found = $this->database->selectOne(
            'SELECT 1 FROM signing_requests r JOIN application_signing_requests a ON a.request_id = r.id
             WHERE r.tenant_id = ? AND r.id = ? AND (a.application_id IS NOT NULL OR NOT ?::boolean) FOR NO KEY UPDATE OF r',
            [$tenantId, $requestId, $ofApplication ? 'true' : 'false'],
        );
        if ($found === null) {
            throw DomainRefused::notFound();
        }
    }

    /** Read after the row lock, with the clock of this statement: the one decision between cancellation and expiry. */
    private function state(string $tenantId, string $requestId): Row
    {
        return Row::of($this->database->selectOne(
            'SELECT r.status, a.expires_at <= clock_timestamp() AS expired, '.sprintf(self::TIME, 'a.expires_at').' AS expires_text
             FROM signing_requests r JOIN application_signing_requests a ON a.request_id = r.id WHERE r.tenant_id = ? AND r.id = ?',
            [$tenantId, $requestId],
        ));
    }

    private function cancelLocked(string $tenantId, string $requestId, string $by, ActorType $actor, string $actorId): void
    {
        $state = $this->state($tenantId, $requestId);
        if ($state->string('status') === 'cancelled') {
            return;
        }
        if ($state->string('status') === 'closed' || $state->bool('expired')) {
            throw DomainRefused::conflict('the request has already ended');
        }
        // Once the signer is at work, the application cannot interrupt: the attempt ends by itself.
        if ($this->database->selectOne(
            "SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? AND status NOT IN ('failed', 'cancelled', 'expired', 'signed') LIMIT 1",
            [$tenantId, $requestId],
        ) !== null) {
            throw DomainRefused::conflict('the request is being signed');
        }
        // Who, first: the status change then dates what is not dated, releases the use and ends the link.
        $this->database->update(
            'UPDATE application_signing_requests SET cancelled_at = clock_timestamp(), cancelled_by = ? WHERE tenant_id = ? AND request_id = ?',
            [$by, $tenantId, $requestId],
        );
        $this->database->update("UPDATE signing_requests SET status = 'cancelled' WHERE tenant_id = ? AND id = ?", [$tenantId, $requestId]);
        $this->audit->record(AuditEvent::SigningRequestCancelled, $actor, $requestId, [], $actorId, $tenantId);
    }

    /** @return array<string, mixed> */
    private function view(string $tenantId, string $requestId): array
    {
        $row = $this->database->selectOne($this->select().' WHERE a.tenant_id = ? AND a.request_id = ?', [$tenantId, $requestId]);

        return $this->shape(Row::of($row), console: false);
    }

    private function select(): string
    {
        return 'SELECT r.id, r.status, v.document_id, r.document_version_id, r.purpose_code, r.policy, a.external_reference, a.return_url,
            a.application_id, p.name AS application_name, d.display_label, v.version_number, a.cancelled_by,
            '.sprintf(self::TIME, 'a.created_at').' AS created_at, '.sprintf(self::TIME, 'a.expires_at').' AS expires_at,
            '.sprintf(self::TIME, 'a.cancelled_at')." AS cancelled_at, a.expires_at <= clock_timestamp() AS expired,
            (SELECT s.status FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id
                AND s.status NOT IN ('failed', 'cancelled', 'expired', 'signed') LIMIT 1) AS attempt_status,
            (SELECT f.state FROM signing_finalizations f JOIN signing_attempts s ON s.tenant_id = f.tenant_id AND s.id = f.attempt_id
                WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id AND s.status = 'signing') AS finalization_state,
            (SELECT s.failure_code FROM signing_attempts s WHERE s.tenant_id = r.tenant_id AND s.signing_request_id = r.id
                AND s.status = 'failed' AND (s.failure_code LIKE 'validation\_%' OR s.failure_code LIKE 'completion\_%') ORDER BY s.id DESC LIMIT 1) AS last_failure
            FROM application_signing_requests a
            JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.request_id
            JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id
            JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id
            JOIN applications p ON p.tenant_id = a.tenant_id AND p.id = a.application_id";
    }

    /** @return array<string, mixed> the public fields; the Console also names the application and the document */
    private function shape(Row $row, bool $console): array
    {
        $public = [
            'id' => $row->string('id'),
            'status' => RequestStatus::of($row->string('status'), $row->bool('expired'), $row->nullableString('attempt_status'), $row->nullableString('finalization_state'), $row->nullableString('last_failure')),
            'document_id' => $row->string('document_id'),
            'document_version_id' => $row->string('document_version_id'),
            'purpose_code' => $row->string('purpose_code'),
            'policy' => $row->string('policy'),
            'environment' => 'sandbox',
            'external_reference' => $row->nullableString('external_reference'),
            'return_url' => $row->nullableString('return_url'),
            'created_at' => $row->string('created_at'),
            'expires_at' => $row->string('expires_at'),
            'cancelled_at' => $row->nullableString('cancelled_at'),
        ];

        return $console ? $public + ['application_id' => $row->string('application_id'), 'application_name' => $row->string('application_name'),
            'type_label' => $row->string('display_label'), 'version_number' => $row->int('version_number')] : $public;
    }
}
