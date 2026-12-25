<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\Documents\FileName;
use App\Domain\Documents\VersionContent;
use App\Domain\DomainRefused;
use App\Domain\Finalization\ResultState;
use App\Domain\Tenancy\Actor;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Storage\OriginalStorage;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Database\Connection;

/**
 * The only way a person reaches a tenant's document as a signer (MVP-4a). It is keyed by the signed-in user, not by a
 * tenant chosen by the caller: the request names its own tenant, and the person must hold an active membership there
 * that the request is bound to. It gives the request, the exact immutable version bound to it and nothing else of the
 * tenant. Every refusal, whatever its cause, is "not found": a request of someone else is not told apart from one that
 * does not exist.
 */
final readonly class SignerAccess
{
    private const string ASSIGNED = 'SELECT r.id, r.tenant_id, r.status, r.purpose_code, v.version_number, v.size_bytes, v.immutable_at, d.file_name, '
        .'COALESCE(t.owner_user_id = m.user_id, false) AS own, COALESCE(i.expires_at <= clock_timestamp(), false) AS expired, i.return_url, '
        ."to_char(i.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at, s.id AS attempt_id, "
        ."CASE WHEN s.status IN ('preparing', 'awaiting_consent', 'awaiting_signature') AND s.expires_at <= clock_timestamp() THEN 'expired' ELSE s.status END AS attempt_status, "
        .'EXISTS (SELECT 1 FROM signing_results g WHERE g.attempt_id = s.id) AS result_received, f.state AS finalization, s.failure_code AS attempt_failure, s.status AS attempt_raw '
        .'FROM signing_requests r '
        ."JOIN tenants t ON t.id = r.tenant_id AND t.status = 'active' "
        .'JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
        .'JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
        .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id '
        .'LEFT JOIN application_signing_requests i ON i.tenant_id = r.tenant_id AND i.request_id = r.id '
        .'LEFT JOIN LATERAL (SELECT id, status, expires_at, failure_code FROM signing_attempts WHERE tenant_id = r.tenant_id AND signing_request_id = r.id '
        .'ORDER BY id DESC LIMIT 1) s ON true '
        .'LEFT JOIN signing_finalizations f ON f.tenant_id = r.tenant_id AND f.attempt_id = s.id ';

    /** An invitation past its deadline with nothing under way: it has ended, whatever the stored state still says. */
    private const string LAPSED = 'EXISTS (SELECT 1 FROM application_signing_requests i WHERE i.tenant_id = r.tenant_id AND i.request_id = r.id '
        .'AND i.expires_at <= clock_timestamp()) AND NOT EXISTS (SELECT 1 FROM signing_attempts s WHERE s.tenant_id = r.tenant_id '
        ."AND s.signing_request_id = r.id AND s.status NOT IN ('failed', 'cancelled', 'expired', 'signed'))";

    public function __construct(
        private Connection $database,
        private OriginalStorage $storage,
        private AuditRecorder $audit,
        private SigningWorkflow $workflow,
    ) {}

    /** How many open requests wait for this person, counted and not limited by the length of the list. */
    public function pendingCount(string $userId): int
    {
        return Row::of($this->database->selectOne(
            'SELECT count(*)::int AS n FROM signing_requests r '
            ."JOIN tenants t ON t.id = r.tenant_id AND t.status = 'active' "
            ."JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id AND m.status = 'active' "
            ."JOIN users u ON u.id = m.user_id AND u.status = 'active' "
            ."WHERE m.user_id = ? AND r.status = 'open' AND NOT (".self::LAPSED.')',
            [$userId],
        ))->int('n');
    }

    /**
     * Every request bound to this person, newest first, in any tenant: the person's own and those they were invited to.
     *
     * @return list<AssignedRequest>
     */
    public function assigned(string $userId, int $limit = 200): array
    {
        return Locks::decision($this->database, function () use ($userId, $limit): array {
            $this->requireActiveUser($userId);
            $rows = $this->database->select(
                // Open requests first: a long history never pushes a pending one out of the page.
                self::ASSIGNED."WHERE m.user_id = ? AND m.status = 'active' ORDER BY (r.status = 'open') DESC, r.id DESC LIMIT ".max(1, min(500, $limit)),
                [$userId],
            );

            return array_values(array_map($this->assignedRow(...), $rows));
        });
    }

    /** One request of this person. */
    public function find(string $userId, string $requestId): AssignedRequest
    {
        return Locks::decision($this->database, fn (): AssignedRequest => $this->assignedRow($this->lockedRow($userId, $requestId)));
    }

    /**
     * The bytes of the exact version the request is bound to, while the request is open for this person. Another version
     * of the same document is not reachable from here.
     */
    public function content(string $userId, string $requestId, string $kind = 'download'): VersionContent
    {
        if (! in_array($kind, ['download', 'preview'], true)) {
            throw new \InvalidArgumentException('unknown kind of read');
        }

        return Locks::decision($this->database, function () use ($userId, $requestId, $kind): VersionContent {
            $request = Row::of($this->lockedRow($userId, $requestId));
            if ($request->string('status') !== 'open' || $request->bool('expired')) {
                throw DomainRefused::notFound();
            }
            $version = Row::of($this->database->selectOne(
                'SELECT v.id, v.storage_ref, v.sha256, v.size_bytes, v.version_number, d.file_name '
                .'FROM signing_requests r JOIN document_versions v ON v.tenant_id = r.tenant_id AND v.id = r.document_version_id '
                .'JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id WHERE r.tenant_id = ? AND r.id = ?',
                [$request->string('tenant_id'), $requestId],
            ) ?? throw DomainRefused::notFound());
            $bytes = $this->storage->read($version->string('storage_ref'), $version->string('sha256'), $version->int('size_bytes'));
            $this->audit->record(AuditEvent::DocumentDownloaded, ActorType::User, $version->string('id'), ['kind' => $kind], $userId, $request->string('tenant_id'));

            return new VersionContent($bytes, $version->string('sha256'), $version->int('version_number'), FileName::download($version->string('file_name'), $version->int('version_number')));
        });
    }

    /**
     * What the domain recorded about the request, in time order. Only recorded events are listed: a state with no event
     * of its own (an expiry) is shown by its state, never by an invented moment.
     *
     * @return list<array{kind: string, at: string}>
     */
    public function timeline(string $userId, string $requestId): array
    {
        return Locks::decision($this->database, function () use ($userId, $requestId): array {
            $tenantId = Row::of($this->lockedRow($userId, $requestId))->string('tenant_id');
            $events = [];
            foreach ($this->database->select(
                "SELECT event_type, occurred_at FROM audit_events WHERE tenant_id = ? AND target_type = 'signing_request' AND target_id = ? "
                ."AND event_type IN ('signing_request.created', 'signing_request.signer_claimed', 'signing_request.cancelled') ORDER BY occurred_at, id",
                [$tenantId, $requestId],
            ) as $event) {
                $found = Row::of($event);
                $events[] = ['kind' => substr($found->string('event_type'), strlen('signing_request.')), 'at' => (new DateTimeImmutable($found->string('occurred_at')))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z')];
            }

            return $events;
        });
    }

    /** The signer withdraws from the request: it is cancelled by the signing domain, as that person. */
    public function cancel(string $userId, string $requestId): void
    {
        $tenantId = Locks::decision($this->database, fn (): string => Row::of($this->lockedRow($userId, $requestId))->string('tenant_id'));
        $this->workflow->cancelRequest(new Actor($tenantId, $userId), $requestId);
    }

    /**
     * The request, only if user, tenant and membership are active and the request is bound to that membership. The
     * rows are locked FOR SHARE in the order tenant, user, membership, request, as the rest of the domain does.
     */
    private function lockedRow(string $userId, string $requestId): mixed
    {
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $requestId) !== 1) {
            throw DomainRefused::notFound();
        }
        // Tenant, then user, then membership and request: the order the rest of the domain locks in. The tenant is
        // read first without a lock only to know which row to lock; the joined read below re-checks it.
        $found = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId]) ?? throw DomainRefused::notFound());
        $tenantId = $found->string('tenant_id');
        $this->database->selectOne("SELECT 1 FROM tenants WHERE id = ? AND status = 'active' FOR SHARE", [$tenantId]) ?? throw DomainRefused::notFound();
        $this->requireActiveUser($userId);
        $this->database->selectOne("SELECT 1 FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? AND status = 'active' FOR SHARE", [$tenantId, $userId])
            ?? throw DomainRefused::notFound();

        return $this->database->selectOne(
            self::ASSIGNED."WHERE r.id = ? AND m.user_id = ? AND m.status = 'active' FOR SHARE OF t, m, r",
            [$requestId, $userId],
        ) ?? throw DomainRefused::notFound();
    }

    private function requireActiveUser(string $userId): void
    {
        $this->database->selectOne("SELECT 1 FROM users WHERE id = ? AND status = 'active' FOR SHARE", [$userId]) ?? throw DomainRefused::notFound();
    }

    private function assignedRow(mixed $row): AssignedRequest
    {
        $found = Row::of($row);
        $purpose = Purpose::tryFrom($found->string('purpose_code'));
        $status = $found->string('status');
        $attempt = $found->nullableString('attempt_status');
        if ($status === 'open' && $found->bool('expired') && in_array($attempt, [null, 'failed', 'cancelled', 'expired'], true)) {
            $status = 'expired';
        }

        return new AssignedRequest(
            $found->string('id'), $found->string('file_name'), $found->int('version_number'), $found->int('size_bytes'),
            $purpose?->label() ?? 'Assinatura', $status,
            (new DateTimeImmutable($found->string('immutable_at')))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z'),
            $found->bool('own'), $found->nullableString('expires_at'), $attempt, $found->nullableString('attempt_id'),
            $found->bool('result_received'), $found->nullableString('return_url'),
            ResultState::of($found->string('status'), $status === 'expired', $found->nullableString('attempt_raw'), $found->nullableString('attempt_failure'), $found->nullableString('finalization')),
        );
    }
}
