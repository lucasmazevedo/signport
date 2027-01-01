<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Signatures;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\Capability;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\ServiceState;
use App\Domain\Tenancy\Actor;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Cryptography\Jws\Es256PrivateKey;
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Str;

/**
 * The Hub's ledger of selection authorizations (ADR-0022 §8 to §10): who may open one, which one is pending and the
 * single acceptance. It builds no token and takes nothing from the page but which request and which jti; every binding
 * comes from the Hub's own rows, locked until the commit. The caller's step runs inside the same transaction: if it
 * fails, or the request stops being eligible while it runs, nothing is kept. The step must not send anything out of the
 * process: what it returns reaches the caller only after the commit.
 *
 * With the keyring, a selection records the key of the installation it is issued under, and is accepted only while the
 * Hub would still verify a token of that kid (plan §14.2, the rule of consumption); every action then holds F0 shared
 * through its commit. Without it (the laboratory, whose key is never registered) the record has no kid, and neither
 * ledger accepts the other's records. Each change is audited in its own transaction, by identifiers only.
 */
final readonly class SelectionLedger
{
    public const int LIFETIME_SECONDS = 180;

    private const string UUID = '/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/';

    public function __construct(
        private Connection $database,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private TenantContext $tenancy,
        private ?string $consoleOrigin,
        private AuditRecorder $audit,
        private ?SigningKeyring $keys = null,
    ) {}

    /**
     * Records a new pending selection for the signed-in user's own request, superseding the pending one.
     *
     * @template T
     *
     * @param  Closure(SelectionBinding, Es256PrivateKey|null): T  $emit  given the key the record names, if any
     * @return T
     *
     * @throws DomainRefused
     */
    public function issue(string $userId, string $requestId, Closure $emit): mixed
    {
        $this->requireOperable();

        return $this->decide(function () use ($userId, $requestId, $emit): mixed {
            // The key lock (L3) precedes every row lock.
            [$keyId, $key] = $this->keys?->lockSigningKey() ?? [null, null];
            $scope = $this->eligible($userId, $requestId);
            $accepted = $this->database->selectOne(
                "SELECT 1 FROM selection_authorizations WHERE tenant_id = ? AND signing_request_id = ? AND status = 'accepted'",
                [$scope['tenant'], $requestId],
            );
            if ($accepted !== null) {
                throw DomainRefused::conflict('the request already has an accepted selection');
            }
            $superseded = $this->database->select(
                "UPDATE selection_authorizations SET status = 'superseded', settled_at = clock_timestamp() "
                ."WHERE tenant_id = ? AND signing_request_id = ? AND status = 'pending' RETURNING jti, kid",
                [$scope['tenant'], $requestId],
            );
            foreach ($superseded as $found) {
                $row = Row::of($found);
                $this->record(AuditEvent::SelectionSuperseded, $userId, $scope['tenant'], $requestId, $row->string('jti'), $row->nullableString('kid'));
            }
            // Whole seconds of the database clock, never past the deadline of an invitation (least() skips a null).
            $times = Row::of($this->database->selectOne(
                "WITH t AS (SELECT date_trunc('second', clock_timestamp()) AS t0) SELECT extract(epoch FROM t0)::bigint AS iat, "
                .'extract(epoch FROM least(t0 + make_interval(secs => ?), (SELECT date_trunc(\'second\', expires_at) FROM application_signing_requests '
                .'WHERE tenant_id = ? AND request_id = ?)))::bigint AS exp FROM t',
                [self::LIFETIME_SECONDS, $scope['tenant'], $requestId],
            ));
            if ($times->int('exp') - $times->int('iat') < 1) {
                throw DomainRefused::conflict('the signing request is about to expire');
            }
            $binding = $this->binding((string) Str::uuid7(), $requestId, $scope, $times->int('iat'), $times->int('exp'));
            $this->database->insert(
                'INSERT INTO selection_authorizations (jti, tenant_id, signing_request_id, signer_membership_id, document_version_id, '
                .'instance_id, origin, restore_epoch, issued_at, expires_at, signing_key_id, kid) '
                .'VALUES (?, ?, ?, ?, ?, ?, ?, ?, to_timestamp(?), to_timestamp(?), ?, ?)',
                [$binding->jti, $binding->tenantId, $binding->requestId, $binding->membershipId, $binding->documentVersionId,
                    $binding->instanceId, $binding->origin, $binding->restoreEpoch, $binding->issuedAt, $binding->expiresAt, $keyId, $key?->kid],
            );
            $this->record(AuditEvent::SelectionIssued, $userId, $binding->tenantId, $requestId, $binding->jti, $key?->kid);
            $result = $emit($binding, $key);
            if ($result === null || $result === false || $result === '') {
                throw DomainRefused::conflict('the selection was not issued');
            }
            $this->recheck($userId, $scope, $binding, 'pending', 0);

            return $result;
        });
    }

    /**
     * Whether this person may still have this selection accepted, committed before anything leaves the process. It
     * decides nothing for later: the acceptance checks everything again.
     *
     * @throws DomainRefused
     */
    public function preflight(string $userId, string $requestId, string $jti): void
    {
        $this->requireOperable();
        if (preg_match(self::UUID, $jti) !== 1) {
            throw DomainRefused::notFound();
        }

        $refusal = $this->decide(function () use ($userId, $requestId, $jti): ?string {
            $trusted = $this->lockKeyOf($jti);
            $scope = $this->eligible($userId, $requestId);

            return $this->refusal($userId, $requestId, $scope, $jti, $trusted);
        });
        if ($refusal !== null) {
            throw DomainRefused::conflict('the selection can no longer be accepted');
        }
    }

    /**
     * Accepts one pending selection, once. `$bind` records what the selection is for, in this transaction, and answers
     * true only when it did; anything else keeps the selection pending.
     *
     * @param  Closure(SelectionBinding): bool  $bind
     *
     * @throws DomainRefused
     */
    public function accept(string $userId, string $requestId, string $jti, Closure $bind): void
    {
        $this->requireOperable();
        if (preg_match(self::UUID, $jti) !== 1) {
            throw DomainRefused::notFound();
        }

        $refusal = $this->decide(function () use ($userId, $requestId, $jti, $bind): ?string {
            $trusted = $this->lockKeyOf($jti);
            $scope = $this->eligible($userId, $requestId);
            $refused = $this->refusal($userId, $requestId, $scope, $jti, $trusted);
            if ($refused !== null) {
                return $refused; // the refusal is recorded, so it commits
            }
            $accepted = $this->database->selectOne(
                "UPDATE selection_authorizations SET status = 'accepted', settled_at = clock_timestamp() "
                .'WHERE jti = ? AND tenant_id = ? AND signing_request_id = ? AND signer_membership_id = ? AND document_version_id = ? '
                ."AND instance_id = ? AND origin = ? AND restore_epoch = ? AND status = 'pending' "
                ."AND clock_timestamp() < expires_at + interval '30 seconds' "
                .'RETURNING extract(epoch FROM issued_at)::bigint AS iat, extract(epoch FROM expires_at)::bigint AS exp',
                [$jti, $scope['tenant'], $requestId, $scope['membership'], $scope['version'], $scope['instance'], $scope['origin'], $scope['epoch']],
            ) ?? throw DomainRefused::conflict('the selection can no longer be accepted');
            $times = Row::of($accepted);
            $binding = $this->binding($jti, $requestId, $scope, $times->int('iat'), $times->int('exp'));
            if ($bind($binding) !== true) {
                throw DomainRefused::conflict('the selection was not bound');
            }
            $this->recheck($userId, $scope, $binding, 'accepted', 30);
            // What the step answered is not evidence: the receipt must be there (the database checks again at commit).
            $this->database->selectOne('SELECT 1 FROM selection_receipts WHERE jti = ? AND tenant_id = ?', [$jti, $scope['tenant']])
                ?? throw DomainRefused::conflict('the selection was not bound');
            $kid = Row::of($this->database->selectOne('SELECT kid FROM selection_authorizations WHERE jti = ?', [$jti]))->nullableString('kid');
            $this->record(AuditEvent::SelectionAccepted, $userId, $scope['tenant'], $requestId, $jti, $kid);

            return null;
        });
        if ($refusal !== null) {
            throw DomainRefused::conflict('the selection can no longer be accepted');
        }
    }

    /**
     * Whether a selection of this person's own request was already accepted. Reads only; a pending one is not reported:
     * a new issuance supersedes it, and its receipt is then refused.
     *
     * @throws DomainRefused
     */
    public function accepted(string $userId, string $requestId): bool
    {
        $this->requireOperable();
        if (preg_match(self::UUID, $userId) !== 1 || preg_match(self::UUID, $requestId) !== 1) {
            throw DomainRefused::notFound();
        }

        return Locks::decision($this->database, function () use ($userId, $requestId): bool {
            $tenantId = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId])
                ?? throw DomainRefused::notFound())->string('tenant_id');
            $membership = $this->tenancy->requireActiveMembership(new Actor($tenantId, $userId));
            $this->database->selectOne(
                'SELECT 1 FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ?',
                [$tenantId, $requestId, $membership->id],
            ) ?? throw DomainRefused::notFound();

            return $this->database->selectOne(
                "SELECT 1 FROM selection_authorizations WHERE tenant_id = ? AND signing_request_id = ? AND status = 'accepted'",
                [$tenantId, $requestId],
            ) !== null;
        });
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    private function decide(Closure $work): mixed
    {
        return $this->keys === null
            ? Locks::decision($this->database, $work)
            : $this->keys->decide(fn (): mixed => Locks::decision($this->database, $work));
    }

    /**
     * L3 on the key of this selection, before any row lock. The column is immutable, so reading it unlocked is safe,
     * and it says nothing to the caller: refusal() reports only after the signer is known.
     */
    private function lockKeyOf(string $jti): bool
    {
        $found = $this->database->selectOne('SELECT signing_key_id FROM selection_authorizations WHERE jti = ?', [$jti]);
        $keyId = $found === null ? null : Row::of($found)->nullableString('signing_key_id');
        if ($this->keys === null) {
            return $keyId === null;
        }

        return $keyId !== null && $this->keys->lockVerificationKey($keyId) !== null;
    }

    /**
     * Why this receipt cannot be accepted, recorded for the signer who sent it, or null.
     *
     * @param  array{tenant: string, membership: string, document: string, version: string, instance: string, origin: string, epoch: int}  $scope
     */
    private function refusal(string $userId, string $requestId, array $scope, string $jti, bool $trusted): ?string
    {
        $found = $this->database->selectOne(
            'SELECT status, kid, signer_membership_id, document_version_id, instance_id, origin, restore_epoch, '
            ."clock_timestamp() < expires_at + interval '30 seconds' AS live FROM selection_authorizations "
            .'WHERE jti = ? AND tenant_id = ? AND signing_request_id = ?',
            [$jti, $scope['tenant'], $requestId],
        );
        $row = $found === null ? null : Row::of($found);
        $reason = match (true) {
            $row === null => 'unknown_jti',
            $row->string('status') === 'accepted' => 'already_used',
            $row->string('status') !== 'pending' => $row->string('status'),
            [$row->string('signer_membership_id'), $row->string('document_version_id'), $row->string('instance_id'),
                $row->string('origin'), $row->int('restore_epoch')]
                !== [$scope['membership'], $scope['version'], $scope['instance'], $scope['origin'], $scope['epoch']] => 'binding_changed',
            ! $row->bool('live') => 'expired',
            ! $trusted => 'key_untrusted',
            default => null,
        };
        if ($reason !== null) {
            $this->record(AuditEvent::SelectionReceiptRefused, $userId, $scope['tenant'], $requestId, $jti, $row?->nullableString('kid'), $reason);
        }

        return $reason;
    }

    private function record(AuditEvent $event, string $userId, string $tenantId, string $requestId, string $jti, ?string $kid, ?string $reason = null): void
    {
        $this->audit->record($event, ActorType::User, $requestId,
            ['jti' => $jti, ...($kid === null ? [] : ['kid' => $kid]), ...($reason === null ? [] : ['reason' => $reason])],
            $userId, $tenantId, $reason === null ? 'success' : 'refused');
    }

    private function requireOperable(): void
    {
        if ($this->database->transactionLevel() !== 0) {
            throw DomainRefused::conflict('a selection requires its own transaction');
        }
        $refusal = $this->operatingMode->capabilityRefusalReason(Capability::CertificateSelection);
        if ($refusal !== null) {
            throw DomainRefused::unavailable($refusal);
        }
    }

    /**
     * Inside a decision transaction: tenant, user, membership, application, request, in the order of the domain. The
     * request is locked so that no attempt starts and no cancellation commits meanwhile.
     *
     * @return array{tenant: string, membership: string, document: string, version: string, instance: string, origin: string, epoch: int}
     */
    private function eligible(string $userId, string $requestId): array
    {
        if (preg_match(self::UUID, $userId) !== 1 || preg_match(self::UUID, $requestId) !== 1) {
            throw DomainRefused::notFound();
        }
        $installation = $this->identity->current();
        if ($installation->serviceState !== ServiceState::Serving) {
            throw DomainRefused::unavailable('the installation is recovering');
        }
        $this->requireSeparateConsole($installation->issuerOrigin);
        $tenantId = Row::of($this->database->selectOne('SELECT tenant_id FROM signing_requests WHERE id = ?', [$requestId])
            ?? throw DomainRefused::notFound())->string('tenant_id');
        $membership = $this->tenancy->requireActiveMembership(new Actor($tenantId, $userId));
        $invited = $this->database->selectOne('SELECT application_id FROM application_signing_requests WHERE tenant_id = ? AND request_id = ?', [$tenantId, $requestId]);
        $application = $invited === null ? null : Row::of($invited)->nullableString('application_id');
        if ($application !== null) {
            $this->database->selectOne("SELECT 1 FROM applications WHERE tenant_id = ? AND id = ? AND status = 'active' FOR SHARE", [$tenantId, $application])
                ?? throw DomainRefused::notFound();
        }
        $request = Row::of($this->database->selectOne(
            'SELECT status, document_version_id FROM signing_requests WHERE tenant_id = ? AND id = ? AND signer_membership_id = ? FOR NO KEY UPDATE',
            [$tenantId, $requestId, $membership->id],
        ) ?? throw DomainRefused::notFound());
        if ($request->string('status') !== 'open') {
            throw DomainRefused::conflict('the signing request is not open');
        }
        if ($invited !== null) {
            $this->database->selectOne(
                'SELECT 1 FROM application_signing_requests a WHERE a.tenant_id = ? AND a.request_id = ? AND a.expires_at > clock_timestamp() '
                .'AND EXISTS (SELECT 1 FROM signing_invitations i WHERE i.tenant_id = a.tenant_id AND i.request_id = a.request_id '
                .'AND i.claimed_at IS NOT NULL AND i.revoked_at IS NULL)',
                [$tenantId, $requestId],
            ) ?? throw DomainRefused::conflict('the invitation is not accepted or has expired');
        }
        $running = $this->database->selectOne(
            "SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND signing_request_id = ? AND status NOT IN ('failed', 'cancelled', 'expired')",
            [$tenantId, $requestId],
        );
        if ($running !== null) {
            throw DomainRefused::conflict('the request already has an attempt under way');
        }
        $version = $request->string('document_version_id');
        $document = Row::of($this->database->selectOne(
            'SELECT document_id FROM document_versions WHERE tenant_id = ? AND id = ? AND immutable_at IS NOT NULL',
            [$tenantId, $version],
        ) ?? throw DomainRefused::notFound())->string('document_id');

        return ['tenant' => $tenantId, 'membership' => $membership->id, 'document' => $document, 'version' => $version,
            'instance' => $installation->instanceId, 'origin' => $installation->issuerOrigin, 'epoch' => $installation->restoreEpoch];
    }

    /** The App is the only origin of a selection: the Console must have its own host name, never the fallback. */
    private function requireSeparateConsole(string $appOrigin): void
    {
        $host = static fn (?string $origin): ?string => $origin !== null
            && preg_match('#\Ahttps://([a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::[0-9]{1,5})?\z#', $origin, $found) === 1 ? $found[1] : null;
        $app = $host($appOrigin);
        $console = $host($this->consoleOrigin);
        if ($app === null || $console === null || $app === $console
            || filter_var($console, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false
            || ($this->consoleOrigin !== null && parse_url($this->consoleOrigin) === false)) {
            throw DomainRefused::unavailable('the App and the Console need separate origins');
        }
    }

    /**
     * After the caller's step: the same eligibility, the same bindings, the expected status and still within time.
     *
     * @param  array{tenant: string, membership: string, document: string, version: string, instance: string, origin: string, epoch: int}  $scope
     */
    private function recheck(string $userId, array $scope, SelectionBinding $binding, string $status, int $grace): void
    {
        if ($this->eligible($userId, $binding->requestId) !== $scope) {
            throw DomainRefused::conflict('the request changed while the selection was recorded');
        }
        $this->database->selectOne(
            'SELECT 1 FROM selection_authorizations WHERE jti = ? AND tenant_id = ? AND status = ? '
            .'AND clock_timestamp() < expires_at + make_interval(secs => ?)',
            [$binding->jti, $binding->tenantId, $status, $grace],
        ) ?? throw DomainRefused::conflict('the selection ran out of time');
    }

    /** @param  array{tenant: string, membership: string, document: string, version: string, instance: string, origin: string, epoch: int}  $scope */
    private function binding(string $jti, string $requestId, array $scope, int $issuedAt, int $expiresAt): SelectionBinding
    {
        return new SelectionBinding($jti, $scope['tenant'], $requestId, $scope['membership'], $scope['document'], $scope['version'],
            $scope['instance'], $scope['origin'], $scope['epoch'], $issuedAt, $expiresAt);
    }
}
