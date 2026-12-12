<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\LocalAuthorization;

use App\Domain\DomainRefused;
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
use App\Infrastructure\Database\Locks;
use App\Infrastructure\Database\Row;
use App\Infrastructure\Files\Checkpoints;
use Illuminate\Database\Connection;
use LogicException;
use PDOException;
use SensitiveParameter;

/**
 * Revocation of an unconsumed authorization by its signer (plan §13, §15.2). The client's reason is only an audit
 * label. With an `Idempotency-Key`, F0 shared is held from before BEGIN through the outcome (R4-01). The answer is
 * always the current status.
 */
final readonly class RevokeAuthorization
{
    private const string PATH = '/api/v1/local/authorizations/%s/revoke';

    private const string RESPONSE_SCHEMA = 'authorization/api.schema.json#/$defs/AuthorizationStatus';

    public function __construct(
        private Connection $database,
        private SigningKeyring $keys,
        private IdempotencyRecords $records,
        private InstallationIdentity $identity,
        private OperatingMode $operatingMode,
        private TenantContext $tenancy,
        private AuthorizationRevocation $authorizations,
        private SchemaValidator $schemas,
        private Checkpoints $checkpoints,
    ) {}

    /**
     * @param  string  $userId  the authenticated user of the session
     * @return string the exact response body
     *
     * @throws DomainRefused
     */
    public function revoke(string $userId, string $authorizationId, string $label, #[SensitiveParameter] ?string $clientKey): string
    {
        $this->operatingMode->require(AuthorizationAction::Revoke);
        // Visible only to the bound signer; anything else does not exist.
        $found = $this->database->selectOne(
            'SELECT l.tenant_id, l.attempt_id, m.id AS membership_id FROM local_authorizations l '
            .'JOIN signing_attempts a ON a.tenant_id = l.tenant_id AND a.id = l.attempt_id '
            .'JOIN signing_requests r ON r.tenant_id = a.tenant_id AND r.id = a.signing_request_id '
            .'JOIN tenant_memberships m ON m.tenant_id = r.tenant_id AND m.id = r.signer_membership_id '
            .'WHERE l.id = ? AND m.user_id = ?',
            [$authorizationId, $userId],
        ) ?? throw DomainRefused::notFound();
        $scope = Row::of($found);
        $tenant = $scope->string('tenant_id');
        $attempt = $scope->string('attempt_id');
        $membership = $scope->string('membership_id');
        $fingerprint = hash('sha256', Jcs::canonicalize(JsonObject::fromMap([
            'scope' => 'revoke', 'tenant_id' => $tenant, 'membership_id' => $membership, 'method' => 'POST',
            'path' => sprintf(self::PATH, $authorizationId), 'body' => JsonObject::fromMap(['reason' => $label]),
        ])));
        $decide = fn (): string => Locks::decision($this->database, function () use (
            $userId, $authorizationId, $label, $clientKey, $tenant, $attempt, $membership, $fingerprint,
        ): string {
            $record = null;
            if ($clientKey !== null) { // L2
                [, $record] = $this->records->claim('revoke', $tenant, $membership, $clientKey, $fingerprint);
            }
            if ($this->tenancy->requireActiveMembership(new Actor($tenant, $userId))->id !== $membership) {
                throw DomainRefused::notFound();
            }
            $this->database->select('SELECT 1 FROM signing_attempts WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenant, $attempt]);
            $this->database->select('SELECT 1 FROM local_authorizations WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE', [$tenant, $authorizationId]);
            if ($this->identity->current()->serviceState !== ServiceState::Serving) {
                throw DomainRefused::unavailable('the installation is recovering');
            }
            $row = Row::of($this->database->selectOne(
                'WITH d AS (SELECT clock_timestamp() AS t) SELECT d.t::text AS instant, l.status, d.t < l.expires_at AS running '
                .'FROM d CROSS JOIN local_authorizations l WHERE l.tenant_id = ? AND l.id = ?',
                [$tenant, $authorizationId],
            ));
            if ($row->string('status') === 'consumed') {
                throw DomainRefused::conflict('the authorization was consumed');
            }
            if ($row->string('status') === 'issued') {
                if ($row->bool('running')) {
                    $this->authorizations->bySigner($tenant, $authorizationId, $userId, $label, $row->string('instant'));
                } else {
                    $this->authorizations->expire($tenant, $attempt, $row->string('instant'));
                }
            }
            if ($record !== null) {
                $this->records->complete($tenant, $record, $authorizationId, 200);
            }
            $body = $this->status($tenant, $authorizationId);
            $this->checkpoints->reached('revoke:decided');

            return $body;
        });

        try {
            // Without a key no HMAC secret is read, so neither F0 nor L2.
            return $clientKey === null ? $decide() : $this->keys->decide($decide);
        } catch (PDOException) {
            throw DomainRefused::unavailable('database');
        }
    }

    private function status(string $tenantId, string $authorizationId): string
    {
        $utc = static fn (string $column): string => "to_char($column AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS $column";
        $row = Row::of($this->database->selectOne(
            'SELECT attempt_id, status, '.$utc('issued_at').', '.$utc('expires_at').', '.$utc('consumed_at').', '.$utc('revoked_at')
            .' FROM local_authorizations WHERE tenant_id = ? AND id = ?',
            [$tenantId, $authorizationId],
        ));
        $body = JsonObject::fromMap([
            'authorization_id' => $authorizationId, 'attempt_id' => $row->string('attempt_id'), 'status' => $row->string('status'),
            'issued_at' => $row->string('issued_at'), 'expires_at' => $row->string('expires_at'),
            'consumed_at' => $row->nullableString('consumed_at'), 'revoked_at' => $row->nullableString('revoked_at'),
        ]);

        return $this->schemas->accepts(self::RESPONSE_SCHEMA, $body) ? Jcs::canonicalize($body)
            : throw new LogicException('the authorization status does not satisfy its contract');
    }
}
