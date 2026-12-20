<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Audit\ActorType;
use App\Domain\Audit\AuditEvent;
use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Infrastructure\Database\Row;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use SensitiveParameter;

/**
 * Application credentials (MD-06). The secret has 256 random bits, is shown once and stored only as its SHA-256; the
 * token is `sp_sandbox_<public id>_<secret>`, and the public id only finds the row. A comparison is in constant time and
 * costs the same for an unknown id. An application has at most two usable credentials (rotation overlaps them), the
 * limit being enforced under a lock of the application row and again by a database trigger.
 */
final readonly class ApplicationCredentials
{
    public const string PREFIX = 'sp_sandbox_';

    /** The SQLSTATE of the trigger that enforces the limit; no other statement raises it. */
    public const string LIMIT_SQLSTATE = 'SP001';

    public const int USABLE_LIMIT = 2;

    private const string TIME = "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";

    /** A credential is stamped as used at most this often, so reading does not turn into one write per request. */
    private const int LAST_USE_GRANULARITY_SECONDS = 60;

    public function __construct(private Connection $database, private AuditRecorder $audit, private Cache $cache, private DeveloperAccess $access) {}

    /** @return list<array<string, mixed>> */
    public function list(string $tenantId, string $applicationId): array
    {
        $rows = $this->database->select(
            'SELECT c.id, c.public_id, c.label, array_to_string(c.scopes, \',\') AS scopes, c.status, '.sprintf(self::TIME, 'c.created_at').' AS created_at,
                    '.sprintf(self::TIME, 'c.expires_at').' AS expires_at, '.sprintf(self::TIME, 'c.last_used_at').' AS last_used_at,
                    '.sprintf(self::TIME, 'c.revoked_at').' AS revoked_at, (c.expires_at IS NOT NULL AND c.expires_at <= now()) AS expired,
                    (SELECT p.public_id FROM application_credentials p WHERE p.id = c.rotated_from_id) AS rotated_from
             FROM application_credentials c WHERE c.tenant_id = ? AND c.application_id = ? ORDER BY c.created_at DESC, c.id DESC',
            [$tenantId, $applicationId],
        );

        return array_values(array_map(static function (mixed $row): array {
            $found = Row::of($row);
            $state = $found->string('status') === 'revoked' ? 'revoked' : ($found->bool('expired') ? 'expired' : 'active');

            return ['id' => $found->string('id'), 'public_id' => $found->string('public_id'), 'label' => $found->string('label'),
                'scopes' => explode(',', $found->string('scopes')), 'state' => $state, 'created_at' => $found->string('created_at'),
                'expires_at' => $found->nullableString('expires_at'), 'last_used_at' => $found->nullableString('last_used_at'),
                'revoked_at' => $found->nullableString('revoked_at'), 'rotated_from' => $found->nullableString('rotated_from')];
        }, $rows));
    }

    /**
     * @param  list<Scope>  $scopes
     *
     * @throws ApplicationInvalid input to correct, or the limit of usable credentials
     * @throws DomainRefused not found
     */
    public function create(DeveloperContext $context, string $applicationId, string $label, array $scopes, ?int $expiresInDays): IssuedCredential
    {
        $label = self::label($label);
        if ($scopes === []) {
            throw new ApplicationInvalid(['scopes' => 'Escolha ao menos uma permissão.']);
        }
        self::checkExpiry($expiresInDays);

        return $this->database->transaction(function () use ($context, $applicationId, $label, $scopes, $expiresInDays): IssuedCredential {
            $this->access->requireStill($context);
            $this->lockActiveApplication($context, $applicationId);

            return $this->insert($context, $applicationId, $label, $scopes, $expiresInDays, null, AuditEvent::CredentialCreated);
        });
    }

    /**
     * What the workspace has really done: whether any credential was ever made and whether any of them was ever used.
     * Nothing here is counted or invented; it is the "first steps" of the Console.
     *
     * @return array{credential: bool, first_call: bool}
     */
    public function progress(string $tenantId): array
    {
        $row = Row::of($this->database->selectOne(
            'SELECT count(*) > 0 AS made, count(last_used_at) > 0 AS used FROM application_credentials WHERE tenant_id = ?',
            [$tenantId],
        ));

        return ['credential' => $row->bool('made'), 'first_call' => $row->bool('used')];
    }

    /**
     * A new credential with the scopes of the old one, which stays usable until it is revoked, so that the secret can be
     * replaced without a gap. Needs a free slot: with two usable credentials, revoke one first.
     *
     * @throws ApplicationInvalid
     * @throws DomainRefused not found, or the old one is no longer usable
     */
    public function rotate(DeveloperContext $context, string $applicationId, string $credentialId, ?int $expiresInDays): IssuedCredential
    {
        self::checkExpiry($expiresInDays);

        return $this->database->transaction(function () use ($context, $applicationId, $credentialId, $expiresInDays): IssuedCredential {
            $this->access->requireStill($context);
            $this->lockActiveApplication($context, $applicationId);
            $old = $this->database->selectOne(
                "SELECT id, label, array_to_string(scopes, ',') AS scopes, status, (expires_at IS NOT NULL AND expires_at <= now()) AS expired
                 FROM application_credentials WHERE tenant_id = ? AND application_id = ? AND id = ? FOR NO KEY UPDATE",
                [$context->tenantId, $applicationId, $credentialId],
            );
            if ($old === null) {
                throw DomainRefused::notFound();
            }
            $found = Row::of($old);
            if ($found->string('status') !== 'active' || $found->bool('expired')) {
                throw DomainRefused::conflict('only a usable credential is rotated');
            }
            $scopes = Scope::parse(explode(',', $found->string('scopes'))) ?? throw DomainRefused::conflict('the scopes of the credential are not valid');

            return $this->insert($context, $applicationId, $found->string('label'), $scopes, $expiresInDays, $found->string('id'), AuditEvent::CredentialRotated);
        });
    }

    /** Revokes at once and for good. Repeating it changes nothing. @throws DomainRefused not found */
    public function revoke(DeveloperContext $context, string $applicationId, string $credentialId): void
    {
        $this->database->transaction(function () use ($context, $applicationId, $credentialId): void {
            $this->access->requireStill($context, evenSuspended: true);
            $row = $this->database->selectOne(
                'SELECT status FROM application_credentials WHERE tenant_id = ? AND application_id = ? AND id = ? FOR NO KEY UPDATE',
                [$context->tenantId, $applicationId, $credentialId],
            );
            if ($row === null) {
                throw DomainRefused::notFound();
            }
            if (Row::of($row)->string('status') === 'revoked') {
                return;
            }
            $this->database->update(
                "UPDATE application_credentials SET status = 'revoked', revoked_at = now(), revoked_by_user_id = ? WHERE tenant_id = ? AND id = ?",
                [$context->userId, $context->tenantId, $credentialId],
            );
            $this->audit->record(AuditEvent::CredentialRevoked, ActorType::User, $credentialId, actorId: $context->userId, tenantId: $context->tenantId);
        });
    }

    /**
     * Every usable credential of the workspace, for the emergency revocation of a suspended one.
     *
     * @return list<array{id: string, public_id: string, label: string, application_id: string, application_name: string}>
     */
    public function usableOfWorkspace(string $tenantId): array
    {
        $rows = $this->database->select(
            "SELECT c.id, c.public_id, c.label, a.id AS application_id, a.name AS application_name FROM application_credentials c
             JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.application_id
             WHERE c.tenant_id = ? AND c.status = 'active' AND (c.expires_at IS NULL OR c.expires_at > now()) ORDER BY a.name, c.id",
            [$tenantId],
        );

        return array_values(array_map(static function (mixed $row): array {
            $found = Row::of($row);

            return ['id' => $found->string('id'), 'public_id' => $found->string('public_id'), 'label' => $found->string('label'),
                'application_id' => $found->string('application_id'), 'application_name' => $found->string('application_name')];
        }, $rows));
    }

    /**
     * Authenticates the value of an Authorization header. Missing, malformed, unknown, wrong, revoked, expired, and a
     * credential whose application or workspace no longer allows it all end in the same exception; only the audit keeps
     * the difference, and only once a minute per credential and reason.
     *
     * @throws CredentialRejected
     */
    public function authenticate(#[SensitiveParameter] ?string $authorization): ApplicationPrincipal
    {
        if ($authorization === null || preg_match('/\ABearer sp_sandbox_([a-z0-9]{16})_([A-Za-z0-9_-]{43})\z/', $authorization, $parts) !== 1) {
            throw new CredentialRejected(CredentialRefusal::Malformed);
        }
        [, $publicId, $secret] = $parts;
        $row = $this->database->selectOne(
            "SELECT c.id, c.tenant_id, c.application_id, a.name AS application_name, encode(c.secret_sha256, 'hex') AS secret_hex,
                    array_to_string(c.scopes, ',') AS scopes, c.status, c.environment, c.expires_at IS NOT NULL AND c.expires_at <= now() AS expired,
                    ".sprintf(self::TIME, 'c.expires_at').' AS expires_text, a.status AS application_status, a.environment AS application_environment,
                    t.status AS tenant_status,
                    u.status AS user_status, t.kind AS tenant_kind,
                    EXISTS (SELECT 1 FROM tenant_memberships m WHERE m.tenant_id = c.tenant_id AND m.user_id = t.owner_user_id AND m.role = \'admin\' AND m.status = \'active\' AND m.developer_access) AS developer_access
             FROM application_credentials c
             JOIN applications a ON a.tenant_id = c.tenant_id AND a.id = c.application_id
             JOIN tenants t ON t.id = c.tenant_id
             JOIN users u ON u.id = t.owner_user_id
             WHERE c.public_id = ?',
            [$publicId],
        );
        // The same work for an unknown id, so that the answer's timing does not tell known from unknown.
        $computed = hash('sha256', $secret);
        if ($row === null) {
            // The same round trips as a known id, so that the answer's timing does not tell known from unknown.
            $this->cache->add('credential-refused|unknown|'.$publicId, 1, 60);
            throw new CredentialRejected(hash_equals(str_repeat('0', 64), $computed) ? CredentialRefusal::Secret : CredentialRefusal::Unknown);
        }
        $found = Row::of($row);
        if (! hash_equals($found->string('secret_hex'), $computed)) {
            $this->refused($found, CredentialRefusal::Secret);
        }
        $refusal = match (true) {
            $found->string('status') !== 'active' => CredentialRefusal::Revoked,
            $found->bool('expired') => CredentialRefusal::Expired,
            $found->string('application_status') !== 'active', $found->string('environment') !== 'sandbox', $found->string('application_environment') !== 'sandbox' => CredentialRefusal::Application,
            $found->string('tenant_status') !== 'active', $found->string('tenant_kind') !== 'personal', $found->string('user_status') !== 'active', ! $found->bool('developer_access') => CredentialRefusal::Workspace,
            default => null,
        };
        if ($refusal !== null) {
            $this->refused($found, $refusal);
        }
        $scopes = Scope::parse(explode(',', $found->string('scopes')));
        if ($scopes === null) {
            $this->refused($found, CredentialRefusal::Application);
        }
        $this->database->update(
            'UPDATE application_credentials SET last_used_at = now() WHERE id = ? AND status = \'active\' AND (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => ?))',
            [$found->string('id'), self::LAST_USE_GRANULARITY_SECONDS],
        );

        return new ApplicationPrincipal(
            $found->string('tenant_id'), $found->string('application_id'), $found->string('application_name'), $found->string('id'),
            $publicId, $scopes, $found->nullableString('expires_text'),
        );
    }

    /** Records that a valid credential was refused for lack of a scope; at most once a minute per credential. */
    public function scopeRefused(ApplicationPrincipal $principal): void
    {
        $this->auditRefusal($principal->tenantId, $principal->applicationId, $principal->credentialId, 'scope');
    }

    /** @return never */
    private function refused(Row $found, CredentialRefusal $reason): void
    {
        // A wrong secret proves nothing about who sent it: the refusal names the credential that was aimed at, never the
        // application as the one who acted.
        $this->auditRefusal($found->string('tenant_id'), $reason === CredentialRefusal::Secret ? null : $found->string('application_id'), $found->string('id'), $reason->value);
        throw new CredentialRejected($reason);
    }

    private function auditRefusal(string $tenantId, ?string $applicationId, string $credentialId, string $reason): void
    {
        if (! $this->cache->add("credential-refused|$credentialId|$reason", 1, 60)) {
            return;
        }
        $this->database->transaction(function () use ($tenantId, $applicationId, $credentialId, $reason): void {
            $this->audit->record(
                AuditEvent::CredentialRefused, $applicationId === null ? ActorType::System : ActorType::Application, $credentialId, ['reason' => $reason],
                actorId: $applicationId, tenantId: $tenantId, result: 'refused', errorCode: $reason === 'scope' ? 'FORBIDDEN' : 'UNAUTHENTICATED',
            );
        });
    }

    /** @throws DomainRefused not found, or disabled */
    private function lockActiveApplication(DeveloperContext $context, string $applicationId): void
    {
        $row = $this->database->selectOne(
            'SELECT status FROM applications WHERE tenant_id = ? AND id = ? FOR NO KEY UPDATE',
            [$context->tenantId, $applicationId],
        );
        if ($row === null) {
            throw DomainRefused::notFound();
        }
        if (Row::of($row)->string('status') !== 'active') {
            throw DomainRefused::conflict('a disabled application has no credentials');
        }
    }

    /** @param list<Scope> $scopes */
    private function insert(DeveloperContext $context, string $applicationId, string $label, array $scopes, ?int $expiresInDays, ?string $rotatedFrom, AuditEvent $event): IssuedCredential
    {
        $usable = Row::of($this->database->selectOne(
            "SELECT count(*)::int AS n FROM application_credentials WHERE application_id = ? AND status = 'active' AND (expires_at IS NULL OR expires_at > now())",
            [$applicationId],
        ))->int('n');
        if ($usable >= self::USABLE_LIMIT) {
            throw new ApplicationInvalid(['credentials' => 'Cada aplicação pode ter até '.self::USABLE_LIMIT.' credenciais ativas. Revogue uma antes de criar outra.']);
        }
        $publicId = self::publicId();
        $secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        try {
            $row = $this->database->selectOne(
                "INSERT INTO application_credentials (public_id, tenant_id, application_id, label, secret_sha256, scopes, expires_at, rotated_from_id, created_by_user_id)
                 VALUES (?, ?, ?, ?, decode(?, 'hex'), string_to_array(?, ','), CASE WHEN ?::int IS NULL THEN NULL ELSE now() + make_interval(days => ?::int) END, ?, ?)
                 RETURNING id, ".sprintf(self::TIME, 'created_at').' AS created_at, '.sprintf(self::TIME, 'expires_at').' AS expires_at',
                [$publicId, $context->tenantId, $applicationId, $label, hash('sha256', $secret), implode(',', array_map(static fn (Scope $s): string => $s->value, $scopes)),
                    $expiresInDays, $expiresInDays, $rotatedFrom, $context->userId],
            );
        } catch (QueryException $e) {
            // The trigger is the last word when two creations race past the count above.
            if ($e->getCode() === self::LIMIT_SQLSTATE) {
                throw new ApplicationInvalid(['credentials' => 'Cada aplicação pode ter até '.self::USABLE_LIMIT.' credenciais ativas. Revogue uma antes de criar outra.']);
            }
            throw $e;
        }
        $found = Row::of($row);
        $this->audit->record($event, ActorType::User, $found->string('id'), actorId: $context->userId, tenantId: $context->tenantId);

        return new IssuedCredential(
            ['id' => $found->string('id'), 'public_id' => $publicId, 'label' => $label, 'scopes' => array_map(static fn (Scope $s): string => $s->value, $scopes),
                'state' => 'active', 'created_at' => $found->string('created_at'), 'expires_at' => $found->nullableString('expires_at'),
                'last_used_at' => null, 'revoked_at' => null, 'rotated_from' => $rotatedFrom === null ? null : Row::of($this->database->selectOne('SELECT public_id FROM application_credentials WHERE id = ?', [$rotatedFrom]))->string('public_id')],
            self::PREFIX.$publicId.'_'.$secret,
        );
    }

    private static function publicId(): string
    {
        $alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
        $id = '';
        for ($i = 0; $i < 16; $i++) {
            $id .= $alphabet[random_int(0, 35)];
        }

        return $id;
    }

    /** @throws ApplicationInvalid */
    public static function label(string $value): string
    {
        $label = trim($value);
        if (preg_match('//u', $label) !== 1 || mb_strlen($label) < 1 || mb_strlen($label) > 80 || preg_match('/[\x00-\x1f\x7f]/', $label) === 1) {
            throw new ApplicationInvalid(['label' => 'Informe um nome de até 80 caracteres para a credencial.']);
        }

        return $label;
    }

    /** @throws ApplicationInvalid */
    private static function checkExpiry(?int $days): void
    {
        if ($days !== null && ($days < 1 || $days > 365)) {
            throw new ApplicationInvalid(['expires_in_days' => 'Escolha uma validade entre 1 e 365 dias, ou sem expiração.']);
        }
    }
}
