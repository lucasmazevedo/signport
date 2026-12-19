<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * One synthetic tenant with a signer, an immutable version and what leads to a consent. Attempts, preparations and
 * authorizations are inserted directly: the actions that create them are later stages.
 */
final class Domain
{
    public const string PDF = "%PDF-1.7\n% synthetic test document\n%%EOF\n";

    private function __construct(
        public readonly string $tenant,
        public readonly string $user,
        public readonly string $membership,
        public readonly string $label,
        public readonly string $document,
    ) {}

    public static function tenant(string $name = 'a'): self
    {
        $tenant = self::insert('tenants', ['name' => "Tenant $name", 'status' => 'active']);
        $user = self::user("signer-$name@example.test");
        // The one synthetic person publishes documents and requests (administrator) and signs them.
        $membership = self::member($tenant, $user, 'admin');
        $label = self::insert('document_type_labels', ['tenant_id' => $tenant, 'label' => 'Laudo']);
        $document = self::insert('documents', ['tenant_id' => $tenant, 'type_label_id' => $label, 'display_label' => 'Laudo', 'file_name' => 'laudo.pdf', 'created_by_user_id' => $user]);

        return new self($tenant, $user, $membership, $label, $document);
    }

    public static function user(string $email): string
    {
        return self::insert('users', ['email' => $email, 'password' => 'not-a-real-hash', 'display_name' => 'Synthetic Signer', 'status' => 'active']);
    }

    public static function member(string $tenant, string $user, string $role = 'signer'): string
    {
        return self::insert('tenant_memberships', ['tenant_id' => $tenant, 'user_id' => $user, 'role' => $role, 'status' => 'active']);
    }

    public function actor(): Actor
    {
        return new Actor($this->tenant, $this->user);
    }

    public function version(): string
    {
        return app(Documents::class)->addVersion($this->actor(), $this->document, self::PDF)->id;
    }

    public function request(?string $version = null): string
    {
        return app(SigningWorkflow::class)->createRequest($this->actor(), $version ?? $this->version(), $this->membership, Purpose::ReportSignature);
    }

    /** @param array<string, mixed> $overrides */
    public function attempt(?string $request = null, array $overrides = []): string
    {
        $request ??= $this->request();
        $installation = DB::selectOne('SELECT restore_epoch, integrity_generation FROM installation');

        return self::insert('signing_attempts', [
            'tenant_id' => $this->tenant,
            'signing_request_id' => $request,
            'document_version_id' => DB::selectOne('SELECT document_version_id AS v FROM signing_requests WHERE id = ?', [$request])->v,
            'restore_epoch' => $installation->restore_epoch,
            'integrity_generation' => $installation->integrity_generation,
            'status' => 'preparing',
            'origin' => 'https://system.example.test',
            'expires_at' => self::in('15 minutes'),
            ...$overrides,
        ]);
    }

    /** @return array<string, mixed> a reservation of the attempt, as Tx1 of StartAttempt will write it */
    public function reservation(string $attempt): array
    {
        $row = DB::selectOne('SELECT a.*, v.storage_ref, v.sha256 FROM signing_attempts a JOIN document_versions v ON v.id = a.document_version_id WHERE a.id = ?', [$attempt]);

        return [
            'attempt_id' => $attempt, 'tenant_id' => $row->tenant_id, 'signing_request_id' => $row->signing_request_id,
            'document_version_id' => $row->document_version_id, 'restore_epoch' => $row->restore_epoch,
            'engine_idempotency_key' => 'att-'.str_replace('-', '', $attempt), 'request_state' => 'reserved',
            'request_body_sha256' => str_repeat('a', 64), 'request_material_enc' => 'synthetic', 'storage_ref' => $row->storage_ref,
            'document_sha256' => $row->sha256, 'policy' => 'icpbr-pades-rb', 'digest_algorithm' => 'SHA-256',
            'signature_algorithm' => 'RSA_PKCS1_V1_5', 'requested_expires_at' => $row->expires_at,
            'first_requested_at' => self::in('0 seconds'),
        ];
    }

    public function reserve(string $attempt): void
    {
        DB::table('engine_preparations')->insert($this->reservation($attempt));
    }

    /** An attempt with a bound preparation, awaiting consent. */
    public function prepared(?string $request = null): string
    {
        $attempt = $this->attempt($request);
        $this->reserve($attempt);
        DB::table('engine_preparations')->where('attempt_id', $attempt)->update([
            'request_state' => 'bound', 'preparation_id' => (string) Str::uuid(), 'certificate_sha256' => str_repeat('c', 64),
            'expires_at' => self::in('15 minutes'),
        ]);
        DB::update("UPDATE signing_attempts SET status = 'awaiting_consent', state_version = 1, certificate_sha256 = ?, certificate_label = ? WHERE id = ?",
            [str_repeat('c', 64), 'RSA 2048 certificate • issued by Synthetic CA • fingerprint cccccccccccccccc', $attempt]);

        return $attempt;
    }

    /** An attempt with a recorded consent, awaiting the signature. */
    public function consented(?string $request = null): string
    {
        $attempt = $this->prepared($request);
        $consents = app(Consents::class);
        $consents->record($this->actor(), $attempt, $consents->preview($this->actor(), $attempt)->sha256);

        return $attempt;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed> an issued authorization under the active key
     */
    public function authorizationRow(string $attempt, array $overrides = []): array
    {
        $row = DB::selectOne('SELECT tenant_id, restore_epoch FROM signing_attempts WHERE id = ?', [$attempt]);
        $key = DB::selectOne("SELECT id, kid FROM authorization_signing_keys WHERE status = 'active'");
        $now = DB::selectOne('SELECT clock_timestamp() AS now')->now;

        return [
            'id' => (string) Str::uuid7(), 'tenant_id' => $row->tenant_id, 'attempt_id' => $attempt, 'restore_epoch' => $row->restore_epoch,
            'jti' => (string) Str::uuid(), 'signing_key_id' => $key->id, 'kid' => $key->kid,
            'claims_sha256' => str_repeat('d', 64), 'status' => 'issued',
            'manifest_sha256' => DB::selectOne('SELECT manifest_sha256 FROM consents WHERE attempt_id = ?', [$attempt])?->manifest_sha256 ?? str_repeat('e', 64),
            'issued_at' => $now, 'not_before' => $now, 'expires_at' => DB::selectOne("SELECT ?::timestamptz + interval '120 seconds' AS t", [$now])->t,
            ...$overrides,
        ];
    }

    /** @param array<string, mixed> $overrides */
    public function authorize(string $attempt, array $overrides = []): string
    {
        $row = $this->authorizationRow($attempt, $overrides);
        DB::table('local_authorizations')->insert($row);

        return $row['id'];
    }

    public static function status(string $table, string $id): ?string
    {
        return DB::selectOne("SELECT status FROM $table WHERE id = ?", [$id])?->status;
    }

    /** @return list<string> the audit event types about a target, in order */
    public static function events(string $target): array
    {
        return array_column(DB::select('SELECT event_type FROM audit_events WHERE target_id = ? ORDER BY occurred_at, id', [$target]), 'event_type');
    }

    public static function in(string $interval): string
    {
        return DB::selectOne('SELECT clock_timestamp() + ?::interval AS t', [$interval])->t;
    }

    /** @param array<string, mixed> $values */
    public static function insert(string $table, array $values): string
    {
        $values = ['id' => (string) Str::uuid7(), ...$values];
        DB::table($table)->insert($values);

        return $values['id'];
    }
}
