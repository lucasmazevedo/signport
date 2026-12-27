<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Engine\IntegrityIncidents;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\LocalAuthorization\AuthorizationRevocation;
use App\Domain\LocalAuthorization\ExpireAuthorizations;
use App\Domain\LocalAuthorization\IssuanceIntegrityFailure;
use App\Domain\LocalAuthorization\IssuanceRefusal;
use App\Domain\LocalAuthorization\IssuanceRefused;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Tenancy\AuthoritySuspension;
use App\Infrastructure\Cryptography\Jcs\Jcs;
use App\Infrastructure\Cryptography\Jws\JwsVerifier;
use App\Infrastructure\Cryptography\Keyring\KeyringUnavailable;
use App\Infrastructure\Database\Locks;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/** A5: issuance and replay of the local authorization (plan §9.3, §11, §12.3, §15.1). PostgreSQL, scripted Engine. */
const KEY = 'synthetic-idempotency-key-0001';

beforeEach(function (): void {
    [$this->hub, $this->kid] = Hub::withActiveKey();
    $this->secrets = app(SecretAdministration::class);
    $this->sealingKey = $this->secrets->rotate(SecretKind::Sealing);
    $this->hmacKey = $this->secrets->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('issuance');
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
});

afterEach(function (): void {
    $this->hub->destroy();
});

function issueFor(string $attempt, ?string $key = null, ?string $user = null): string
{
    return app(IssueAuthorization::class)->issue($user ?? test()->domain->user, $attempt, $key);
}

/** @return array{IssuanceRefusal, string} */
function refusedIssue(string $attempt, ?string $key = null, ?string $user = null): array
{
    try {
        issueFor($attempt, $key, $user);
    } catch (IssuanceRefused $refused) {
        return [$refused->refusal, $refused->reason];
    }
    throw new RuntimeException('issuance was not refused');
}

/** A state no code path produces, to prove that a decision does not rely on it being impossible. */
function unguarded(string $table, string $sql, array $bindings = []): void
{
    DB::unprepared("ALTER TABLE $table DISABLE TRIGGER USER");
    DB::statement($sql, $bindings);
    DB::unprepared("ALTER TABLE $table ENABLE TRIGGER USER");
}

/**
 * A consent that is intact (its hash matches) and outside the contract.
 *
 * @param  array<string, string>  $members
 */
function addToManifest(string $attempt, array $members): void
{
    $stored = DB::scalar("SELECT convert_from(manifest_enc, 'UTF8') FROM consents WHERE attempt_id = ?", [$attempt]);
    $manifest = json_decode(Crypt::decryptString($stored), true);
    $canonical = Jcs::canonicalizeText((string) json_encode([...$manifest, ...$members]));
    unguarded('consents', "UPDATE consents SET manifest_sha256 = ?, manifest_enc = convert_to(?, 'UTF8') WHERE attempt_id = ?",
        [hash('sha256', $canonical), Crypt::encryptString($canonical), $attempt]);
}

function authorizationsOf(string $attempt): array
{
    return array_column(DB::select('SELECT status, revocation_reason FROM local_authorizations WHERE attempt_id = ? ORDER BY issued_at', [$attempt]), 'status');
}

it('signs claims derived from persisted rows and returns the consent of the attempt', function (): void {
    $attempt = Issuance::consented($this->domain);

    $response = json_decode(issueFor($attempt), true);

    $keys = app(SigningKeyring::class);
    $verified = $keys->decide(fn () => app(JwsVerifier::class)->verify($response['jws'], fn (string $kid) => $keys->verificationKey($kid)));
    $claims = json_decode($verified->payload, true);
    $row = DB::selectOne('SELECT l.*, extract(epoch FROM l.expires_at)::bigint AS exp, extract(epoch FROM l.not_before)::bigint AS nbf, '
        .'extract(epoch FROM l.issued_at) AS at FROM local_authorizations l WHERE attempt_id = ?', [$attempt]);
    $context = DB::selectOne('SELECT a.signing_request_id, a.origin, a.certificate_sha256, v.id AS version_id, v.document_id, v.sha256, '
        .'p.preparation_id, p.signed_attributes_digest_b64, c.manifest_sha256 FROM signing_attempts a '
        .'JOIN document_versions v ON v.id = a.document_version_id JOIN engine_preparations p ON p.attempt_id = a.id '
        .'JOIN consents c ON c.attempt_id = a.id WHERE a.id = ?', [$attempt]);
    expect(array_keys($response))->toEqualCanonicalizing(['authorization_id', 'attempt_id', 'jws', 'kid', 'expires_at', 'consent',
        'signed_attributes_digest_b64', 'digest_algorithm', 'signature_algorithm', 'certificate_sha256'])
        ->and($response['kid'])->toBe($this->kid)
        ->and($response['authorization_id'])->toBe($row->id)
        ->and($claims)->toMatchArray([
            'iss' => Hub::ORIGIN, 'aud' => 'org.signport.nativehost', 'tenant_id' => $this->domain->tenant, 'user_id' => $this->domain->user,
            'attempt_id' => $attempt, 'transaction_id' => $context->signing_request_id, 'jti' => $row->jti,
            'preparation_id' => $context->preparation_id, 'origin' => $context->origin,
            'certificate_sha256' => $context->certificate_sha256,
            'signed_attributes_digest_b64' => $context->signed_attributes_digest_b64,
            'consent_manifest_sha256' => $context->manifest_sha256,
        ])
        ->and($claims['document'])->toEqual(['document_id' => $context->document_id, 'version_id' => $context->version_id, 'document_sha256' => $context->sha256])
        ->and($claims['consent'])->toEqual($response['consent'])
        ->and($claims['iat'])->toBe($claims['nbf'])
        ->and($claims['iat'])->toBe((int) floor((float) $row->at))
        ->and($claims['exp'] - $claims['iat'])->toBe(120)
        ->and($claims['exp'])->toBe((int) $row->exp)
        ->and($row->claims_sha256)->toBe(hash('sha256', $verified->payload))
        ->and($row->status)->toBe('issued')
        ->and($row->sealed_response)->toBeNull();
    $audit = DB::selectOne("SELECT details::text AS details FROM audit_events WHERE event_type = 'authorization.issued'");
    expect($audit->details)->toContain($row->jti)->not->toContain($response['jws']);
    // The Engine was read for this request, and the preparation it named is the persisted one.
    expect(DB::scalar("SELECT count(*) FROM engine_observations WHERE attempt_id = ? AND outcome = 'observed'", [$attempt]))->toBe(1);
});

it('derives expiry from the preparation and the attempt, and refuses under thirty seconds (AC-36)', function (string $preparation, string $attemptEnds, ?IssuanceRefusal $refusal, int $atMost): void {
    $attempt = Issuance::consented($this->domain, $preparation, $attemptEnds);

    if ($refusal !== null) {
        expect(refusedIssue($attempt)[0])->toBe($refusal)->and(authorizationsOf($attempt))->toBe([]);

        return;
    }
    $response = json_decode(issueFor($attempt), true);
    $claims = json_decode(base64_decode(strtr(explode('.', $response['jws'])[1], '-_', '+/')), true);
    expect($claims['exp'] - $claims['iat'])->toBeGreaterThanOrEqual(30)->toBeLessThanOrEqual($atMost);
})->with([
    'preparation shortens it' => ['95 seconds', '15 minutes', null, 65],
    'attempt shortens it' => ['10 minutes', '70 seconds', null, 60],
    'preparation too short' => ['58 seconds', '15 minutes', IssuanceRefusal::PreparationExpired, 0],
    'attempt too short' => ['10 minutes', '38 seconds', IssuanceRefusal::AttemptNotActive, 0],
]);

it('refuses a lifetime outside thirty to three hundred seconds', function (int $ttl): void {
    config()->set('signport.authorization_ttl_seconds', $ttl);

    expect(fn () => app(IssueAuthorization::class))->toThrow(LogicException::class);
})->with([29, 301]);

it('supersedes the previous authorization in the same transaction, leaving one usable', function (): void {
    $attempt = Issuance::consented($this->domain);
    $first = json_decode(issueFor($attempt), true);
    Issuance::answer($attempt);

    $second = json_decode(issueFor($attempt), true);

    expect($second['authorization_id'])->not->toBe($first['authorization_id'])
        ->and(authorizationsOf($attempt))->toBe(['revoked', 'issued'])
        ->and(DB::scalar('SELECT revocation_reason FROM local_authorizations WHERE id = ?', [$first['authorization_id']]))->toBe('superseded')
        ->and(DB::scalar("SELECT count(*) FROM audit_events WHERE event_type = 'authorization.superseded'"))->toBe(1);
});

it('answers an internal error and audits an integrity event when the rows do not make valid claims', function (string $damage, string $reason): void {
    $attempt = Issuance::consented($this->domain);
    match ($damage) {
        // The consented certificate is no longer the one the attempt and the preparation name.
        'inconsistent consent' => [
            unguarded('signing_attempts', 'UPDATE signing_attempts SET certificate_sha256 = ? WHERE id = ?', [str_repeat('d', 64), $attempt]),
            unguarded('engine_preparations', 'UPDATE engine_preparations SET certificate_sha256 = ? WHERE attempt_id = ?', [str_repeat('d', 64), $attempt]),
        ],
        'another origin' => unguarded('signing_attempts', "UPDATE signing_attempts SET origin = 'https://other.example.test' WHERE id = ?", [$attempt]),
        'claims outside the schema' => addToManifest($attempt, ['unexpected' => 'member']),
    };
    Issuance::answer($attempt);

    expect(fn () => issueFor($attempt, KEY))->toThrow(IssuanceIntegrityFailure::class)
        ->and(authorizationsOf($attempt))->toBe([])
        ->and(DB::table('idempotency_records')->count())->toBe(0);
    $events = DB::select("SELECT result, error_code, target_type, target_id, details::text AS details FROM audit_events WHERE event_type = 'authorization.integrity_failed'");
    expect($events)->toHaveCount(1)->and($events[0]->result)->toBe('refused')->and($events[0]->error_code)->toBe('INTERNAL_ERROR')
        ->and($events[0]->target_type)->toBe('attempt')->and($events[0]->target_id)->toBe($attempt)->and($events[0]->details)->toContain($reason);
})->with([['inconsistent consent', 'consent_inconsistent'], ['another origin', 'origin_inconsistent'],
    ['claims outside the schema', 'claims_rejected']]);

it('records one decision instant for the superseded and the new authorization', function (): void {
    $attempt = Issuance::consented($this->domain);
    $first = json_decode(issueFor($attempt), true);
    Issuance::answer($attempt);
    $second = json_decode(issueFor($attempt), true);

    expect(DB::scalar('SELECT o.revoked_at = n.issued_at FROM local_authorizations o, local_authorizations n WHERE o.id = ? AND n.id = ?',
        [$first['authorization_id'], $second['authorization_id']]))->toBeTrue();
});

it('records one decision instant for every row of one revocation statement', function (): void {
    $attempts = [Issuance::consented($this->domain), Issuance::consented($this->domain)];
    foreach ($attempts as $attempt) {
        issueFor($attempt);
    }

    Locks::decision(app(Connection::class), fn () => app(AuthorizationRevocation::class)->batchOfKey($this->kid));

    expect(DB::scalar('SELECT count(DISTINCT revoked_at) FROM local_authorizations'))->toBe(1)
        ->and(DB::scalar('SELECT count(*) FROM local_authorizations WHERE revoked_at >= issued_at'))->toBe(2);
});

it('replays the original bytes for the same key and keeps one authorization', function (): void {
    $attempt = Issuance::consented($this->domain);
    $original = issueFor($attempt, KEY);

    $replayed = issueFor($attempt, KEY);

    expect($replayed)->toBe($original)->and(authorizationsOf($attempt))->toBe(['issued']);
    $row = DB::selectOne('SELECT sealed_response_key_id, encode(sealed_response, \'escape\') AS sealed FROM local_authorizations');
    expect($row->sealed_response_key_id)->toBe($this->sealingKey)->and($row->sealed)->not->toContain('eyJ');
    // The client key is stored only as a MAC.
    expect(DB::scalar('SELECT count(*) FROM idempotency_records WHERE key_hash = ? OR request_fingerprint = ?', [KEY, KEY]))->toBe(0);
});

it('refuses a different request under the same key before anything else', function (): void {
    $request = $this->domain->request();
    $first = Issuance::consented($this->domain, request: $request);
    issueFor($first, KEY);
    $other = Issuance::consented($this->domain);

    expect(refusedIssue($other, KEY)[0])->toBe(IssuanceRefusal::IdempotencyConflict)->and(authorizationsOf($other))->toBe([])
        ->and(DB::scalar('SELECT count(*) FROM engine_observations WHERE attempt_id = ?', [$other]))->toBe(0);
});

it('treats another signer and another tenant as not found', function (): void {
    $attempt = Issuance::consented($this->domain);
    $other = Domain::tenant('other');

    expect(refusedIssue($attempt, null, $other->user)[0])->toBe(IssuanceRefusal::NotFound)
        ->and(refusedIssue('01900000-0000-7000-8000-000000000000')[0])->toBe(IssuanceRefusal::NotFound)
        ->and(authorizationsOf($attempt))->toBe([]);
});

it('issues and replays only for an eligible signing context', function (string $change, IssuanceRefusal $new, IssuanceRefusal $replay): void {
    $issued = Issuance::consented($this->domain);
    issueFor($issued, KEY);
    $fresh = Issuance::consented($this->domain);

    foreach ([$issued, $fresh] as $attempt) {
        match ($change) {
            'membership revoked' => DB::update("UPDATE tenant_memberships SET status = 'revoked'"),
            'user suspended' => DB::update("UPDATE users SET status = 'suspended'"),
            'tenant suspended' => DB::update("UPDATE tenants SET status = 'suspended'"),
            'request cancelled' => DB::update("UPDATE signing_requests SET status = 'cancelled' WHERE id = (SELECT signing_request_id FROM signing_attempts WHERE id = ?)", [$attempt]),
            'attempt expired' => unguarded('signing_attempts', "UPDATE signing_attempts SET expires_at = clock_timestamp() - interval '1 second' WHERE id = ?", [$attempt]),
            'integrity hold' => DB::update('UPDATE signing_attempts SET integrity_hold = true WHERE id = ?', [$attempt]),
            'consent withdrawn' => DB::update('UPDATE consents SET withdrawn_at = clock_timestamp() WHERE attempt_id = ?', [$attempt]),
            'preparation shortened' => unguarded('engine_preparations', "UPDATE engine_preparations SET expires_at = date_trunc('second', clock_timestamp()) + interval '2 seconds' WHERE attempt_id = ?", [$attempt]),
        };
        Issuance::answer($attempt);
    }

    expect(refusedIssue($fresh)[0])->toBe($new)
        ->and(refusedIssue($issued, KEY)[0])->toBe($replay)
        ->and(authorizationsOf($fresh))->toBe([]);
})->with([
    ['membership revoked', IssuanceRefusal::NotFound, IssuanceRefusal::Conflict],
    ['user suspended', IssuanceRefusal::NotFound, IssuanceRefusal::Conflict],
    ['tenant suspended', IssuanceRefusal::NotFound, IssuanceRefusal::Conflict],
    ['request cancelled', IssuanceRefusal::AttemptNotActive, IssuanceRefusal::Conflict],
    ['attempt expired', IssuanceRefusal::AttemptNotActive, IssuanceRefusal::Conflict],
    ['integrity hold', IssuanceRefusal::AttemptNotActive, IssuanceRefusal::Conflict],
    ['consent withdrawn', IssuanceRefusal::ConsentRequired, IssuanceRefusal::Conflict],
    ['preparation shortened', IssuanceRefusal::PreparationExpired, IssuanceRefusal::Conflict],
]);

it('requires consent for the exact document', function (): void {
    $attempt = Issuance::prepared($this->domain);

    expect(refusedIssue($attempt))->toBe([IssuanceRefusal::ConsentRequired, 'no_consent']);
});

it('refuses a consent that no longer matches its hash', function (): void {
    $attempt = Issuance::consented($this->domain);
    unguarded('consents', 'UPDATE consents SET manifest_sha256 = ? WHERE attempt_id = ?', [str_repeat('0', 64), $attempt]);

    expect(refusedIssue($attempt))->toBe([IssuanceRefusal::Conflict, 'consent_damaged']);
});

it('decides on a fresh Engine reading, for issuance and for replay', function (string $answer, IssuanceRefusal $new, IssuanceRefusal $replay): void {
    $issued = Issuance::consented($this->domain);
    issueFor($issued, KEY);
    $fresh = Issuance::consented($this->domain);
    foreach ([$issued, $fresh] as $attempt) {
        match ($answer) {
            'unavailable' => Issuance::answer($attempt, status: 503),
            'cancelled' => Issuance::answer($attempt, ['status' => 'cancelled']),
            'expired' => Issuance::answer($attempt, ['status' => 'expired']),
            'changed' => Issuance::answer($attempt, ['signed_attributes_digest_b64' => base64_encode(hash('sha256', $attempt, true))]),
        };
    }

    expect(refusedIssue($fresh)[0])->toBe($new)->and(refusedIssue($issued, KEY)[0])->toBe($replay)
        ->and(authorizationsOf($fresh))->toBe([]);
})->with([
    ['unavailable', IssuanceRefusal::Unavailable, IssuanceRefusal::Unavailable],
    // A state the Hub did not ask for is an integrity incident of the attempt, and it is refused as such.
    ['cancelled', IssuanceRefusal::Conflict, IssuanceRefusal::Conflict],
    ['expired', IssuanceRefusal::PreparationExpired, IssuanceRefusal::Conflict],
    // Divergence in a second attempt is a global incident, which closes the service.
    ['changed', IssuanceRefusal::Conflict, IssuanceRefusal::Unavailable],
]);

it('does not replay once the authorization is used up or gone', function (string $change): void {
    $attempt = Issuance::consented($this->domain);
    $first = json_decode(issueFor($attempt, KEY), true);
    Issuance::answer($attempt);
    match ($change) {
        'superseded' => issueFor($attempt),
        'consumed' => DB::update("UPDATE local_authorizations SET status = 'consumed', consumed_at = clock_timestamp(), consume_request_id = uuidv7(), "
            .'sealed_response = NULL, sealed_response_key_id = NULL WHERE id = ?', [$first['authorization_id']]),
        'ciphertext removed' => DB::update('UPDATE local_authorizations SET sealed_response = NULL, sealed_response_key_id = NULL'),
    };
    Issuance::answer($attempt);

    expect(refusedIssue($attempt, KEY)[0])->toBe(IssuanceRefusal::Conflict);
    if ($change === 'consumed') {
        Issuance::answer($attempt);
        expect(refusedIssue($attempt)[0])->toBe(IssuanceRefusal::AttemptNotActive)->and(authorizationsOf($attempt))->toBe(['consumed']);
    }
    if ($change === 'ciphertext removed') {
        expect(authorizationsOf($attempt))->toBe(['issued']);
    }
})->with(['superseded', 'consumed', 'ciphertext removed']);

it('materializes expiry when a replay finds the authorization expired, and deletes the ciphertext', function (): void {
    config()->set('signport.authorization_ttl_seconds', 30);
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    unguarded('local_authorizations', "UPDATE local_authorizations SET issued_at = issued_at - interval '60 seconds', not_before = not_before - interval '60 seconds', expires_at = expires_at - interval '60 seconds'");
    Issuance::answer($attempt);

    expect(refusedIssue($attempt, KEY))->toBe([IssuanceRefusal::Conflict, 'expired'])
        ->and(authorizationsOf($attempt))->toBe(['expired'])
        ->and(DB::scalar('SELECT count(*) FROM local_authorizations WHERE sealed_response IS NOT NULL'))->toBe(0);
});

it('expires due authorizations from the sweeper', function (): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    expect(app(ExpireAuthorizations::class)->run())->toBe(0);
    unguarded('local_authorizations', "UPDATE local_authorizations SET issued_at = issued_at - interval '200 seconds', not_before = not_before - interval '200 seconds', expires_at = expires_at - interval '200 seconds'");

    expect(app(ExpireAuthorizations::class)->run())->toBe(1)
        ->and(DB::scalar('SELECT sealed_response IS NULL FROM local_authorizations WHERE attempt_id = ?', [$attempt]))->toBeTrue();
});

it('refuses when the database clock is behind what was already issued', function (): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    unguarded('local_authorizations', "UPDATE local_authorizations SET issued_at = issued_at + interval '30 seconds', not_before = not_before + interval '30 seconds', expires_at = expires_at + interval '30 seconds'");
    Issuance::answer($attempt);

    expect(refusedIssue($attempt)[0])->toBe(IssuanceRefusal::Unavailable);
});

it('keeps replaying across a sealing and an HMAC rotation, with the original bytes', function (): void {
    $attempt = Issuance::consented($this->domain);
    $original = issueFor($attempt, KEY);
    $this->secrets->rotate(SecretKind::Sealing);
    $this->secrets->rotate(SecretKind::Hmac);
    Issuance::answer($attempt);

    expect(issueFor($attempt, KEY))->toBe($original)
        ->and(DB::scalar('SELECT status FROM response_sealing_keys WHERE id = ?', [$this->sealingKey]))->toBe('decrypt_only')
        ->and(DB::scalar('SELECT status FROM idempotency_hmac_keys WHERE id = ?', [$this->hmacKey]))->toBe('lookup_only')
        // Still referenced: neither may be destroyed yet.
        ->and(fn () => $this->secrets->destroy(SecretKind::Sealing, $this->sealingKey))->toThrow(Exception::class)
        ->and(fn () => $this->secrets->destroy(SecretKind::Hmac, $this->hmacKey))->toThrow(Exception::class);
});

it('purges ciphertext and records and replaces every secret after a compromise', function (): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);

    $this->secrets->compromise();

    expect(DB::scalar('SELECT count(*) FROM idempotency_records'))->toBe(0)
        ->and(DB::scalar('SELECT count(*) FROM local_authorizations WHERE sealed_response IS NOT NULL'))->toBe(0)
        ->and(DB::scalar("SELECT count(*) FROM response_sealing_keys WHERE id = ? AND status <> 'destroyed'", [$this->sealingKey]))->toBe(0)
        ->and(DB::scalar("SELECT count(*) FROM idempotency_hmac_keys WHERE id = ? AND status <> 'destroyed'", [$this->hmacKey]))->toBe(0)
        ->and(DB::scalar("SELECT count(*) FROM audit_events WHERE event_type = 'secret.compromise_purged'"))->toBe(1);
    // A new issuance works on the replacement secrets.
    Issuance::answer($attempt);
    expect(issueFor($attempt, KEY))->toContain('"jws"');
});

it('revokes and refuses when the stored response cannot be opened', function (string $damage): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    $this->secrets->rotate(SecretKind::Sealing);
    match ($damage) {
        'tampered' => unguarded('local_authorizations', 'UPDATE local_authorizations SET sealed_response = set_byte(sealed_response, length(sealed_response) - 1, get_byte(sealed_response, length(sealed_response) - 1) # 1)'),
        'unknown key' => unguarded('response_sealing_keys', "UPDATE response_sealing_keys SET status = 'destroyed' WHERE id = ?", [$this->sealingKey]),
    };
    Issuance::answer($attempt);

    expect(refusedIssue($attempt, KEY))->toBe([IssuanceRefusal::Conflict, 'stored_response_invalid'])
        ->and(authorizationsOf($attempt))->toBe(['revoked'])
        ->and(DB::scalar('SELECT revocation_reason FROM local_authorizations'))->toBe('security')
        ->and(DB::scalar("SELECT count(*) FROM audit_events WHERE event_type = 'secret.open_failed'"))->toBe(1);
})->with(['tampered', 'unknown key']);

it('refuses, without revoking, while a sealing key file cannot be read', function (): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    unlink($this->hub->path('sealing')."/sealing-{$this->sealingKey}.bin");
    Issuance::answer($attempt);

    expect(fn () => issueFor($attempt, KEY))->toThrow(KeyringUnavailable::class)->and(authorizationsOf($attempt))->toBe(['issued']);
});

it('keeps replaying after a normal signing-key rotation, and not after a compromise (AC-17, AC-18)', function (): void {
    $attempt = Issuance::consented($this->domain);
    $original = issueFor($attempt, KEY);
    Hub::must('signport:keys:rotate', ['kid' => Hub::generate()]);
    Issuance::answer($attempt);

    expect(issueFor($attempt, KEY))->toBe($original);

    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);
    Issuance::answer($attempt);

    expect(refusedIssue($attempt, KEY)[0])->toBe(IssuanceRefusal::Conflict)
        ->and(authorizationsOf($attempt))->toBe(['revoked']);
});

it('neither issues nor replays once a revocation reached the disk, before any database commit (AC-17)', function (): void {
    $replayed = Issuance::consented($this->domain);
    issueFor($replayed, KEY);
    $fresh = Issuance::consented($this->domain);
    $this->hub->killedAt('revoke:tombstone', 'signport:keys:revoke', $this->kid, '--reason=compromise', '--force')->wait();
    expect($this->hub->status($this->kid))->toBe('active');

    Issuance::answer($fresh);
    expect(fn () => issueFor($fresh))->toThrow(Exception::class)->and(authorizationsOf($fresh))->toBe([]);
    Issuance::answer($replayed);
    expect(fn () => issueFor($replayed, KEY))->toThrow(Exception::class)->and(authorizationsOf($replayed))->toBe(['issued']);
});

it('issues nothing without a usable keyring', function (): void {
    $attempt = Issuance::consented($this->domain);
    exec('rm -rf '.escapeshellarg($this->hub->path('keyring')));

    expect(fn () => issueFor($attempt))->toThrow(Exception::class)->and(authorizationsOf($attempt))->toBe([]);
});

it('revokes what was issued when the authority is suspended', function (string $kind): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt, KEY);
    $id = match ($kind) {
        'user' => $this->domain->user, 'tenant' => $this->domain->tenant, 'membership' => $this->domain->membership
    };

    expect(app(AuthoritySuspension::class)->suspend($kind, $id))->toBe(1)
        ->and(authorizationsOf($attempt))->toBe(['revoked'])
        ->and(DB::scalar('SELECT count(*) FROM local_authorizations WHERE sealed_response IS NOT NULL'))->toBe(0)
        ->and(DB::scalar("SELECT count(*) FROM audit_events WHERE event_type = 'authority.suspended'"))->toBe(1)
        ->and(app(AuthoritySuspension::class)->suspend($kind, $id))->toBe(0);
})->with(['user', 'tenant', 'membership']);

it('records a refusal without secrets', function (): void {
    $attempt = Issuance::prepared($this->domain);
    refusedIssue($attempt, KEY);

    $event = DB::selectOne("SELECT result, error_code, details::text AS details FROM audit_events WHERE event_type = 'authorization.issue_refused'");
    expect($event->result)->toBe('refused')->and($event->error_code)->toBe('CONSENT_REQUIRED')->and($event->details)->not->toContain(KEY)
        // An ordinary refusal is not an integrity failure.
        ->and(DB::scalar("SELECT count(*) FROM audit_events WHERE event_type = 'authorization.integrity_failed'"))->toBe(0);
});

it('refuses while an integrity incident is open', function (bool $global, IssuanceRefusal $expected): void {
    $attempt = Issuance::consented($this->domain);
    issueFor($attempt);
    $witness = DB::scalar('SELECT id FROM engine_observations WHERE attempt_id = ?', [$attempt]);
    Locks::decision(app(Connection::class), fn () => app(IntegrityIncidents::class)->record(
        'immutable_divergence', 'synthetic', $global ? null : $this->domain->tenant, $global ? null : $attempt, [$witness], [],
    ), writeInstallation: true);
    Issuance::answer($attempt);

    expect(refusedIssue($attempt)[0])->toBe($expected);
})->with([[true, IssuanceRefusal::Unavailable], [false, IssuanceRefusal::Conflict]]);

it('forgets an idempotency record after its 24 hours', function (): void {
    $attempt = Issuance::consented($this->domain);
    $first = issueFor($attempt, KEY);
    unguarded('idempotency_records', "UPDATE idempotency_records SET created_at = created_at - interval '25 hours', expires_at = expires_at - interval '25 hours'");
    Issuance::answer($attempt);

    expect(issueFor($attempt, KEY))->not->toBe($first)->and(authorizationsOf($attempt))->toBe(['revoked', 'issued'])
        ->and(DB::table('idempotency_records')->count())->toBe(1);

    unguarded('idempotency_records', "UPDATE idempotency_records SET created_at = created_at - interval '25 hours', expires_at = expires_at - interval '25 hours'");
    app(ExpireAuthorizations::class)->run();
    expect(DB::table('idempotency_records')->count())->toBe(0);
});
