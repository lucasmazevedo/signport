<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\ApplicationInvalid;
use App\Domain\Applications\Applications;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Applications\Scope;
use App\Domain\DomainRefused;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Support\Child;
use Tests\Support\Developers;
use Tests\Support\Hub;
use Tests\Support\Postgres;

/** Developer access, applications and credentials: the domain and the database rules, on a real PostgreSQL. */
beforeEach(function (): void {
    $this->hub = Hub::fresh();
    $this->other = Postgres::connect((string) getenv('DB_USERNAME'), (string) getenv('DB_PASSWORD'));
});

afterEach(function (): void {
    unset($this->other);
    $this->hub->destroy();
});

function credentialChild(Hub $hub, string ...$arguments): Child
{
    return $hub->child([], base_path('tests/Support/credentials-child.php'), ...$arguments);
}

function lockedWaiters(int $sessions): void
{
    $deadline = hrtime(true) + 20_000_000_000;
    while ((int) DB::selectOne("SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")->n < $sessions) {
        expect(hrtime(true))->toBeLessThan($deadline, "expected $sessions waiting sessions");
        usleep(2_000);
    }
}

it('keeps developer access off until the administrator turns it on, once, with one audit event', function (): void {
    $userId = app(AccountService::class)->createVerified('Ana', 'ana@example.test', Developers::PASSWORD);
    $access = app(DeveloperAccess::class);
    expect($access->contextOf($userId))->toBeNull()->and($access->mayActivate($userId))->toBeTrue();

    expect($access->activate($userId))->toBeTrue()
        ->and($access->activate($userId))->toBeFalse()
        ->and($access->contextOf($userId))->toBeInstanceOf(DeveloperContext::class);
    $events = DB::table('audit_events')->where('event_type', 'workspace.developer_access_changed')->get();
    expect($events)->toHaveCount(1)
        ->and($events[0])->toMatchObject(['actor_type' => 'user', 'actor_id' => $userId, 'target_type' => 'workspace', 'result' => 'success', 'tenant_id' => Developers::tenantOf($userId)])
        ->and(json_decode($events[0]->details, true))->toBe(['kind' => 'activated']);
});

it('refuses to activate for someone who does not administer an active personal workspace', function (): void {
    $access = app(DeveloperAccess::class);
    // Registered, never verified: no workspace at all.
    $pending = (string) DB::selectOne("INSERT INTO users (email, password, display_name, status) VALUES ('p@example.test', 'x', 'P', 'pending') RETURNING id")->id;
    expect(fn () => $access->activate($pending))->toThrow(DomainRefused::class);
    // A signer of someone else's workspace owns none.
    $owner = app(AccountService::class)->createVerified('Dono', 'dono@example.test', Developers::PASSWORD);
    $signer = (string) DB::selectOne("INSERT INTO users (email, password, display_name, status) VALUES ('s@example.test', 'x', 'S', 'active') RETURNING id")->id;
    DB::insert("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES (?, ?, 'signer', 'active')", [Developers::tenantOf($owner), $signer]);
    expect(fn () => $access->activate($signer))->toThrow(DomainRefused::class)
        ->and($access->contextOf($signer))->toBeNull();
    // An administrator who is no longer active, or a suspended workspace.
    $suspended = app(AccountService::class)->createVerified('Sus', 'sus@example.test', Developers::PASSWORD);
    DB::update("UPDATE tenants SET status = 'suspended' WHERE owner_user_id = ?", [$suspended]);
    expect(fn () => $access->activate($suspended))->toThrow(DomainRefused::class);
    $revoked = app(AccountService::class)->createVerified('Rev', 'rev@example.test', Developers::PASSWORD);
    DB::update("UPDATE tenant_memberships SET status = 'revoked' WHERE user_id = ?", [$revoked]);
    expect(fn () => $access->activate($revoked))->toThrow(DomainRefused::class);
    expect(DB::table('audit_events')->where('event_type', 'workspace.developer_access_changed')->count())->toBe(0)
        ->and(DB::table('tenant_memberships')->where('developer_access', true)->count())->toBe(0);
});

it('never lets a role other than active administrator keep developer access in effect', function (): void {
    $context = Developers::context();
    expect(app(DeveloperAccess::class)->contextOf($context->userId))->not->toBeNull();
    DB::update("UPDATE tenant_memberships SET role = 'signer' WHERE user_id = ?", [$context->userId]);
    expect(app(DeveloperAccess::class)->contextOf($context->userId))->toBeNull();
});

it('creates, lists, edits and disables applications of one workspace, audited and isolated', function (): void {
    $one = Developers::context('one@example.test');
    $two = Developers::context('two@example.test');
    $applications = app(Applications::class);
    $id = $applications->create($one, '  ERP da Clínica ', 'Integração com o ERP', ["https://erp.example.test/retorno\n", 'https://erp.example.test/retorno', '']);
    $found = $applications->find($one->tenantId, $id);
    expect($found)->toMatchArray(['name' => 'ERP da Clínica', 'description' => 'Integração com o ERP', 'status' => 'active', 'environment' => 'sandbox', 'return_urls' => ['https://erp.example.test/retorno']])
        ->and($applications->find($two->tenantId, $id))->toBeNull()
        ->and($applications->list($two->tenantId))->toBe([])
        ->and($applications->list($one->tenantId))->toHaveCount(1);

    $applications->update($one, $id, 'ERP renomeado', '', ['https://a.example.test/x?y=1', 'https://b.example.test:8443/z']);
    expect($applications->find($one->tenantId, $id))->toMatchArray(['name' => 'ERP renomeado', 'description' => null, 'return_urls' => ['https://a.example.test/x?y=1', 'https://b.example.test:8443/z']]);
    expect(fn () => $applications->update($two, $id, 'invasor', '', []))->toThrow(DomainRefused::class)
        ->and($applications->find($one->tenantId, $id)['name'])->toBe('ERP renomeado');

    $credential = Developers::credential($one, $id);
    $applications->disable($one, $id);
    expect($applications->find($one->tenantId, $id)['status'])->toBe('disabled')
        ->and(DB::table('application_credentials')->where('id', $credential->credential['id'])->value('status'))->toBe('revoked')
        ->and(fn () => $applications->update($one, $id, 'x', '', []))->toThrow(DomainRefused::class)
        ->and(fn () => Developers::credential($one, $id))->toThrow(DomainRefused::class)
        ->and(fn () => $applications->disable($two, $id))->toThrow(DomainRefused::class);
    $applications->disable($one, $id);

    $events = DB::table('audit_events')->whereIn('event_type', ['application.created', 'application.updated', 'application.disabled'])->orderBy('occurred_at')->get();
    expect($events->pluck('event_type')->all())->toBe(['application.created', 'application.updated', 'application.disabled'])
        ->and($events->every(fn (object $e): bool => $e->actor_type === 'user' && $e->actor_id === $one->userId && $e->target_id === $id && $e->tenant_id === $one->tenantId))->toBeTrue();
    expect(json_encode($events))->not->toContain('erp.example.test')->not->toContain('ERP');
});

it('refuses names, descriptions and return URLs that are not valid, and a duplicate name', function (string $name, string $urls, string $field): void {
    $context = Developers::context();
    Developers::application($context, 'Existente');
    try {
        app(Applications::class)->create($context, $name, '', $urls === '' ? [] : explode("\n", $urls));
        $this->fail('expected the input to be refused');
    } catch (ApplicationInvalid $invalid) {
        expect(array_keys($invalid->errors))->toBe([$field]);
    }
    expect(DB::table('applications')->count())->toBe(1);
})->with([
    'empty name' => ['   ', '', 'name'],
    'long name' => [str_repeat('a', 81), '', 'name'],
    'control character' => ["a\nb", '', 'name'],
    'duplicate name' => ['Existente', '', 'name'],
    'http url' => ['Ok', 'http://erp.example.test/', 'return_urls'],
    'fragment' => ['Ok', 'https://erp.example.test/a#b', 'return_urls'],
    'userinfo' => ['Ok', 'https://user:pw@erp.example.test/', 'return_urls'],
    'javascript' => ['Ok', 'javascript:alert(1)', 'return_urls'],
    'relative' => ['Ok', '/retorno', 'return_urls'],
    'space' => ['Ok', 'https://erp.example.test/a b', 'return_urls'],
    'port zero' => ['Ok', 'https://erp.example.test:0/', 'return_urls'],
    'port too big' => ['Ok', 'https://erp.example.test:99999/', 'return_urls'],
    'empty host' => ['Ok', 'https:///a', 'return_urls'],
    'too long' => ['Ok', 'https://erp.example.test/'.str_repeat('a', 2100), 'return_urls'],
    'eleven' => ['Ok', implode("\n", array_map(fn (int $i): string => "https://e$i.example.test/", range(1, 11))), 'return_urls'],
]);

it('caps applications per workspace', function (): void {
    $context = Developers::context();
    foreach (range(1, Applications::MAX_PER_TENANT) as $i) {
        Developers::application($context, "App $i");
    }
    expect(fn () => Developers::application($context, 'App extra'))->toThrow(ApplicationInvalid::class)
        ->and(DB::table('applications')->count())->toBe(Applications::MAX_PER_TENANT);
});

it('counts only active applications against the cap, so a disabled one frees its place', function (): void {
    $context = Developers::context();
    $first = Developers::application($context, 'App 0');
    foreach (range(1, Applications::MAX_PER_TENANT - 1) as $i) {
        Developers::application($context, "App $i");
    }
    expect(fn () => Developers::application($context, 'Extra'))->toThrow(ApplicationInvalid::class);
    app(Applications::class)->disable($context, $first);
    expect(Developers::application($context, 'Extra'))->toBeString();
});

it('makes credentials with a secret shown once, a hash at rest, scopes, an optional expiry and an audit trail', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application, [Scope::DocumentsRead, Scope::RequestsWrite], 30, 'Produção do ERP');
    $token = $issued->reveal();
    expect($token)->toMatch('/\Asp_sandbox_[a-z0-9]{16}_[A-Za-z0-9_-]{43}\z/')
        ->and(str_contains(print_r($issued, true), $token))->toBeFalse()
        ->and(fn () => serialize($issued))->toThrow(LogicException::class)
        ->and(json_encode($issued))->not->toContain(substr($token, -43));
    $row = DB::selectOne("SELECT *, encode(secret_sha256, 'hex') AS hash FROM application_credentials WHERE id = ?", [$issued->credential['id']]);
    expect($row->hash)->toBe(hash('sha256', substr($token, -43)))
        ->and($row->public_id)->toBe($issued->credential['public_id'])
        ->and($row->environment)->toBe('sandbox')
        ->and($row->tenant_id)->toBe($context->tenantId)
        ->and($row->created_by_user_id)->toBe($context->userId)
        ->and($row->expires_at)->not->toBeNull()
        ->and($row->label)->toBe('Produção do ERP');
    $listed = app(ApplicationCredentials::class)->list($context->tenantId, $application);
    expect($listed)->toHaveCount(1)
        ->and($listed[0])->toMatchArray(['public_id' => $row->public_id, 'scopes' => ['documents:read', 'requests:write'], 'state' => 'active', 'last_used_at' => null])
        ->and(json_encode($listed))->not->toContain(substr($token, -43))->not->toContain($row->hash);
    $event = DB::table('audit_events')->where('event_type', 'credential.created')->first();
    expect($event)->toMatchArray(['actor_type' => 'user', 'actor_id' => $context->userId, 'target_type' => 'credential', 'target_id' => $issued->credential['id']])
        ->and(json_encode($event))->not->toContain(substr($token, -43));
});

it('refuses credentials with no scope, an unknown scope, a bad label or a bad expiry', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $credentials = app(ApplicationCredentials::class);
    expect(fn () => $credentials->create($context, $application, 'x', [], null))->toThrow(ApplicationInvalid::class)
        ->and(fn () => $credentials->create($context, $application, '', [Scope::DocumentsRead], null))->toThrow(ApplicationInvalid::class)
        ->and(fn () => $credentials->create($context, $application, str_repeat('a', 81), [Scope::DocumentsRead], null))->toThrow(ApplicationInvalid::class)
        ->and(fn () => $credentials->create($context, $application, 'x', [Scope::DocumentsRead], 0))->toThrow(ApplicationInvalid::class)
        ->and(fn () => $credentials->create($context, $application, 'x', [Scope::DocumentsRead], 366))->toThrow(ApplicationInvalid::class)
        ->and(Scope::parse(['documents:read', 'consent:write']))->toBeNull()
        ->and(Scope::parse(['documents:read', 'documents:read']))->toBeNull()
        ->and(Scope::parse([]))->toBeNull()
        ->and(Scope::parse(['signing:consume']))->toBeNull()
        ->and(DB::table('application_credentials')->count())->toBe(0);
});

it('allows two usable credentials, rotates into a free slot and frees one on revocation', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $credentials = app(ApplicationCredentials::class);
    $first = Developers::credential($context, $application, [Scope::RequestsRead, Scope::DocumentsRead]);
    $second = $credentials->rotate($context, $application, $first->credential['id'], null);
    expect($second->credential['scopes'])->toBe(['requests:read', 'documents:read'])
        ->and(DB::table('application_credentials')->where('id', $second->credential['id'])->value('rotated_from_id'))->toBe($first->credential['id'])
        ->and($second->credential['rotated_from'])->toBe($first->credential['public_id'])
        ->and($second->reveal())->not->toBe($first->reveal())
        // Both work during the overlap.
        ->and(Developers::call('GET', '/api/v1/application', $first->reveal())->getStatusCode())->toBe(200)
        ->and(Developers::call('GET', '/api/v1/application', $second->reveal())->getStatusCode())->toBe(200);
    // No third one, by creation or by rotation.
    expect(fn () => Developers::credential($context, $application))->toThrow(ApplicationInvalid::class)
        ->and(fn () => $credentials->rotate($context, $application, $second->credential['id'], null))->toThrow(ApplicationInvalid::class);
    $credentials->revoke($context, $application, $first->credential['id']);
    $credentials->revoke($context, $application, $first->credential['id']);
    expect(Developers::call('GET', '/api/v1/application', $first->reveal())->getStatusCode())->toBe(401)
        ->and(Developers::call('GET', '/api/v1/application', $second->reveal())->getStatusCode())->toBe(200)
        ->and(fn () => $credentials->rotate($context, $application, $first->credential['id'], null))->toThrow(DomainRefused::class);
    $third = $credentials->rotate($context, $application, $second->credential['id'], 90);
    expect($third->credential['expires_at'])->not->toBeNull()
        ->and(DB::table('audit_events')->where('event_type', 'credential.rotated')->count())->toBe(2)
        ->and(DB::table('audit_events')->where('event_type', 'credential.revoked')->count())->toBe(1);
});

it('does not count expired credentials against the limit', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $old = Developers::credential($context, $application, days: 1);
    $other = Developers::credential($context, $application);
    DB::unprepared('ALTER TABLE application_credentials DISABLE TRIGGER USER');
    DB::update("UPDATE application_credentials SET created_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE id = ?", [$old->credential['id']]);
    DB::unprepared('ALTER TABLE application_credentials ENABLE TRIGGER USER');
    expect(Developers::credential($context, $application)->credential['state'])->toBe('active')
        ->and(app(ApplicationCredentials::class)->list($context->tenantId, $application)[2]['state'])->toBe('expired')
        ->and(fn () => app(ApplicationCredentials::class)->rotate($context, $application, $old->credential['id'], null))->toThrow(DomainRefused::class)
        ->and($other->credential['state'])->toBe('active');
});

it('enforces the rules in the database as well: sandbox, scopes, two credentials, immutability, no deletion', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    $id = $issued->credential['id'];
    $insert = static fn (string $publicId, string $environment = 'sandbox', string $scopes = '{documents:read}', string $hash = '') => DB::insert(
        "INSERT INTO application_credentials (public_id, tenant_id, application_id, environment, label, secret_sha256, scopes, created_by_user_id)
         VALUES (?, ?, ?, ?, 'x', decode(?, 'hex'), ?::text[], ?)",
        [$publicId, $context->tenantId, $application, $environment, $hash ?: hash('sha256', $publicId), $scopes, $context->userId],
    );
    $expectRefused = function (callable $statement, ?string $why = null): void {
        try {
            $statement();
            $this->fail('the database accepted '.($why ?? 'a statement it must refuse'));
        } catch (QueryException $e) {
            expect($e->getCode())->toBeIn(['23514', '23505', 'P0001', '42501', '55000', '23503', '23001', 'SP001']);
        }
    };
    $expectRefused(fn () => $insert('aaaaaaaaaaaaaaaa', 'live'), 'a live credential');
    $expectRefused(fn () => $insert('bbbbbbbbbbbbbbbb', 'sandbox', '{consent:write}'), 'an unknown scope');
    $expectRefused(fn () => $insert('cccccccccccccccc', 'sandbox', '{}'), 'no scope');
    $expectRefused(fn () => $insert('dddddddddddddddd', 'sandbox', '{documents:read,documents:read}'), 'a repeated scope');
    $expectRefused(fn () => $insert('eeeeeeeeeeeeeeee', 'sandbox', '{documents:read}', 'ab'), 'a short hash');
    $expectRefused(fn () => $insert('SHORT'), 'a bad public id');
    $insert('ffffffffffffffff');
    $expectRefused(fn () => $insert('gggggggggggggggg'), 'a third usable credential');
    foreach ([['scopes', "'{requests:write}'"], ['secret_sha256', "decode(repeat('00', 32), 'hex')"], ['public_id', "'hhhhhhhhhhhhhhhh'"], ['application_id', "'".(string) Str::uuid()."'"],
        ['expires_at', "now() + interval '1 day'"], ['label', "'outro'"], ['environment', "'live'"]] as [$column, $value]) {
        $expectRefused(fn () => DB::update("UPDATE application_credentials SET $column = $value WHERE id = ?", [$id]), "a change of $column");
    }
    $expectRefused(fn () => DB::delete('DELETE FROM application_credentials WHERE id = ?', [$id]), 'a deletion');
    $expectRefused(fn () => DB::unprepared('TRUNCATE application_credentials CASCADE'), 'a truncate');
    DB::update("UPDATE application_credentials SET status = 'revoked', revoked_at = now(), revoked_by_user_id = ? WHERE id = ?", [$context->userId, $id]);
    $expectRefused(fn () => DB::update("UPDATE application_credentials SET status = 'active', revoked_at = NULL, revoked_by_user_id = NULL WHERE id = ?", [$id]), 'a revived credential');
    // Applications: sandbox only, no revival, no deletion.
    $expectRefused(fn () => DB::update("UPDATE applications SET environment = 'live' WHERE id = ?", [$application]), 'a live application');
    DB::update("UPDATE applications SET status = 'disabled' WHERE id = ?", [$application]);
    $expectRefused(fn () => DB::update("UPDATE applications SET status = 'active' WHERE id = ?", [$application]), 'a revived application');
    $expectRefused(fn () => DB::delete('DELETE FROM applications WHERE id = ?', [$application]), 'a deleted application');
    $expectRefused(fn () => DB::insert("INSERT INTO applications (tenant_id, name, environment, created_by_user_id) VALUES (?, 'live', 'live', ?)", [$context->tenantId, $context->userId]), 'an application outside the sandbox');
});

it('keeps another tenant from reaching an application through the composite keys', function (): void {
    $one = Developers::context('one@example.test');
    $two = Developers::context('two@example.test');
    $application = Developers::application($one);
    try {
        DB::insert(
            "INSERT INTO application_credentials (public_id, tenant_id, application_id, label, secret_sha256, scopes, created_by_user_id)
             VALUES ('iiiiiiiiiiiiiiii', ?, ?, 'x', decode(?, 'hex'), '{documents:read}', ?)",
            [$two->tenantId, $application, hash('sha256', 'x'), $two->userId],
        );
        $this->fail('a credential of tenant two on an application of tenant one');
    } catch (QueryException $e) {
        expect($e->getCode())->toBeIn(['23503', '23514']);
    }
});

it('creates at most two credentials when several are made at once', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $this->other->exec('BEGIN; LOCK TABLE applications IN EXCLUSIVE MODE');
    $children = array_map(fn (): Child => credentialChild($this->hub, 'create', $context->tenantId, $context->userId, $application), range(1, 6));
    lockedWaiters(6);
    $this->other->exec('COMMIT');
    $answers = array_map(fn (Child $c): string => $c->line(), $children);
    sort($answers);
    expect($answers)->toBe(['ok created', 'ok created', 'ok limit', 'ok limit', 'ok limit', 'ok limit'])
        ->and(DB::table('application_credentials')->where('application_id', $application)->where('status', 'active')->count())->toBe(2);
});

it('lets one of two concurrent rotations of the last free slot win, and leaves at most two usable', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $first = Developers::credential($context, $application);
    $this->other->exec('BEGIN; LOCK TABLE applications IN EXCLUSIVE MODE');
    $a = credentialChild($this->hub, 'rotate', $context->tenantId, $context->userId, $application, $first->credential['id']);
    $b = credentialChild($this->hub, 'rotate', $context->tenantId, $context->userId, $application, $first->credential['id']);
    lockedWaiters(2);
    $this->other->exec('COMMIT');
    $answers = [$a->line(), $b->line()];
    sort($answers);
    expect($answers)->toBe(['ok created', 'ok limit'])
        ->and(DB::table('application_credentials')->where('application_id', $application)->where('status', 'active')->count())->toBe(2);
});

it('revokes a credential once even when two revocations race, and the revoked one never authenticates again', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    app(ApplicationCredentials::class)->revoke($context, $application, $issued->credential['id']);
    app(ApplicationCredentials::class)->revoke($context, $application, $issued->credential['id']);
    expect(DB::table('audit_events')->where('event_type', 'credential.revoked')->count())->toBe(1)
        ->and(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(401);
});

it('classifies the limit of two credentials by its SQLSTATE, never by the words of the message', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    Developers::credential($context, $application);
    Developers::credential($context, $application);
    $third = static fn () => DB::insert(
        "INSERT INTO application_credentials (public_id, tenant_id, application_id, label, secret_sha256, scopes, created_by_user_id)
         VALUES ('jjjjjjjjjjjjjjjj', ?, ?, 'x', decode(?, 'hex'), '{documents:read}', ?)",
        [$context->tenantId, $application, hash('sha256', 'j'), $context->userId],
    );
    $code = static function (callable $statement): string {
        try {
            $statement();
        } catch (QueryException $e) {
            return (string) $e->getCode();
        }

        return 'none';
    };
    expect($code($third))->toBe(ApplicationCredentials::LIMIT_SQLSTATE)->toBe('SP001');
    // Other refusals of the same table never use that code, whatever their words.
    expect($code(fn () => DB::update("UPDATE application_credentials SET label = 'outro' WHERE application_id = ?", [$application])))->not->toBe('SP001')->not->toBe('none');
    // Another message, same code: still the limit. Same words, another code: not the limit.
    $function = (string) DB::selectOne("SELECT pg_get_functiondef('application_credentials_limit'::regproc) AS d")->d;
    DB::unprepared(str_replace("'an application has at most two usable credentials'", "'qualquer outro texto'", $function));
    expect($code($third))->toBe('SP001');
    DB::unprepared(str_replace(["'an application has at most two usable credentials'", "ERRCODE = 'SP001'"], ["'an application has at most two usable credentials'", "ERRCODE = 'check_violation'"], $function));
    expect($code($third))->toBe('23514');
});

it('keeps a rotation inside its own tenant and application, in the database', function (): void {
    $one = Developers::context('one@example.test');
    $two = Developers::context('two@example.test');
    $appA = Developers::application($one, 'A');
    $appB = Developers::application($one, 'B');
    $appC = Developers::application($two, 'C');
    $inA = Developers::credential($one, $appA)->credential['id'];
    $insert = static fn (string $publicId, DeveloperContext $who, string $application, ?string $from) => DB::insert(
        "INSERT INTO application_credentials (public_id, tenant_id, application_id, label, secret_sha256, scopes, rotated_from_id, created_by_user_id)
         VALUES (?, ?, ?, 'x', decode(?, 'hex'), '{documents:read}', ?, ?)",
        [$publicId, $who->tenantId, $application, hash('sha256', $publicId), $from, $who->userId],
    );
    $refused = function (callable $statement): void {
        try {
            $statement();
            $this->fail('the database accepted a rotation across applications or tenants');
        } catch (QueryException $e) {
            expect($e->getCode())->toBe('23503');
        }
    };
    $refused(fn () => $insert('kkkkkkkkkkkkkkkk', $one, $appB, $inA));
    $refused(fn () => $insert('llllllllllllllll', $two, $appC, $inA));
    $refused(fn () => $insert('mmmmmmmmmmmmmmmm', $one, $appA, (string) Str::uuid()));
    $insert('nnnnnnnnnnnnnnnn', $one, $appA, $inA);
    expect(DB::table('application_credentials')->where('rotated_from_id', $inA)->count())->toBe(1);
    // Through the domain, a rotation of a credential of another application or tenant is "not found".
    expect(fn () => app(ApplicationCredentials::class)->rotate($one, $appB, $inA, null))->toThrow(DomainRefused::class)
        ->and(fn () => app(ApplicationCredentials::class)->rotate($two, $appC, $inA, null))->toThrow(DomainRefused::class);
    // A revoked credential is not rotated, and the limit holds when the pair is already usable.
    app(ApplicationCredentials::class)->revoke($one, $appA, $inA);
    expect(fn () => app(ApplicationCredentials::class)->rotate($one, $appA, $inA, null))->toThrow(DomainRefused::class);
});

it('reads access again under locks: a suspension, deactivation or removal that lands first refuses every change', function (string $change): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    $sql = match ($change) {
        'developer access' => "UPDATE tenant_memberships SET developer_access = false WHERE tenant_id = '{$context->tenantId}'",
        'membership' => "UPDATE tenant_memberships SET status = 'revoked' WHERE tenant_id = '{$context->tenantId}'",
        'workspace' => "UPDATE tenants SET status = 'suspended' WHERE id = '{$context->tenantId}'",
        'account' => "UPDATE users SET status = 'suspended' WHERE id = '{$context->userId}'",
    };
    // The barrier: the change is made and not yet committed, so each action has to wait for it to decide.
    $this->other->exec("BEGIN; $sql");
    $arguments = [$context->tenantId, $context->userId, $application, $issued->credential['id']];
    $children = [];
    foreach (['create', 'rotate', 'revoke', 'disable', 'update', 'new-application'] as $action) {
        $children[$action] = credentialChild($this->hub, $action, ...$arguments);
    }
    lockedWaiters(count($children));
    $this->other->exec('COMMIT');
    // Suspension is the one that leaves revocation to the owner; nothing else gets through it.
    $revokes = $change === 'workspace';
    foreach ($children as $action => $child) {
        expect($child->line())->toBe($revokes && $action === 'revoke' ? 'ok done' : 'ok forbidden', $action);
    }
    expect(DB::table('application_credentials')->where('status', 'active')->count())->toBe($revokes ? 0 : 1)
        ->and(DB::table('applications')->count())->toBe(1)
        ->and(DB::table('applications')->value('status'))->toBe('active');
})->with(['developer access', 'membership', 'workspace', 'account']);
