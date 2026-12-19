<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Applications;
use App\Domain\Applications\Scope;
use App\Domain\DomainRefused;
use Illuminate\Cache\RateLimiter;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Tests\Support\Developers;
use Tests\Support\Hub;
use Tests\Support\Schemas;

/** The public API's authentication, authorization and isolation, on a real PostgreSQL. Synthetic data only. */
beforeEach(function (): void {
    Hub::fresh();
    config()->set('signport.development_notice', true);
    // Scope probes: routes that exist only in this process, behind the same guards as the real ones.
    Route::middleware(['signport.api', 'signport.application', 'signport.scope:documents:write'])->get('/api/v1/probe/documents-write', fn () => response()->json(['ok' => true]));
    Route::middleware(['signport.api', 'signport.application', 'signport.scope:requests:read'])->get('/api/v1/probe/requests-read', fn () => response()->json(['ok' => true]));
    Route::middleware(['signport.api', 'signport.application', 'signport.scope:requests:write'])->post('/api/v1/probe/requests-write', fn () => response()->json(['ok' => true]));
    Route::middleware(['signport.api', 'signport.application', 'signport.scope:documents:read'])->get('/api/v1/probe/documents-read', fn () => response()->json(['ok' => true]));
});

function contractErrors(TestResponse $response): array
{
    $body = json_decode((string) $response->getContent(), false, 32, JSON_THROW_ON_ERROR);
    expect(Schemas::validator()->validate($body, Schemas::BASE.'v1/errors.schema.json#/$defs/HttpError')->isValid())->toBeTrue();

    return (array) json_decode((string) $response->getContent(), true, 32, JSON_THROW_ON_ERROR);
}

it('answers who the token is, in the published contract, without cookies or caching', function (): void {
    $context = Developers::context();
    $application = Developers::application($context, 'Sistema de exemplo');
    $issued = Developers::credential($context, $application, [Scope::DocumentsRead, Scope::RequestsWrite]);

    $response = Developers::call('GET', '/api/v1/application', $issued->reveal());
    $response->assertOk()->assertHeader('Cache-Control', 'no-store, private');
    expect($response->headers->getCookies())->toBe([]);
    $body = json_decode((string) $response->getContent(), false, 32, JSON_THROW_ON_ERROR);
    expect(Schemas::validator()->validate($body, Schemas::BASE.'v1/hub/public-api.schema.json#/$defs/CurrentApplication')->isValid())->toBeTrue()
        ->and($body->application_id)->toBe($application)
        ->and($body->application_name)->toBe('Sistema de exemplo')
        ->and($body->environment)->toBe('sandbox')
        ->and($body->credential_id)->toBe($issued->credential['public_id'])
        ->and($body->scopes)->toBe(['documents:read', 'requests:write'])
        ->and($body->expires_at)->toBeNull();
    // No secret in the answer, in any form.
    expect((string) $response->getContent())->not->toContain(substr($issued->reveal(), -43));
});

it('refuses every bad token with one and the same answer, and challenges with Bearer', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $good = Developers::credential($context, $application);
    $secret = substr($good->reveal(), -43);
    $publicId = $good->credential['public_id'];
    $revoked = Developers::credential($context, $application, label: 'Antiga');
    app(ApplicationCredentials::class)->revoke($context, $application, $revoked->credential['id']);
    $cases = [
        'no header' => null,
        'basic scheme' => 'Basic '.base64_encode('a:b'),
        'bearer without token' => 'Bearer ',
        'lowercase scheme' => 'bearer '.$good->reveal(),
        'wrong prefix' => 'Bearer sp_live_'.$publicId.'_'.$secret,
        'short secret' => 'Bearer sp_sandbox_'.$publicId.'_'.substr($secret, 1),
        'unknown id' => 'Bearer sp_sandbox_'.str_repeat('z', 16).'_'.$secret,
        'wrong secret' => 'Bearer sp_sandbox_'.$publicId.'_'.str_repeat('A', 43),
        'revoked' => 'Bearer '.$revoked->reveal(),
        'two tokens' => 'Bearer '.$good->reveal().' '.$good->reveal(),
        'trailing space' => 'Bearer '.$good->reveal().' ',
    ];
    $answers = [];
    foreach ($cases as $name => $header) {
        $response = test()->call('GET', Hub::ORIGIN.'/api/v1/application', [], [], [], ['HTTP_ACCEPT' => 'application/json'] + ($header === null ? [] : ['HTTP_AUTHORIZATION' => $header]));
        $response->assertStatus(401)->assertHeader('WWW-Authenticate', 'Bearer');
        expect($response->headers->getCookies())->toBe([]);
        $body = contractErrors($response);
        unset($body['correlation_id']);
        $answers[$name] = $body;
    }
    expect(array_unique(array_map(json_encode(...), $answers)))->toHaveCount(1)
        ->and($answers['no header'])->toBe(['code' => 'UNAUTHENTICATED', 'message' => 'Authentication is required.', 'retryable' => false]);
});

it('does not take a cookie, a session or a redirect for a credential', function (): void {
    $context = Developers::context('cookie@example.test');
    // A real signed-in browser session of the same user, on the App.
    $call = static fn (string $method, string $path, array $form = [], array $cookies = [], array $server = []) => test()->call($method, Hub::ORIGIN.$path, $form, $cookies, [], $server + ['HTTP_X_INERTIA' => 'true', 'HTTP_ACCEPT' => 'text/html']);
    $first = $call('GET', '/entrar');
    $cookies = [];
    $xsrf = '';
    foreach ($first->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            $xsrf = $cookie->getValue();
        } else {
            $cookies[$cookie->getName()] = $cookie->getValue();
        }
    }
    $login = $call('POST', '/entrar', ['email' => 'cookie@example.test', 'password' => Developers::PASSWORD], $cookies, ['HTTP_X_XSRF_TOKEN' => $xsrf]);
    $login->assertStatus(303);
    foreach ($login->headers->getCookies() as $cookie) {
        if ($cookie->getName() !== 'XSRF-TOKEN' && $cookie->getValue() !== '') {
            $cookies[$cookie->getName()] = $cookie->getValue();
        }
    }
    expect($cookies)->not->toBe([]);

    $response = test()->call('GET', Hub::ORIGIN.'/api/v1/application', [], $cookies, [], ['HTTP_ACCEPT' => 'application/json', 'HTTP_X_XSRF_TOKEN' => $xsrf, 'HTTP_ORIGIN' => Hub::ORIGIN]);
    $response->assertStatus(401);
    expect($response->isRedirection())->toBeFalse()
        ->and($response->headers->get('Location'))->toBeNull()
        ->and($response->headers->getCookies())->toBe([])
        ->and($response->headers->get('Content-Type'))->toContain('application/json');
    // The other direction: a credential never opens a session. The App's sign-in page does not take a bearer token.
    $issued = Developers::credential($context, Developers::application($context));
    // A fresh browser: the test kernel would otherwise keep the session of the sign-in above.
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $app = test()->call('GET', Hub::ORIGIN.'/', [], [], [], ['HTTP_ACCEPT' => 'text/html', 'HTTP_AUTHORIZATION' => 'Bearer '.$issued->reveal()]);
    $app->assertStatus(303);
    expect((string) $app->headers->get('Location'))->toContain('/entrar');
    expect(DB::table('sessions')->count())->toBeGreaterThanOrEqual(1);
});

it('treats an expired, revoked, disabled-application or access-removed credential as refused, at once', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $credentials = app(ApplicationCredentials::class);
    $expiring = Developers::credential($context, $application, days: 1);
    Developers::call('GET', '/api/v1/application', $expiring->reveal())->assertOk();
    DB::unprepared('ALTER TABLE application_credentials DISABLE TRIGGER USER');
    DB::update("UPDATE application_credentials SET created_at = now() - interval '3 days', expires_at = now() - interval '1 second' WHERE id = ?", [$expiring->credential['id']]);
    DB::unprepared('ALTER TABLE application_credentials ENABLE TRIGGER USER');
    Developers::call('GET', '/api/v1/application', $expiring->reveal())->assertStatus(401);

    $live = Developers::credential($context, $application);
    Developers::call('GET', '/api/v1/application', $live->reveal())->assertOk();
    $credentials->revoke($context, $application, $live->credential['id']);
    Developers::call('GET', '/api/v1/application', $live->reveal())->assertStatus(401);

    $other = Developers::credential($context, $application);
    Developers::call('GET', '/api/v1/application', $other->reveal())->assertOk();
    app(Applications::class)->disable($context, $application);
    Developers::call('GET', '/api/v1/application', $other->reveal())->assertStatus(401);

    $secondApplication = Developers::application($context, 'Outra');
    $kept = Developers::credential($context, $secondApplication);
    Developers::call('GET', '/api/v1/application', $kept->reveal())->assertOk();
    DB::unprepared('ALTER TABLE tenant_memberships DISABLE TRIGGER USER');
    DB::update('UPDATE tenant_memberships SET developer_access = false WHERE tenant_id = ?', [$context->tenantId]);
    DB::unprepared('ALTER TABLE tenant_memberships ENABLE TRIGGER USER');
    Developers::call('GET', '/api/v1/application', $kept->reveal())->assertStatus(401);
});

it('answers 404 on every host that is not the API host, and for unknown routes and methods', function (): void {
    $context = Developers::context();
    $issued = Developers::credential($context, Developers::application($context));
    foreach (['console.example.test', 'app.example.test', 'hub.example.test:8443', 'HUB.EXAMPLE.TEST.evil.test', 'localhost'] as $host) {
        $response = Developers::call('GET', '/api/v1/application', $issued->reveal(), host: $host);
        $response->assertStatus(404);
        expect(contractErrors($response)['code'])->toBe('NOT_FOUND');
    }
    foreach ([['POST', '/api/v1/application'], ['DELETE', '/api/v1/application'], ['GET', '/api/v1/nothing'], ['OPTIONS', '/api/v1/application']] as [$method, $path]) {
        $response = Developers::call($method, $path, $issued->reveal());
        $response->assertStatus(404);
        expect(contractErrors($response)['code'])->toBe('NOT_FOUND');
    }
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->headers->get('Access-Control-Allow-Origin'))->toBeNull();
});

it('checks the scope of each route individually', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $routes = [
        'documents:read' => ['GET', '/api/v1/probe/documents-read'],
        'documents:write' => ['GET', '/api/v1/probe/documents-write'],
        'requests:read' => ['GET', '/api/v1/probe/requests-read'],
        'requests:write' => ['POST', '/api/v1/probe/requests-write'],
    ];
    foreach (Scope::granted() as $scope) {
        // A fresh application each time, so the two-credential limit never gets in the way.
        $app = Developers::application($context, 'App '.$scope->value);
        $issued = Developers::credential($context, $app, [$scope]);
        foreach ($routes as $required => [$method, $path]) {
            $response = Developers::call($method, $path, $issued->reveal());
            if ($required === $scope->value) {
                $response->assertOk();
            } else {
                $response->assertStatus(403);
                expect(contractErrors($response)['code'])->toBe('FORBIDDEN');
            }
        }
    }
    $all = Developers::credential($context, $application, Scope::granted());
    foreach ($routes as [$method, $path]) {
        Developers::call($method, $path, $all->reveal())->assertOk();
    }
});

it('stamps the last use, at most once a minute, and keeps the secret out of the database, the audit and the logs', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    $id = $issued->credential['id'];
    expect(DB::table('application_credentials')->where('id', $id)->value('last_used_at'))->toBeNull();
    Developers::call('GET', '/api/v1/application', $issued->reveal())->assertOk();
    $first = DB::table('application_credentials')->where('id', $id)->value('last_used_at');
    expect($first)->not->toBeNull();
    Developers::call('GET', '/api/v1/application', $issued->reveal())->assertOk();
    expect(DB::table('application_credentials')->where('id', $id)->value('last_used_at'))->toBe($first);

    $secret = substr($issued->reveal(), -43);
    $row = DB::selectOne("SELECT encode(secret_sha256, 'hex') AS hash FROM application_credentials WHERE id = ?", [$id]);
    expect($row->hash)->toBe(hash('sha256', $secret));
    foreach (DB::select("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public' AND data_type IN ('text', 'character varying', 'jsonb', 'json')") as $column) {
        $found = DB::selectOne(sprintf('SELECT count(*) AS n FROM %s WHERE %s::text LIKE ?', '"'.$column->table_name.'"', '"'.$column->column_name.'"'), ['%'.$secret.'%']);
        expect($found->n)->toBe(0, "{$column->table_name}.{$column->column_name} holds the secret");
    }
});

it('limits requests per credential, per tenant and failed authentications per network', function (): void {
    config()->set('signport.public_api_requests_per_minute_per_credential', 3);
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    foreach ([1, 2, 3] as $_) {
        Developers::call('GET', '/api/v1/application', $issued->reveal())->assertOk();
    }
    $limited = Developers::call('GET', '/api/v1/application', $issued->reveal());
    $limited->assertStatus(429);
    expect((int) $limited->headers->get('Retry-After'))->toBeGreaterThanOrEqual(1)
        ->and(contractErrors($limited))->toMatchArray(['code' => 'RATE_LIMITED', 'retryable' => true]);

    app(RateLimiter::class)->clear('api-credential|'.$issued->credential['id']);
    app(RateLimiter::class)->clear('api-tenant|'.$context->tenantId);
    config()->set('signport.public_api_requests_per_minute_per_credential', 100);
    config()->set('signport.public_api_requests_per_minute_per_tenant', 2);
    $second = Developers::credential($context, $application, label: 'Segunda');
    Developers::call('GET', '/api/v1/application', $issued->reveal())->assertOk();
    Developers::call('GET', '/api/v1/application', $second->reveal())->assertOk();
    Developers::call('GET', '/api/v1/application', $issued->reveal())->assertStatus(429);

    config()->set('signport.public_api_auth_failures_per_minute_per_network', 2);
    foreach ([1, 2] as $_) {
        Developers::call('GET', '/api/v1/application', null)->assertStatus(401);
    }
    $blocked = Developers::call('GET', '/api/v1/application', null);
    $blocked->assertStatus(429);
    expect($blocked->headers->get('Retry-After'))->not->toBeNull();
});

it('audits refusals of a known credential as the application actor, once a minute, without any secret', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application, [Scope::DocumentsRead]);
    $revoked = Developers::credential($context, $application, label: 'Antiga');
    app(ApplicationCredentials::class)->revoke($context, $application, $revoked->credential['id']);
    foreach ([1, 2, 3] as $_) {
        Developers::call('GET', '/api/v1/application', $revoked->reveal())->assertStatus(401);
    }
    Developers::call('GET', '/api/v1/probe/documents-write', $issued->reveal())->assertStatus(403);
    $rows = DB::table('audit_events')->where('event_type', 'credential.refused')->orderBy('occurred_at')->get();
    expect($rows)->toHaveCount(2)
        ->and($rows[0])->toMatchObject(['actor_type' => 'application', 'actor_id' => $application, 'target_type' => 'credential', 'target_id' => $revoked->credential['id'], 'result' => 'refused', 'error_code' => 'UNAUTHENTICATED', 'tenant_id' => $context->tenantId])
        ->and(json_decode($rows[0]->details, true))->toBe(['reason' => 'revoked'])
        ->and($rows[1])->toMatchObject(['error_code' => 'FORBIDDEN'])
        ->and(json_decode($rows[1]->details, true))->toBe(['reason' => 'scope']);
    expect(json_encode(DB::table('audit_events')->get()))->not->toContain(substr($revoked->reveal(), -43))->not->toContain(substr($issued->reveal(), -43));
});

it('refuses a credential of one application for objects and tenants it does not own: it knows only itself', function (): void {
    $one = Developers::context('one@example.test');
    $two = Developers::context('two@example.test');
    $appOne = Developers::application($one, 'Um');
    $appTwo = Developers::application($two, 'Dois');
    $tokenOne = Developers::credential($one, $appOne);
    $tokenTwo = Developers::credential($two, $appTwo);
    $a = json_decode((string) Developers::call('GET', '/api/v1/application', $tokenOne->reveal())->getContent(), true, 32, JSON_THROW_ON_ERROR);
    $b = json_decode((string) Developers::call('GET', '/api/v1/application', $tokenTwo->reveal())->getContent(), true, 32, JSON_THROW_ON_ERROR);
    expect($a['application_id'])->toBe($appOne)->and($b['application_id'])->toBe($appTwo)->and($a['credential_id'])->not->toBe($b['credential_id']);
    // Another workspace cannot manage this application, or its credentials, through the domain either.
    expect(fn () => app(ApplicationCredentials::class)->revoke($two, $appOne, $tokenOne->credential['id']))->toThrow(DomainRefused::class)
        ->and(fn () => app(ApplicationCredentials::class)->create($two, $appOne, 'x', [Scope::DocumentsRead], null))->toThrow(DomainRefused::class)
        ->and(app(Applications::class)->find($two->tenantId, $appOne))->toBeNull()
        ->and(DB::table('application_credentials')->where('id', $tokenOne->credential['id'])->value('status'))->toBe('active');
});

it('refuses a still-active credential whose application was disabled, even if its credentials were not revoked', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(200);
    DB::update("UPDATE applications SET status = 'disabled' WHERE id = ?", [$application]);
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(401);
});

it('stops authenticating the moment the user, the workspace or the membership is suspended', function (string $kind): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(200);
    // The statuses AuthoritySuspension writes; the operator command needs an initialized installation.
    match ($kind) {
        'user' => DB::update("UPDATE users SET status = 'suspended' WHERE id = ?", [$context->userId]),
        'tenant' => DB::update("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$context->tenantId]),
        'membership' => DB::update("UPDATE tenant_memberships SET status = 'revoked' WHERE user_id = ?", [$context->userId]),
    };
    expect(Developers::call('GET', '/api/v1/application', $issued->reveal())->getStatusCode())->toBe(401);
})->with(['user', 'tenant', 'membership']);

it('audits a wrong secret without saying the application acted, and answers it like any other refusal', function (): void {
    $context = Developers::context();
    $application = Developers::application($context);
    $issued = Developers::credential($context, $application);
    $wrong = substr($issued->reveal(), 0, -43).str_repeat('A', 43);
    $refused = Developers::call('GET', '/api/v1/application', $wrong);
    $unknown = Developers::call('GET', '/api/v1/application', 'sp_sandbox_'.str_repeat('z', 16).'_'.str_repeat('A', 43));
    $refused->assertStatus(401);
    $unknown->assertStatus(401);
    expect(array_diff_key(json_decode((string) $refused->getContent(), true), ['correlation_id' => 1]))
        ->toBe(array_diff_key(json_decode((string) $unknown->getContent(), true), ['correlation_id' => 1]));
    $rows = DB::table('audit_events')->where('event_type', 'credential.refused')->get();
    expect($rows)->toHaveCount(1)
        ->and($rows[0])->toMatchObject(['actor_type' => 'system', 'actor_id' => null, 'target_type' => 'credential', 'target_id' => $issued->credential['id'], 'tenant_id' => $context->tenantId, 'result' => 'refused'])
        ->and(json_decode($rows[0]->details, true))->toBe(['reason' => 'secret']);
});

it('answers GET /api/v1/application, success and errors, exactly as the published schemas say', function (): void {
    $context = Developers::context();
    $issued = Developers::credential($context, Developers::application($context), [Scope::DocumentsRead], 30);
    $never = Developers::credential($context, Developers::application($context, 'Sem prazo'));
    $conforms = function (TestResponse $response, int $status, string $schema): void {
        $response->assertStatus($status);
        $result = Schemas::validator()->validate(json_decode((string) $response->getContent(), false, 32, JSON_THROW_ON_ERROR), Schemas::BASE.'v1/'.$schema);
        expect($result->isValid())->toBeTrue("$status does not match $schema: ".$response->getContent());
    };
    foreach ([$issued, $never] as $credential) {
        $conforms(Developers::call('GET', '/api/v1/application', $credential->reveal()), 200, 'hub/public-api.schema.json#/$defs/CurrentApplication');
    }
    $conforms(Developers::call('GET', '/api/v1/application', null), 401, 'errors.schema.json#/$defs/HttpError');
    $conforms(Developers::call('GET', '/api/v1/application', 'sp_sandbox_x'), 401, 'errors.schema.json#/$defs/HttpError');
    $conforms(Developers::call('GET', '/api/v1/application', $issued->reveal(), host: 'console.signport.test'), 404, 'errors.schema.json#/$defs/HttpError');
    config()->set('signport.public_api_requests_per_minute_per_credential', 0);
    $conforms(Developers::call('GET', '/api/v1/application', $issued->reveal()), 429, 'errors.schema.json#/$defs/HttpError');
});
