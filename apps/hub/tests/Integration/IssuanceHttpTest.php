<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Signatures\AttemptStatus;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Http\Controllers\Api\V1\ConsumeAuthorizationController;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Support\Consumption;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Issuance;
use Tests\Support\TransportFixture;

/** A5 over HTTP: session, CSRF, the consent view over the exact document (AC-39) and the issuance route. */
const PASSWORD = 'synthetic-password-for-tests';

const ROUTE = Hub::ORIGIN.'/api/v1/local/authorizations';

beforeEach(function (): void {
    [$this->hub] = Hub::withActiveKey();
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->domain = Domain::tenant('http');
    DB::update('UPDATE users SET password = ? WHERE id = ?', [Hash::make(PASSWORD), $this->domain->user]);
    $this->email = DB::scalar('SELECT email FROM users WHERE id = ?', [$this->domain->user]);
    TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url());
    $this->session = null;
});

afterEach(function (): void {
    $this->hub->destroy();
});

/**
 * One request of the browser that holds the current session cookie.
 *
 * @param  array<string, string>  $headers
 * @param  array<string, string>  $form
 */
function browse(string $method, string $path, array $form = [], array $headers = [], ?string $body = null): TestResponse
{
    // A new request starts from the cookie alone, as with a real worker.
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    app('auth')->forgetGuards();
    $cookies = test()->session === null ? [] : ['signport_session' => test()->session];
    $server = [];
    foreach ($headers as $name => $value) {
        $name = strtoupper(str_replace('-', '_', $name));
        $server[$name === 'CONTENT_TYPE' ? $name : "HTTP_$name"] = $value;
    }
    $response = test()->call($method, str_starts_with($path, 'https://') ? $path : Hub::ORIGIN.$path, $form, $cookies, [], $server, $body);
    $cookie = $response->getCookie('signport_session', false);
    if ($cookie !== null) {
        test()->session = $cookie->getValue();
    }

    return $response;
}

/** @return string the CSRF token of the signed-in session */
function signIn(): string
{
    preg_match('/name="_token" value="([^"]+)"/', (string) browse('GET', '/login')->getContent(), $found);
    $response = browse('POST', '/login', ['_token' => $found[1], 'email' => test()->email, 'password' => PASSWORD])->assertOk();
    preg_match('/name="_token" value="([^"]+)"/', (string) $response->getContent(), $after);

    return $after[1];
}

/** @param array<string, string> $headers */
function postIssue(string $token, string $body, array $headers = []): TestResponse
{
    return browse('POST', ROUTE, [], ['Content-Type' => 'application/json', 'X-XSRF-TOKEN' => $token, ...$headers], $body);
}

function bodyFor(string $attempt): string
{
    return (string) json_encode(['attempt_id' => $attempt]);
}

it('takes a signer from login over the exact document to an authorization', function (): void {
    $attempt = Issuance::prepared($this->domain);
    $token = signIn();

    $page = browse('GET', "/consent/$attempt")->assertOk();
    $html = (string) $page->getContent();
    $sha = DB::scalar('SELECT v.sha256 FROM signing_attempts a JOIN document_versions v ON v.id = a.document_version_id WHERE a.id = ?', [$attempt]);
    expect($html)->toContain($sha)->toContain("/consent/$attempt/document")
        ->and($page->headers->get('Cache-Control'))->toContain('no-store')
        ->and($page->headers->get('Content-Security-Policy'))->toContain("default-src 'none'")->toContain("frame-ancestors 'none'")
        ->and($page->headers->get('X-Frame-Options'))->toBe('DENY');

    // AC-39: the document route serves the exact immutable bytes.
    $document = browse('GET', "/consent/$attempt/document")->assertOk();
    expect(hash('sha256', (string) $document->getContent()))->toBe($sha)
        ->and($document->headers->get('Content-Type'))->toBe('application/pdf')
        ->and($document->headers->get('Content-Disposition'))->toStartWith('inline; filename="documento-v')
        ->and($document->headers->get('Cache-Control'))->toContain('no-store');

    preg_match('/name="manifest_sha256" value="([0-9a-f]{64})"/', $html, $manifest);
    // Post, redirect, get: reloading what follows the consent asks for a page and never posts the consent again.
    $recorded = browse('POST', "/consent/$attempt", ['_token' => $token, 'manifest_sha256' => $manifest[1]])->assertStatus(303);
    expect(parse_url((string) $recorded->headers->get('Location'), PHP_URL_PATH))->toBe("/consent/$attempt");
    foreach (['followed', 'reloaded'] as $visit) {
        browse('GET', "/consent/$attempt")->assertOk()->assertSee('Consentimento registrado');
    }
    Issuance::answer($attempt);

    $issued = postIssue($token, bodyFor($attempt), ['Idempotency-Key' => 'synthetic-http-key-000001'])->assertStatus(201);
    Issuance::answer($attempt);
    $replayed = postIssue($token, bodyFor($attempt), ['Idempotency-Key' => 'synthetic-http-key-000001'])->assertStatus(201);

    expect($replayed->getContent())->toBe($issued->getContent())
        ->and($issued->headers->get('Cache-Control'))->toContain('no-store')
        ->and($issued->json('consent'))->toBeArray()
        ->and($issued->json('attempt_id'))->toBe($attempt);
});

it('sends a consent page whose attempt has moved on to the state of the attempt', function (): void {
    $attempt = Issuance::prepared($this->domain);
    $token = signIn();
    preg_match('/name="manifest_sha256" value="([0-9a-f]{64})"/', (string) browse('GET', "/consent/$attempt")->getContent(), $manifest);
    browse('POST', "/consent/$attempt", ['_token' => $token, 'manifest_sha256' => $manifest[1]])->assertStatus(303);
    browse('POST', "/consent/$attempt/withdraw", ['_token' => $token])->assertOk();

    $away = browse('GET', "/consent/$attempt")->assertStatus(303);
    expect(parse_url((string) $away->headers->get('Location'), PHP_URL_PATH))->toBe("/attempts/$attempt");
});

it('keeps only the session id, the user and the CSRF token on the server', function (): void {
    $attempt = Issuance::prepared($this->domain);
    signIn();
    browse('GET', "/consent/$attempt")->assertOk();

    $row = DB::selectOne('SELECT ip_address, user_agent, payload FROM sessions WHERE payload <> ? ORDER BY last_activity DESC LIMIT 1', ['']);
    $data = unserialize((string) base64_decode($row->payload), ['allowed_classes' => false]);
    expect($row->ip_address)->toBeNull()->and($row->user_agent)->toBeNull()
        // Plan §18.2.1: the user and the CSRF token; `_flash` is the framework's own, empty bookkeeping.
        ->and(array_values(array_diff(array_keys($data), ['_flash'])))->toEqualCanonicalizing(['_token', 'session_generation', 'user_id']);
});

it('sets a secure, http-only, same-site session cookie', function (): void {
    $cookie = browse('GET', '/login')->getCookie('signport_session', false);

    expect($cookie->isSecure())->toBeTrue()->and($cookie->isHttpOnly())->toBeTrue()->and($cookie->getSameSite())->toBe('strict');
});

it('answers 401 without a session, never a redirect', function (): void {
    $attempt = Issuance::consented($this->domain);

    postIssue('anything', bodyFor($attempt))->assertStatus(401)->assertJsonPath('code', 'UNAUTHENTICATED');
    browse('GET', "/consent/$attempt")->assertStatus(401);
    browse('GET', "/consent/$attempt/document")->assertStatus(401);
});

it('refuses a wrong password and an unknown address alike, and limits attempts', function (): void {
    preg_match('/name="_token" value="([^"]+)"/', (string) browse('GET', '/login')->getContent(), $found);
    $wrong = (string) browse('POST', '/login', ['_token' => $found[1], 'email' => $this->email, 'password' => 'wrong'])->assertOk()->getContent();
    $unknown = (string) browse('POST', '/login', ['_token' => $found[1], 'email' => 'nobody@example.test', 'password' => 'wrong'])->assertOk()->getContent();
    expect($unknown)->toBe($wrong)->toContain('role="alert"');

    for ($i = 0; $i < 5; $i++) {
        $last = browse('POST', '/login', ['_token' => $found[1], 'email' => $this->email, 'password' => 'wrong']);
    }
    $last->assertStatus(429);
});

it('starts a new session at login and ends it at logout', function (): void {
    browse('GET', '/login');
    $before = $this->session;
    $token = signIn();
    expect($this->session)->not->toBe($before);
    $signedIn = $this->session;

    browse('POST', '/logout', ['_token' => $token])->assertOk();
    $this->session = $signedIn;
    postIssue($token, bodyFor('01900000-0000-7000-8000-000000000000'))->assertStatus(401);
});

it('refuses a state-changing request without the token of its session (403)', function (): void {
    $attempt = Issuance::consented($this->domain);
    signIn();

    postIssue('forged', bodyFor($attempt), ['Origin' => Hub::ORIGIN, 'Sec-Fetch-Site' => 'same-origin'])
        ->assertStatus(403)->assertJsonPath('code', 'FORBIDDEN');
    browse('POST', "/consent/$attempt/withdraw", [], ['Sec-Fetch-Site' => 'same-origin'])->assertStatus(403);
    expect(DB::scalar('SELECT count(*) FROM local_authorizations'))->toBe(0)
        ->and(DB::scalar('SELECT withdrawn_at IS NULL FROM consents WHERE attempt_id = ?', [$attempt]))->toBeTrue();
});

it('refuses another host, another method and method override', function (): void {
    $attempt = Issuance::consented($this->domain);
    $token = signIn();

    browse('POST', 'https://evil.example.test/api/v1/local/authorizations', [], ['X-XSRF-TOKEN' => $token], bodyFor($attempt))->assertStatus(404);
    browse('GET', '/api/v1/local/authorizations')->assertStatus(404);
    postIssue($token, bodyFor($attempt), ['X-HTTP-Method-Override' => 'DELETE'])->assertStatus(422);
    browse('POST', "/consent/$attempt", ['_token' => $token, '_method' => 'PUT'])->assertStatus(422);
});

it('refuses anything but the one field the contract names', function (string $body, array $headers, int $status): void {
    $attempt = Issuance::consented($this->domain);
    $token = signIn();

    postIssue($token, str_replace('ATTEMPT', $attempt, $body), $headers)->assertStatus($status);
    expect(DB::scalar('SELECT count(*) FROM local_authorizations'))->toBe(0);
})->with([
    'extra property' => ['{"attempt_id":"ATTEMPT","tenant_id":"ATTEMPT"}', [], 422],
    'duplicate member' => ['{"attempt_id":"ATTEMPT","attempt_id":"ATTEMPT"}', [], 422],
    'not an id' => ['{"attempt_id":"x"}', [], 422],
    'not JSON' => ['attempt_id=ATTEMPT', [], 422],
    'form content type' => ['{"attempt_id":"ATTEMPT"}', ['Content-Type' => 'text/plain'], 422],
    'short idempotency key' => ['{"attempt_id":"ATTEMPT"}', ['Idempotency-Key' => 'short'], 422],
    'oversized' => ['{"attempt_id":"ATTEMPT","pad":"'.str_repeat('a', 17000).'"}', [], 413],
]);

it('answers 404 for another signer and serves them no document', function (): void {
    $other = Domain::tenant('other');
    $attempt = Issuance::consented($other);
    $token = signIn();

    postIssue($token, bodyFor($attempt))->assertStatus(404)->assertJsonPath('code', 'NOT_FOUND');
    browse('GET', "/consent/$attempt")->assertStatus(404);
    browse('GET', "/consent/$attempt/document")->assertStatus(404);
});

it('maps refusals to the canonical envelope', function (): void {
    $attempt = Issuance::prepared($this->domain);
    $token = signIn();

    $response = postIssue($token, bodyFor($attempt))->assertStatus(409)->assertJsonPath('code', 'CONSENT_REQUIRED')
        ->assertJsonPath('retryable', false);
    expect($response->json('correlation_id'))->toBeString();
});

it('answers the canonical 500 when the rows do not make valid claims', function (): void {
    $attempt = Issuance::consented($this->domain);
    DB::unprepared('ALTER TABLE signing_attempts DISABLE TRIGGER USER');
    DB::update("UPDATE signing_attempts SET origin = 'https://other.example.test' WHERE id = ?", [$attempt]);
    DB::unprepared('ALTER TABLE signing_attempts ENABLE TRIGGER USER');
    $token = signIn();

    $response = postIssue($token, bodyFor($attempt))->assertStatus(500)->assertJsonPath('code', 'INTERNAL_ERROR');
    expect((string) $response->getContent())->not->toContain('claims')->not->toContain('other.example');
});

it('ends the session of a suspended user', function (): void {
    $token = signIn();
    DB::update("UPDATE users SET status = 'suspended' WHERE id = ?", [$this->domain->user]);

    postIssue($token, bodyFor('01900000-0000-7000-8000-000000000000'))->assertStatus(401);
});

it('limits issuance per attempt', function (): void {
    config()->set('signport.issuances_per_minute_per_attempt', 1);
    $attempt = Issuance::consented($this->domain);
    $token = signIn();

    postIssue($token, bodyFor($attempt))->assertStatus(201);
    postIssue($token, bodyFor($attempt))->assertStatus(429);
});

it('does not let another user spend the attempt limit of its signer', function (): void {
    config()->set('signport.issuances_per_minute_per_attempt', 1);
    $attempt = Issuance::consented($this->domain);
    $other = Domain::tenant('limit');
    DB::update('UPDATE users SET password = ? WHERE id = ?', [Hash::make(PASSWORD), $other->user]);
    $own = $this->email;
    $this->email = DB::scalar('SELECT email FROM users WHERE id = ?', [$other->user]);
    $token = signIn();
    postIssue($token, bodyFor($attempt))->assertStatus(404);
    postIssue($token, bodyFor($attempt))->assertStatus(429);

    $this->session = null;
    $this->email = $own;
    postIssue(signIn(), bodyFor($attempt))->assertStatus(201);
});

// ---- A6a: the consume and revoke routes ----

const CONSUME = ROUTE.'/consume';

/** The native host: no session, no CSRF. @param array<string, string> $headers */
function postConsume(string $body, array $headers = []): TestResponse
{
    return browse('POST', CONSUME, [], ['Content-Type' => 'application/json', ...$headers], $body);
}

it('consumes for a host without any session, ignoring cookies', function (): void {
    $issued = Consumption::issued($this->domain);
    $this->session = 'not-a-session';

    $response = postConsume((string) json_encode($issued->body()))->assertOk()->assertJsonPath('status', 'consumed')
        ->assertHeader('Cache-Control', 'no-store, private');
    expect($response->headers->getCookies())->toBe([]);
});

it('answers every consume error canonically and never retryable', function (Closure $request, int $status, string $code): void {
    $issued = Consumption::issued($this->domain);
    config()->set('signport.consumptions_per_minute_per_network', 1);

    $response = $request($issued, $this)->assertStatus($status)->assertJsonPath('code', $code)->assertJsonPath('retryable', false);
    expect((string) $response->getContent())->not->toContain($issued->jws);
})->with([
    'invalid token' => [fn (Consumption $c) => postConsume((string) json_encode([...$c->body(), 'attempt_id' => (string) Str::uuid()])),
        401, 'AUTHORIZATION_INVALID'],
    'replay' => [function (Consumption $c) {
        $c->consume();

        return postConsume((string) json_encode($c->body()));
    }, 409, 'REPLAY'],
    'revoked' => [function (Consumption $c, $t) {
        app(RevokeAuthorization::class)->revoke($t->domain->user, $c->authorization, 'user_cancelled', null);

        return postConsume((string) json_encode($c->body()));
    }, 409, 'AUTHORIZATION_REVOKED'],
    'unknown member' => [fn (Consumption $c) => postConsume((string) json_encode([...$c->body(), 'extra' => 1])), 422, 'VALIDATION_FAILED'],
    'duplicate member' => [fn (Consumption $c) => postConsume('{"attempt_id":"x",'.substr((string) json_encode($c->body()), 1)), 422, 'VALIDATION_FAILED'],
    'not JSON' => [fn (Consumption $c) => postConsume((string) json_encode($c->body()), ['Content-Type' => 'text/plain']), 422, 'VALIDATION_FAILED'],
    'malformed correlation id' => [fn (Consumption $c) => postConsume((string) json_encode($c->body()), ['X-Correlation-Id' => 'x']),
        422, 'VALIDATION_FAILED'],
    'too large' => [fn () => postConsume(str_repeat(' ', 2_000_000)), 413, 'PAYLOAD_TOO_LARGE'],
    'rate limited' => [function (Consumption $c) {
        postConsume('{}');

        return postConsume((string) json_encode($c->body()));
    }, 429, 'RATE_LIMITED'],
    'gate closed' => [function (Consumption $c) {
        config()->set('signport.operating_mode', 'production');

        return postConsume((string) json_encode($c->body()));
    }, 503, 'SERVICE_UNAVAILABLE'],
]);

it('revokes for the signer session only, with CSRF and an idempotency key', function (): void {
    $issued = Consumption::issued($this->domain);
    $route = ROUTE."/{$issued->authorization}/revoke";
    $post = fn (string $token, string $body, array $headers = []): TestResponse => browse('POST', $route, [],
        ['Content-Type' => 'application/json', 'X-XSRF-TOKEN' => $token, ...$headers], $body);
    $post('x', '{"reason":"security"}')->assertStatus(401);
    $token = signIn();
    $post('wrong', '{"reason":"security"}')->assertStatus(403);
    $post($token, '{"reason":"key_revoked"}')->assertStatus(422);

    $key = ['Idempotency-Key' => 'synthetic-http-revoke-key-01'];
    $post($token, '{"reason":"security"}', $key)->assertOk()->assertJsonPath('status', 'revoked')->assertJsonPath('consumed_at', null);
    $post($token, '{"reason":"security"}', $key)->assertOk()->assertJsonPath('status', 'revoked');
    $post($token, '{"reason":"superseded"}', $key)->assertStatus(409)->assertJsonPath('code', 'IDEMPOTENCY_CONFLICT');
    browse('POST', ROUTE.'/'.Str::uuid7().'/revoke', [], ['Content-Type' => 'application/json', 'X-XSRF-TOKEN' => $token], '{"reason":"security"}')
        ->assertStatus(404)->assertJsonPath('code', 'NOT_FOUND');
    // Identifiers are canonical lowercase: another spelling is no resource, and changes nothing.
    browse('POST', ROUTE.'/'.strtoupper($issued->authorization).'/revoke', [], ['Content-Type' => 'application/json', 'X-XSRF-TOKEN' => $token],
        '{"reason":"security"}')->assertStatus(404);
    $consumed = Consumption::issued($this->domain);
    $consumed->consume();
    browse('POST', ROUTE."/{$consumed->authorization}/revoke", [], ['Content-Type' => 'application/json', 'X-XSRF-TOKEN' => $token],
        '{"reason":"security"}')->assertStatus(409)->assertJsonPath('code', 'CONFLICT');
});

it('records only the client network in the consume audit', function (string $address, string $prefix): void {
    expect(ConsumeAuthorizationController::prefix($address))->toBe($prefix);
})->with([['203.0.113.77', '203.0.113.0/24'], ['::ffff:203.0.113.77', '203.0.113.0/24'], ['2001:db8:1234:5678::9', '2001:db8:1234::/48']]);

it('shows an attempt and its authorization only to the signer, without writing or revealing anything else', function (): void {
    $attempt = Issuance::prepared($this->domain);
    $token = signIn();
    browse('GET', "/attempts/$attempt")->assertOk()->assertSee('awaiting_consent')->assertSee('nenhuma');

    preg_match('/name="manifest_sha256" value="([0-9a-f]{64})"/', (string) browse('GET', "/consent/$attempt")->getContent(), $manifest);
    browse('POST', "/consent/$attempt", ['_token' => $token, 'manifest_sha256' => $manifest[1]])->assertStatus(303);
    Issuance::answer($attempt);
    $jws = postIssue($token, bodyFor($attempt), ['Idempotency-Key' => 'synthetic-status-key-000001'])->assertStatus(201)->json('jws');

    $page = browse('GET', "/attempts/$attempt")->assertOk()->assertSee('awaiting_signature')->assertSee('issued');
    $row = DB::selectOne('SELECT jti, claims_sha256, manifest_sha256 FROM local_authorizations WHERE attempt_id = ?', [$attempt]);
    expect($page->headers->get('Cache-Control'))->toContain('no-store');
    foreach ([$row->jti, $row->claims_sha256, $row->manifest_sha256, explode('.', (string) $jws)[1], 'fingerprint'] as $private) {
        expect((string) $page->getContent())->not->toContain($private);
    }

    // A passed deadline is shown as expired; the row is left for the sweeper (plan §9.2).
    DB::statement('ALTER TABLE local_authorizations DISABLE TRIGGER ALL');
    DB::update("UPDATE local_authorizations SET issued_at = issued_at - interval '1 hour', not_before = not_before - interval '1 hour', "
        ."expires_at = expires_at - interval '1 hour' WHERE attempt_id = ?", [$attempt]);
    DB::statement('ALTER TABLE local_authorizations ENABLE TRIGGER ALL');
    browse('GET', "/attempts/$attempt")->assertOk()->assertSee('expired')->assertDontSee('issued');
    expect(DB::scalar('SELECT status FROM local_authorizations WHERE attempt_id = ?', [$attempt]))->toBe('issued');

    DB::update("UPDATE signing_attempts SET status = 'reconciliation_required', integrity_hold = true, failure_code = 'result_deadline', "
        .'state_version = state_version + 1 WHERE id = ?', [$attempt]);
    browse('GET', "/attempts/$attempt")->assertOk()->assertSee('reconciliation_required')->assertSee('result_deadline');
});

it('says an authorization was used only while the attempt still waits for its result', function (): void {
    $consumed = Consumption::issued($this->domain);
    $consumed->consume();
    signIn();
    browse('GET', "/attempts/$consumed->attempt")->assertOk()->assertSee('signing')->assertSee('já foi usada');

    app(SigningWorkflow::class)->cancelAttempt($this->domain->actor(), $consumed->attempt);
    browse('GET', "/attempts/$consumed->attempt")->assertOk()->assertSee('cancelled')->assertDontSee('já foi usada');
});

/** Sends the application's own log channel to a file, as configured for production but readable by the test. */
function captureLog(): string
{
    $file = test()->hub->path('hub.log');
    config(['logging.channels.stderr.level' => 'debug', 'logging.channels.stderr.with.stream' => $file]);
    app('log')->forgetChannel('stderr');

    return $file;
}

it('logs a database failure of a session read without the session id, the token or the statement (AC-24)', function (): void {
    $log = captureLog();
    $token = signIn();
    $id = (string) DB::table('sessions')->value('id');
    $cookie = (string) $this->session;
    DB::statement('ALTER TABLE sessions RENAME TO sessions_gone');
    try {
        $response = browse('GET', '/login', [], ['X-Correlation-Id' => '01890a5d-ac96-774b-bcce-b302099a8057']);
    } finally {
        DB::statement('ALTER TABLE sessions_gone RENAME TO sessions');
    }

    $response->assertStatus(500)->assertJsonPath('code', 'INTERNAL_ERROR');
    $written = (string) file_get_contents($log);
    expect($id)->not->toBe('')->and($written)->toContain('database failure', 'QueryException', '"sqlstate":"42P01"',
        'schema_or_privilege', '01890a5d-ac96-774b-bcce-b302099a8057');
    foreach ([$id, $token, $cookie, $this->email, 'select', 'sessions', 'Stack trace'] as $private) {
        expect($written)->not->toContain($private);
    }
});

it('logs a refused session write without the row that PostgreSQL describes (AC-24)', function (): void {
    $log = captureLog();
    signIn();
    $id = (string) DB::table('sessions')->value('id');
    DB::statement('ALTER TABLE sessions ADD CONSTRAINT synthetic_refusal CHECK (false) NOT VALID');
    try {
        browse('GET', '/login')->assertStatus(500)->assertJsonPath('code', 'INTERNAL_ERROR');
    } finally {
        DB::statement('ALTER TABLE sessions DROP CONSTRAINT synthetic_refusal');
    }

    $written = (string) file_get_contents($log);
    expect($written)->toContain('"sqlstate":"23514"', 'integrity_constraint');
    foreach ([$id, (string) DB::table('sessions')->value('payload'), 'Failing row', 'synthetic_refusal', 'update "', 'DETAIL'] as $private) {
        expect($written)->not->toContain($private);
    }
});

it('prints an uncaught database failure of a command without the statement (AC-24)', function (): void {
    DB::statement('ALTER TABLE local_authorizations RENAME TO local_authorizations_gone');
    try {
        $command = $this->hub->artisan('signport:authorizations:expire');
        $output = $command->output();
    } finally {
        DB::statement('ALTER TABLE local_authorizations_gone RENAME TO local_authorizations');
    }

    expect($command->wait())->not->toBe(0)->and($output)->toContain('database failure', '42P01')
        ->not->toContain('select')->not->toContain('local_authorizations');
});

it('answers 404 to another signer, 401 without a session and nothing without a usable mode', function (): void {
    $attempt = Issuance::prepared($this->domain);
    browse('GET', "/attempts/$attempt")->assertStatus(401);
    $other = Domain::tenant('status-other');
    $foreign = Issuance::prepared($other);
    signIn();

    browse('GET', "/attempts/$foreign")->assertNotFound();
    browse('GET', '/attempts/'.Str::uuid7())->assertNotFound();

    // The view itself refuses another member of the same tenant, whatever the caller checked before.
    $colleague = Domain::user('status-colleague@example.test');
    Domain::member($this->domain->tenant, $colleague);
    expect(fn () => app(AttemptStatus::class)->of(new Actor($this->domain->tenant, $colleague), $attempt))->toThrow(DomainRefused::class, 'not found');

    config()->set('signport.operating_mode', 'prealpha');
    browse('GET', "/attempts/$attempt")->assertStatus(503);
    // The view refuses by itself too, not only because the host middleware already did.
    expect(fn () => app(AttemptStatus::class)->of($this->domain->actor(), $attempt))->toThrow(DomainRefused::class, 'pre-alpha');
});
