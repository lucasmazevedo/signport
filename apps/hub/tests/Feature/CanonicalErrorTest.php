<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Middleware\CorrelationId;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Illuminate\Session\TokenMismatchException;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;

const SENT_ID = '0190c9b2-7e0a-7c3b-9d3c-8a6f1e2b4c5d';

beforeEach(function (): void {
    Route::get('/_t/ok', fn () => response()->json(['ok' => true]));
    Route::post('/_t/echo', fn () => response()->json(['ok' => true]));
    Route::get('/_t/boom', fn () => throw new RuntimeException('secret detail: password=hunter2'));
    Route::get('/_t/validation', fn () => throw ValidationException::withMessages(['x' => 'secret field detail']));
    Route::get('/_t/unauthenticated', fn () => throw new AuthenticationException);
    Route::get('/_t/forbidden', fn () => throw new AuthorizationException('secret'));
    Route::get('/_t/csrf', fn () => throw new TokenMismatchException);
    Route::get('/_t/throttled', fn () => throw new ThrottleRequestsException('x', null, ['Retry-After' => 7]));
    Route::get('/_t/maintenance', fn () => abort(503));
});

it('answers canonical errors without leaking details', function (string $method, string $uri, int $status, string $code, bool $retryable): void {
    $response = $this->call($method, $uri);

    $response->assertStatus($status)->assertHeader('Content-Type', 'application/json')->assertHeader('Cache-Control', 'no-store, private');
    $body = $response->json();
    expect(array_keys($body))->toBe(['code', 'message', 'correlation_id', 'retryable'])
        ->and($body['code'])->toBe($code)
        ->and($body['retryable'])->toBe($retryable)
        ->and($body['correlation_id'])->toBe($response->headers->get(CorrelationId::HEADER))
        ->and((string) $response->getContent())->not->toContain('secret')->not->toContain('hunter2')->not->toContain('trace');
})->with([
    'unknown route' => ['GET', '/nope', 404, 'NOT_FOUND', false],
    'unsupported method answers 404, not 405' => ['DELETE', '/_t/ok', 404, 'NOT_FOUND', false],
    'unexpected exception' => ['GET', '/_t/boom', 500, 'INTERNAL_ERROR', false],
    'validation' => ['GET', '/_t/validation', 422, 'VALIDATION_FAILED', false],
    'authentication, never a redirect' => ['GET', '/_t/unauthenticated', 401, 'UNAUTHENTICATED', false],
    'authorization' => ['GET', '/_t/forbidden', 403, 'FORBIDDEN', false],
    'CSRF, never 419' => ['GET', '/_t/csrf', 403, 'FORBIDDEN', false],
    'rate limit' => ['GET', '/_t/throttled', 429, 'RATE_LIMITED', true],
    'unavailable' => ['GET', '/_t/maintenance', 503, 'SERVICE_UNAVAILABLE', true],
]);

it('keeps Retry-After on rate limiting', function (): void {
    $this->get('/_t/throttled')->assertHeader('Retry-After', '7');
});

it('echoes a canonical correlation id on success and failure', function (): void {
    $this->get('/_t/ok', [CorrelationId::HEADER => SENT_ID])->assertOk()->assertHeader(CorrelationId::HEADER, SENT_ID);
    $this->get('/nope', [CorrelationId::HEADER => SENT_ID])->assertStatus(404)->assertJsonPath('correlation_id', SENT_ID);
});

it('generates a correlation id when none is sent', function (): void {
    $first = $this->get('/_t/ok')->headers->get(CorrelationId::HEADER);
    $second = $this->get('/_t/ok')->headers->get(CorrelationId::HEADER);

    expect($first)->toMatch('/\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/')->not->toBe($second);
});

it('refuses a malformed correlation id instead of replacing it silently', function (string $value): void {
    $response = $this->get('/_t/ok', [CorrelationId::HEADER => $value]);

    $response->assertStatus(422)->assertJsonPath('code', 'VALIDATION_FAILED');
    expect($response->json('correlation_id'))->not->toBe($value);
})->with([
    'not a uuid' => ['abc'],
    'upper case' => [strtoupper(SENT_ID)],
    'trailing newline' => [SENT_ID."\n"],
    'braces' => ['{'.SENT_ID.'}'],
    'empty' => [''],
]);

it('refuses a body above the limit with 413', function (): void {
    config()->set('signport.max_body_bytes', 8);

    $this->call('POST', '/_t/echo', content: '123456789')->assertStatus(413)->assertJsonPath('code', 'PAYLOAD_TOO_LARGE');
    $this->call('POST', '/_t/echo', content: '12345678')->assertOk();
    $this->call('POST', '/_t/echo', server: ['CONTENT_LENGTH' => '9'], content: '1')->assertStatus(413);
});

it('never emits debug detail even with APP_DEBUG on', function (): void {
    config()->set('app.debug', true);

    $content = (string) $this->get('/_t/boom')->getContent();

    expect($content)->not->toContain('hunter2')->not->toContain('RuntimeException')->not->toContain(base_path());
});

it('refuses multipart bodies, whose size PHP would hide from the application', function (string $contentType): void {
    $this->call('POST', '/_t/echo', server: ['CONTENT_TYPE' => $contentType])
        ->assertStatus(422)->assertJsonPath('code', 'VALIDATION_FAILED');
})->with(['multipart/form-data; boundary=B', 'Multipart/Form-Data; boundary=B', 'multipart/mixed']);
