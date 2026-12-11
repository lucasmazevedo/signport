<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Infrastructure\Cryptography\Json\StrictJsonError;
use App\Infrastructure\Cryptography\Json\StrictJsonException;
use App\Infrastructure\Cryptography\Jws\JwsIssuanceFailed;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Infrastructure\Cryptography\Jws\JwsRejection;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Route;

it('answers every JWS refusal with the same 401 and no reason', function (): void {
    $bodies = [];
    foreach (JwsRejection::cases() as $i => $reason) {
        Route::get("/_t/jws/$i", fn () => throw new JwsRejected($reason));
        $response = $this->get("/_t/jws/$i")->assertStatus(401);
        $body = $response->json();
        unset($body['correlation_id']);
        $bodies[] = $body;
    }
    expect(array_unique($bodies, SORT_REGULAR))->toHaveCount(1)
        ->and($bodies[0])->toBe(['code' => 'AUTHORIZATION_INVALID', 'message' => 'The authorization is not valid.', 'retryable' => false]);
});

// The parser also reads stored and upstream data, so a failure is a client error only where a request boundary
// says so; unmapped, it is an internal error.
it('does not blame the client for a parser or issuance failure', function (Throwable $failure): void {
    Route::get('/_t/internal', fn () => throw $failure);
    $this->get('/_t/internal')->assertStatus(500)->assertJsonPath('code', 'INTERNAL_ERROR')->assertDontSee('duplicate');
})->with([
    'stored or upstream JSON' => [new StrictJsonException(StrictJsonError::DuplicateMember, 7)],
    'issuance outside the profile' => [new JwsIssuanceFailed(JwsRejection::CompactForm)],
]);

it('does not report refused tokens as application errors', function (): void {
    Exceptions::fake();
    Route::get('/_t/refused', fn () => throw new JwsRejected(JwsRejection::Signature));
    $this->get('/_t/refused')->assertStatus(401);
    Exceptions::assertNothingReported();
});
