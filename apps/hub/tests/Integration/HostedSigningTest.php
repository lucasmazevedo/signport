<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Accounts\AccountTokens;
use App\Domain\Signatures\SentRequests;
use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Session\PendingInvitation;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Hub;
use Tests\Support\Invited;

/**
 * The hosted invitation over HTTP, as a browser walks it: the link, the exchange, sign-in and registration on the way,
 * acceptance, and what the signer then reaches. Synthetic data only.
 */
final class InvitedBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    $this->hub = Hub::initialized();
    InvitedBrowser::$cookies = [];
    InvitedBrowser::$csrf = null;
    $this->p = Invited::people();
    [$this->request, $this->token] = $this->p->invite();
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param array<string, mixed> $form */
function hs(string $method, string $path, array $form = [], bool $inertia = false, bool $csrf = true): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $server = ['HTTP_ACCEPT' => 'application/json'];
    if ($csrf && InvitedBrowser::$csrf !== null) {
        $server['HTTP_X_XSRF_TOKEN'] = InvitedBrowser::$csrf;
    }
    if ($inertia) {
        $server['HTTP_X_INERTIA'] = 'true';
        $server['HTTP_X_INERTIA_VERSION'] = app(HandleInertiaRequests::class)->version(request()) ?? '';
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, InvitedBrowser::$cookies, [], $server);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            InvitedBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() === 1 || (string) $cookie->getValue() === '') {
            unset(InvitedBrowser::$cookies[$cookie->getName()]);
        } else {
            InvitedBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function hsFollow(string $request, string $token): TestResponse
{
    hs('GET', "/sign/$request");
    hs('GET', "/sign/$request/sessao");

    return hs('POST', "/sign/$request/convite", ['token' => $token]);
}

/** @return array<string, mixed> */
function hsProps(string $path): array
{
    $response = hs('GET', $path, inertia: true);
    expect($response->getStatusCode())->toBe(200, (string) $response->getContent());

    return $response->json('props');
}

function hsSignIn(string $email): TestResponse
{
    hs('GET', '/entrar', inertia: true);

    return hs('POST', '/entrar', ['email' => $email, 'password' => Invited::PASSWORD], inertia: true);
}

it('walks from the link through sign-in to the assigned version and nothing else', function (): void {
    $review = "/sign/{$this->request}/revisar";
    expect(hsFollow($this->request, $this->token)->getStatusCode())->toBe(204);
    $props = hsProps($review);
    expect($props['invitation'])->toBe(['state' => 'usable', 'forYou' => false, 'purpose' => null, 'expiresAt' => null])
        ->and($props['account'])->toBeNull()
        ->and(json_encode($props))->not->toContain($this->token)->not->toContain('bia@example.test')->not->toContain('Contrato');

    expect(hsSignIn('bia@example.test')->headers->get('Location'))->toEndWith($review);
    $props = hsProps($review);
    expect($props['invitation']['forYou'])->toBeTrue()->and($props['account'])->toBe(['email' => 'bia@example.test'])
        ->and(json_encode($props))->not->toContain($this->token)->not->toContain('Contrato');

    // Neither the token nor its hash is kept in the session; the cookie is encrypted, HttpOnly and host-only.
    expect(json_encode(DB::table('sessions')->pluck('payload')->map(fn (string $p): string => (string) base64_decode($p, true))))
        ->not->toContain($this->token)->not->toContain(hash('sha256', $this->token));

    hs('POST', "/sign/{$this->request}/aceitar")->assertStatus(303)->assertHeader('Location', Hub::ORIGIN."/assinaturas/{$this->request}");
    expect(InvitedBrowser::$cookies)->not->toHaveKey(PendingInvitation::COOKIE);
    $request = hsProps("/assinaturas/{$this->request}")['request'];
    expect($request['version'])->toBe(1)->and($request['status'])->toBe('open')->and($request['own'])->toBeFalse();
    hs('GET', "/assinaturas/{$this->request}/arquivo")->assertOk();
    foreach (["/documentos/{$this->p->document}", "/documentos/{$this->p->document}/versoes/1/arquivo",
        "/documentos/{$this->p->document}/versoes/2/visualizar", "/assinaturas/enviadas/{$this->request}"] as $path) {
        expect(hs('GET', $path)->getStatusCode())->toBe(404, $path);
    }
    // Coming back to the link's review goes to the request.
    hs('GET', $review)->assertStatus(303);
});

it('sets the invitation cookie as the browser requires for its prefix', function (): void {
    hs('GET', "/sign/{$this->request}/sessao");
    $response = hs('POST', "/sign/{$this->request}/convite", ['token' => $this->token]);
    $cookie = collect($response->headers->getCookies())->first(fn ($c): bool => $c->getName() === PendingInvitation::COOKIE);

    expect($cookie->isSecure())->toBeTrue()->and($cookie->isHttpOnly())->toBeTrue()->and($cookie->getDomain())->toBeNull()
        ->and($cookie->getPath())->toBe('/')->and($cookie->getSameSite())->toBe('lax')
        ->and((string) $cookie->getValue())->not->toContain($this->token)->not->toContain(hash('sha256', $this->token));
});

it('carries the invitation through registration and e-mail confirmation', function (): void {
    config()->set('signport.registration', 'open');
    [$request, $token] = $this->p->invite('nova@example.test');
    hsFollow($request, $token);
    hs('GET', '/cadastro', inertia: true);
    hs('POST', '/cadastro', ['name' => 'Nova Pessoa', 'email' => 'nova@example.test', 'password' => Invited::PASSWORD, 'password_confirmation' => Invited::PASSWORD], inertia: true)->assertOk();
    // The confirmation link arrives from a mail client: no session cookie goes with it.
    unset(InvitedBrowser::$cookies['signport_session']);
    $account = app(AccountTokens::class)->issue((string) DB::table('users')->where('email', 'nova@example.test')->value('id'), 'email_verification', 600);
    hs('GET', '/verificar-email', inertia: true);
    hs('POST', '/verificar-email', ['token' => $account, 'password' => Invited::PASSWORD], inertia: true)->assertOk();

    expect(hsSignIn('nova@example.test')->headers->get('Location'))->toEndWith("/sign/$request/revisar")
        ->and(hsProps("/sign/$request/revisar")['invitation']['forYou'])->toBeTrue();
});

it('tells another account only that the invitation is not theirs, and binds nothing', function (): void {
    app(AccountService::class)->createVerified('Carla', 'carla@example.test', Invited::PASSWORD);
    hsFollow($this->request, $this->token);
    hsSignIn('carla@example.test');
    $props = hsProps("/sign/{$this->request}/revisar");

    expect($props['invitation'])->toBe(['state' => 'usable', 'forYou' => false, 'purpose' => null, 'expiresAt' => null])
        ->and(json_encode($props))->not->toContain('bia@example.test');
    hs('POST', "/sign/{$this->request}/aceitar")->assertStatus(303)->assertHeader('Location', Hub::ORIGIN."/sign/{$this->request}/revisar");
    expect(hs('GET', "/assinaturas/{$this->request}")->getStatusCode())->toBe(404)
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('awaiting_signer');
});

it('says a replaced, expired, cancelled or unknown link no longer works', function (string $change, string $state): void {
    match ($change) {
        'replaced' => $this->p->link($this->request),
        'expired' => Invited::expire($this->request),
        'cancelled' => app(SentRequests::class)->cancel($this->p->owner, $this->request),
        'unknown' => null,
    };
    hsFollow($this->request, $change === 'unknown' ? str_repeat('a', 43) : $this->token);

    expect(hsProps("/sign/{$this->request}/revisar")['invitation']['state'])->toBe($state);
})->with([['replaced', 'invalid'], ['expired', 'expired'], ['cancelled', 'invalid'], ['unknown', 'invalid']]);

it('exchanges and accepts only with the CSRF token, and accepts only signed in', function (): void {
    hs('GET', "/sign/{$this->request}/sessao");
    hs('POST', "/sign/{$this->request}/convite", ['token' => $this->token], csrf: false)->assertForbidden();
    hsFollow($this->request, $this->token);
    hs('POST', "/sign/{$this->request}/aceitar", csrf: false)->assertForbidden();
    expect(hs('POST', "/sign/{$this->request}/aceitar")->headers->get('Location'))->toEndWith('/entrar')
        ->and(DB::table('signing_requests')->where('id', $this->request)->value('status'))->toBe('awaiting_signer')
        // Losing the session on the way does not lose the invitation.
        ->and(InvitedBrowser::$cookies)->toHaveKey(PendingInvitation::COOKIE);
});

it('creates, resends and cancels an invitation from the App, showing only the sender', function (): void {
    hsSignIn('ana@example.test');
    $path = "/documentos/{$this->p->document}/versoes/2/convite";
    expect(hsProps($path)['version'])->toBe(2);
    $bad = hs('POST', $path, ['email' => 'nope', 'purpose' => 'document_signature', 'days' => '7'], inertia: true);
    expect($bad->json('props.errors.email'))->toContain('e-mail');
    $created = hs('POST', $path, ['email' => 'davi@example.test', 'purpose' => 'report_signature', 'days' => '1'], inertia: true);
    $created->assertStatus(303);
    $sent = (string) parse_url((string) $created->headers->get('Location'), PHP_URL_PATH);
    expect(hsProps($sent)['request']['signerEmail'])->toBe('davi@example.test')
        ->and(collect(hsProps('/assinaturas')['sent'])->pluck('signerEmail')->all())->toContain('davi@example.test');
    hs('POST', "$sent/reenviar", inertia: true)->assertStatus(303);
    hs('POST', "$sent/cancelar", inertia: true)->assertStatus(303);
    expect(hsProps($sent)['request']['status'])->toBe('cancelled');

    InvitedBrowser::$cookies = [];
    InvitedBrowser::$csrf = null;
    hsSignIn('bia@example.test');
    expect(hs('GET', $sent)->getStatusCode())->toBe(404)
        ->and(hs('POST', "$sent/cancelar", inertia: true)->getStatusCode())->toBe(404)
        ->and(hs('GET', $path)->getStatusCode())->toBe(404);
});

it('does not pass a pending invitation to the next person at the browser, except from the invitation page', function (): void {
    app(AccountService::class)->createVerified('Carla', 'carla@example.test', Invited::PASSWORD);
    hsFollow($this->request, $this->token);
    hsSignIn('carla@example.test');
    hs('POST', '/sair', ['keepInvitation' => true], inertia: true)->assertStatus(303);
    expect(InvitedBrowser::$cookies)->toHaveKey(PendingInvitation::COOKIE);
    hsSignIn('carla@example.test');
    hs('POST', '/sair', inertia: true)->assertStatus(303);
    expect(InvitedBrowser::$cookies)->not->toHaveKey(PendingInvitation::COOKIE)
        ->and(hsSignIn('bia@example.test')->headers->get('Location'))->not->toContain('/sign/');
});
