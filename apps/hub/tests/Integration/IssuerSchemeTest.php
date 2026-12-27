<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Testing\TestResponse;
use Tests\Support\Hub;

/** A browser behind the proxy: it keeps cookies and sends the CSRF token, and every request arrives as plain HTTP. */
final class ProxiedBrowser
{
    /** @var array<string, string> */
    public array $cookies = [];

    public ?string $csrf = null;

    /**
     * @param  array<string, string>  $form
     * @param  array<string, string>  $server
     */
    public function send(string $method, string $path, array $form = [], bool $inertia = false, array $server = []): TestResponse
    {
        app('session')->forgetDrivers();
        app()->forgetInstance('session.store');
        $server += ['HTTP_ACCEPT' => 'text/html'];
        if ($this->csrf !== null) {
            $server['HTTP_X_XSRF_TOKEN'] = $this->csrf;
        }
        if ($inertia) {
            $server['HTTP_X_INERTIA'] = 'true';
            $server['HTTP_X_INERTIA_VERSION'] = app(HandleInertiaRequests::class)->version(request()) ?? '';
        }
        $plain = 'http://'.substr(Hub::ORIGIN, strlen('https://'));
        $response = test()->call($method, $plain.$path, $form, $this->cookies, [], $server);
        foreach ($response->headers->getCookies() as $cookie) {
            if ($cookie->getName() === 'XSRF-TOKEN') {
                $this->csrf = $cookie->getValue();
            }
            $this->cookies[$cookie->getName()] = (string) $cookie->getValue();
        }

        return $response;
    }
}

/** Behind a proxy that ends TLS the request is plain HTTP; what the page loads and where it sends must still be https. */
beforeEach(function (): void {
    $this->hub = Hub::initialized();
    $public = $this->hub->path('public');
    mkdir("$public/build", 0700, true);
    file_put_contents("$public/build/manifest.json", json_encode([
        'resources/js/app.tsx' => ['file' => 'assets/app.js', 'src' => 'resources/js/app.tsx', 'isEntry' => true, 'css' => ['assets/app.css']],
    ], JSON_THROW_ON_ERROR));
    app()->usePublicPath($public);
    $this->plain = 'http://'.substr(Hub::ORIGIN, strlen('https://'));
    $this->policy = "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; "
        ."font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
});

afterEach(function (): void {
    $this->hub->destroy();
});

it('loads every script and style of /entrar from the issuer origin, whatever the request says its scheme is', function (array $headers): void {
    $response = test()->get($this->plain.'/entrar', $headers)->assertOk();
    preg_match_all('#<(?:script|link)\b[^>]*?\s(?:src|href)="(?!data:)([^"]+)"#', (string) $response->getContent(), $found);
    expect($found[1])->toContain(Hub::ORIGIN.'/build/assets/app.js', Hub::ORIGIN.'/build/assets/app.css')
        ->and(array_filter($found[1], static fn (string $url): bool => ! str_starts_with($url, Hub::ORIGIN.'/')))->toBe([])
        ->and($response->headers->get('Content-Security-Policy'))->toBe($this->policy);
})->with([
    'no forwarding header' => [[]],
    'the header of the proxy' => [['X-Forwarded-Proto' => 'https']],
    'a header that says http' => [['X-Forwarded-Proto' => 'http']],
]);

it('keeps sign-in, Inertia navigation, authenticated redirects and sign-out on the issuer origin', function (): void {
    app(AccountService::class)->createVerified('Ana Teste', 'ana@example.test', 'synthetic correct horse battery');
    $browser = new ProxiedBrowser;
    $to = static fn (TestResponse $response): string => (string) $response->headers->get('Location');

    expect($to($browser->send('GET', '/')->assertRedirect()))->toBe(Hub::ORIGIN.'/entrar');
    $browser->send('GET', '/entrar')->assertOk();
    $signedIn = $browser->send('POST', '/entrar', ['email' => 'ana@example.test', 'password' => 'synthetic correct horse battery'], inertia: true);
    expect($to($signedIn->assertRedirect()))->toBe(Hub::ORIGIN);

    foreach (['/', '/configuracoes'] as $path) {
        $page = $browser->send('GET', $path, inertia: true)->assertOk();
        // The address Inertia puts in the history: relative, so it cannot name another scheme.
        expect($page->json('url'))->toBe($path)
            ->and($page->headers->get('Content-Security-Policy'))->toBe($this->policy)
            ->and((string) $page->getContent())->not->toContain('http:\/\/', 'http://');
    }
    expect($to($browser->send('GET', '/entrar')->assertRedirect()))->toBe(Hub::ORIGIN);

    expect($to($browser->send('POST', '/sair', inertia: true)->assertRedirect()))->toStartWith(Hub::ORIGIN.'/');
    expect($to($browser->send('GET', '/')->assertRedirect()))->toBe(Hub::ORIGIN.'/entrar');
});

it('takes neither scheme, host, port nor prefix from a forwarding header, listed proxy or not', function (string $proxies): void {
    config()->set('signport.trusted_proxies', $proxies);
    $hostile = [
        'HTTP_X_FORWARDED_PROTO' => 'http', 'HTTP_X_FORWARDED_HOST' => 'evil.example.test', 'HTTP_X_FORWARDED_PORT' => '8080',
        'HTTP_X_FORWARDED_PREFIX' => '/evil', 'HTTP_FORWARDED' => 'host=evil.example.test;proto=http',
    ];
    $browser = new ProxiedBrowser;

    expect((string) $browser->send('GET', '/', server: $hostile)->headers->get('Location'))->toBe(Hub::ORIGIN.'/entrar');
    $page = (string) $browser->send('GET', '/entrar', server: $hostile)->assertOk()->getContent();
    expect($page)->toContain(Hub::ORIGIN.'/build/assets/app.js')->not->toContain('evil', ':8080', 'http://');
})->with(['no proxy listed' => [''], 'the proxy listed' => ['127.0.0.1']]);
