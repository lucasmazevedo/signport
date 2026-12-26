<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\HandleInertiaRequests;
use App\Infrastructure\Contracts\SchemaValidator;
use App\Infrastructure\Cryptography\Jws\Es256PublicKey;
use App\Infrastructure\Cryptography\Jws\SelectionJwsVerifier;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Dispatch;
use Tests\Support\Hub;
use Tests\Support\Streams;
use Tests\Support\TransportFixture;

// The browser routes of the signing selection: the installation key, a scripted Engine and bytes that are no certificate.

const SEL_PASSWORD = 'synthetic correct horse battery';
const SEL_DER = "\x30\x03\x02\x01\x01";

final class SelectionBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    [$this->hub, $this->kid] = Hub::withActiveKey();
    config()->set('signport.console_origin', 'https://console.example.test');
    config()->set('signport.browser_selection', true);
    $this->engine = TransportFixture::fresh();
    Dispatch::point(TransportFixture::get()->url(), 'synthetic-token-0123456789abcdefghijklmnop', 600, 90);
    $accounts = app(AccountService::class);
    $this->ana = $accounts->createVerified('Ana Teste', 'ana@example.test', SEL_PASSWORD);
    $accounts->createVerified('Bia Teste', 'bia@example.test', SEL_PASSWORD);
    $actor = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->ana)->value('id'), $this->ana);
    $document = app(DocumentIntake::class)->createDocument($actor, Streams::of(Streams::pdf(3_000, 'ana')), 'Contrato.pdf');
    selSignIn('ana@example.test');
    $started = sel('POST', "/documentos/{$document->documentId}/versoes/1/assinatura");
    expect($started->getStatusCode())->toBe(303);
    $this->request = basename((string) $started->headers->get('Location'));
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param array<string, string> $server */
function sel(string $method, string $path, ?string $body = null, array $server = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (SelectionBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = SelectionBrowser::$csrf;
    }
    if ($body !== null) {
        $headers['CONTENT_TYPE'] = 'application/json';
    }
    $response = test()->call($method, Hub::ORIGIN.$path, [], SelectionBrowser::$cookies, [], [...$headers, ...$server], $body);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            SelectionBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            SelectionBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function selSignIn(string $email): void
{
    SelectionBrowser::$cookies = [];
    SelectionBrowser::$csrf = null;
    $inertia = ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? ''];
    sel('GET', '/entrar', null, $inertia);
    expect(sel('POST', '/entrar', (string) json_encode(['email' => $email, 'password' => SEL_PASSWORD]), ['HTTP_X_INERTIA' => 'true'])->getStatusCode())->toBeIn([200, 303]);
}

/** @param array<mixed> $changes */
function selReceipt(string $jti, array $changes = []): string
{
    return (string) json_encode([...['jti' => $jti, 'certificateDerB64' => base64_encode(SEL_DER), 'chainDerB64' => [base64_encode(SEL_DER)]], ...$changes]);
}

function selDescribes(TransportFixture $engine, int $status = 200): void
{
    $engine->script('POST', '/v1/certificates/inspect', [['status' => $status, 'body' => json_encode([
        'certificate_sha256' => hash('sha256', SEL_DER), 'subject' => 'S', 'issuer' => 'I', 'serial_number_hex' => '01',
        'not_before' => '2029-01-01T00:00:00Z', 'not_after' => '2031-01-01T00:00:00Z',
        'key' => ['algorithm' => 'RSA', 'size_bits' => 2048], 'key_usage' => ['digitalSignature'],
    ])]]);
}

function selNothingAccepted(): void
{
    expect(DB::table('selection_receipts')->count())->toBe(0)
        ->and(DB::table('selection_authorizations')->where('status', 'accepted')->count())->toBe(0);
}

it('issues an authorization signed with the key of the installation', function (): void {
    $response = sel('POST', "/assinaturas/{$this->request}/selecao");

    expect($response->getStatusCode())->toBe(200)
        ->and($response->headers->get('Cache-Control'))->toContain('no-store')
        ->and(array_keys($response->json()))->toBe(['authorization', 'jti']);
    $key = app(SigningKeyring::class)->decide(fn (SigningKeyring $keys): ?Es256PublicKey => $keys->verificationKey($this->kid));
    $verified = (new SelectionJwsVerifier(app(SchemaValidator::class)))->verify($response->json('authorization'),
        fn (string $kid): ?Es256PublicKey => $kid === $this->kid ? $key : null);
    expect($verified->claims->transactionId)->toBe($this->request)
        ->and($verified->claims->jti)->toBe($response->json('jti'));
});

it('accepts one receipt, keeps only the digest and repeats nothing of the certificate', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine);
    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->json())->toBe(['state' => 'clear']);

    $response = sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti));

    expect($response->getStatusCode())->toBe(200)->and($response->json())->toBe(['state' => 'accepted'])
        ->and(DB::table('selection_receipts')->sole()->certificate_sha256)->toBe(hash('sha256', SEL_DER))
        ->and(sel('GET', "/assinaturas/{$this->request}/selecao")->json())->toBe(['state' => 'accepted'])
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(409)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(409)
        ->and(DB::table('signing_attempts')->count())->toBe(0);
});

it('is not found for another person, whatever the route', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selSignIn('bia@example.test');

    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(404)
        ->and($this->engine->log())->toBe([]);
    selNothingAccepted();
});

it('does not exist unless switched on', function (mixed $switch): void {
    config()->set('signport.browser_selection', $switch);

    expect(sel('GET', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(404)
        ->and(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($this->request))->getStatusCode())->toBe(404)
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
    // Nothing about the routes shows: neither the body rules nor the request bound.
    for ($i = 0; $i < 12; $i++) {
        expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", '[]')->getStatusCode())->toBe(404);
    }
})->with([false, null, 'true', 1]);

it('refuses every other operating mode', function (string $mode): void {
    config()->set('signport.operating_mode', $mode);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBeIn([404, 503])
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
})->with(['production', 'prealpha', '']);

it('needs the session token to change anything', function (): void {
    SelectionBrowser::$csrf = null;

    expect(sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode())->toBe(403)
        ->and(DB::table('selection_authorizations')->count())->toBe(0);
});

it('tells the signer page whether it may offer the selection', function (mixed $switch, bool $open): void {
    config()->set('signport.browser_selection', $switch);
    $page = sel('GET', "/assinaturas/{$this->request}", null, ['HTTP_X_INERTIA' => 'true',
        'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);

    expect($page->getStatusCode())->toBe(200)->and($page->json('props.selectionOpen'))->toBe($open);
})->with([[true, true], [false, false], ['true', false]]);

it('takes only the closed receipt body', function (string $body): void {
    sel('POST', "/assinaturas/{$this->request}/selecao");

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", $body)->getStatusCode())->toBe(422)
        ->and($this->engine->log())->toBe([]);
    selNothingAccepted();
})->with([
    'not an object' => ['[]'],
    'a missing member' => ['{"jti":"a","certificateDerB64":"MAMCAQE="}'],
    'an extra member' => ['{"jti":"a","certificateDerB64":"MAMCAQE=","chainDerB64":[],"sha256":"x"}'],
    'a duplicated member' => ['{"jti":"a","jti":"b","certificateDerB64":"MAMCAQE=","chainDerB64":[]}'],
    'a chain that is text' => ['{"jti":"a","certificateDerB64":"MAMCAQE=","chainDerB64":"MAMCAQE="}'],
    'a certificate that is no DER' => ['{"jti":"a","certificateDerB64":"AAAA","chainDerB64":[]}'],
]);

it('keeps the selection pending when the Engine cannot answer', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    selDescribes($this->engine, 503);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(503)
        ->and(DB::table('selection_authorizations')->value('status'))->toBe('pending');
    selNothingAccepted();
});

it('asks the Engine nothing once the key of the authorization is revoked', function (): void {
    $jti = sel('POST', "/assinaturas/{$this->request}/selecao")->json('jti');
    Hub::must('signport:keys:revoke', ['kid' => $this->kid, '--reason' => 'compromise', '--force' => true]);

    expect(sel('POST', "/assinaturas/{$this->request}/selecao/certificado", selReceipt($jti))->getStatusCode())->toBe(409)
        ->and($this->engine->log())->toBe([])
        ->and(DB::table('audit_events')->where('event_type', 'selection.receipt_refused')->value('details'))->toContain('key_untrusted');
    selNothingAccepted();
});

it('bounds the issuances of one person', function (): void {
    $statuses = [];
    for ($i = 0; $i < 11; $i++) {
        $statuses[] = sel('POST', "/assinaturas/{$this->request}/selecao")->getStatusCode();
    }

    expect($statuses)->toBe([...array_fill(0, 10, 200), 429]);
});
