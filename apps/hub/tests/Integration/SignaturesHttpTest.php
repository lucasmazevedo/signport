<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Streams;

/** MVP-4a over HTTP: the signatures of a signed-in person, and what a person invited into another tenant can reach. */
final class SignaturesBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

const SIGNATURES_PASSWORD = 'synthetic correct horse battery';

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    $this->hub = Hub::initialized();
    config()->set('signport.development_notice', true);
    SignaturesBrowser::$cookies = [];
    SignaturesBrowser::$csrf = null;
    $accounts = app(AccountService::class);
    $this->ana = $accounts->createVerified('Ana Teste', 'ana@example.test', SIGNATURES_PASSWORD);
    $this->bia = $accounts->createVerified('Bia Teste', 'bia@example.test', SIGNATURES_PASSWORD);
    $this->anaActor = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->ana)->value('id'), $this->ana);
    $this->biaActor = new Actor((string) DB::table('tenants')->where('owner_user_id', $this->bia)->value('id'), $this->bia);
    $intake = app(DocumentIntake::class);
    $this->doc = $intake->createDocument($this->anaActor, Streams::of(Streams::pdf(3_000, 'ana')), 'Contrato da Ana.pdf');
    $this->other = $intake->createDocument($this->anaActor, Streams::of(Streams::pdf(3_000, 'secret')), 'Segredo da Ana.pdf');
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param array<string, string> $server */
function sg(string $method, string $path, array $server = [], array $form = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (SignaturesBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = SignaturesBrowser::$csrf;
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, SignaturesBrowser::$cookies, [], [...$headers, ...$server]);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            SignaturesBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            SignaturesBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function sgSignIn(string $email): void
{
    SignaturesBrowser::$cookies = [];
    SignaturesBrowser::$csrf = null;
    sg('GET', '/entrar', ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect(sg('POST', '/entrar', ['HTTP_X_INERTIA' => 'true'], ['email' => $email, 'password' => SIGNATURES_PASSWORD])->getStatusCode())->toBeIn([200, 303]);
}

/** @return array<string, mixed> the Inertia props of a page */
function sgPage(string $path): array
{
    $response = sg('GET', $path, ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect($response->getStatusCode())->toBe(200);

    return $response->json('props');
}

/** Ana invites Bia into her tenant as a signer, bound to a request on the first version of the document. */
function sgInvite(): string
{
    $tenant = test()->anaActor->tenantId;
    $membership = Domain::member($tenant, test()->bia, 'signer');

    return app(SigningWorkflow::class)->createRequest(test()->anaActor, test()->doc->version->id, $membership, Purpose::DocumentSignature);
}

it('asks to sign one exact version once, and shows the request', function (): void {
    sgSignIn('ana@example.test');
    $first = sg('POST', "/documentos/{$this->doc->documentId}/versoes/1/assinatura");
    $second = sg('POST', "/documentos/{$this->doc->documentId}/versoes/1/assinatura");
    expect($first->getStatusCode())->toBe(303)->and($second->headers->get('Location'))->toBe($first->headers->get('Location'))
        ->and(DB::table('signing_requests')->count())->toBe(1);
    $props = sgPage(parse_url((string) $first->headers->get('Location'), PHP_URL_PATH));
    expect($props['request']['name'])->toBe('Contrato da Ana.pdf')
        ->and($props['request']['version'])->toBe(1)
        ->and($props['request']['status'])->toBe('open')
        ->and($props['request']['own'])->toBeTrue()
        ->and(array_column($props['timeline'], 'kind'))->toBe(['created']);
});

it('lists pending and past signatures with the real state', function (): void {
    sgSignIn('ana@example.test');
    expect(sgPage('/assinaturas')['pending'])->toBe([]);
    $id = (string) parse_url((string) sg('POST', "/documentos/{$this->doc->documentId}/versoes/1/assinatura")->headers->get('Location'), PHP_URL_PATH);
    $page = sgPage('/assinaturas');
    expect($page['pending'])->toHaveCount(1)->and($page['history'])->toBe([]);
    expect(sg('POST', $id.'/cancelar')->getStatusCode())->toBe(303);
    $after = sgPage('/assinaturas');
    expect($after['pending'])->toBe([])->and($after['history'])->toHaveCount(1)->and($after['history'][0]['status'])->toBe('cancelled');
});

it('counts on the start page only the signatures that wait for the person', function (): void {
    $request = sgInvite();
    sgSignIn('bia@example.test');
    expect(sgPage('/')['pendingSignatures'])->toBe(1);
    sg('POST', "/assinaturas/$request/cancelar");
    expect(sgPage('/')['pendingSignatures'])->toBe(0);
    sgSignIn('ana@example.test');
    expect(sgPage('/')['pendingSignatures'])->toBe(0);
});

it('lets an invited signer open its request and the bound version, and nothing else of the tenant', function (): void {
    $request = sgInvite();
    sgSignIn('bia@example.test');
    $props = sgPage("/assinaturas/$request");
    $bytes = sg('GET', "/assinaturas/$request/documento");
    expect($props['request']['own'])->toBeFalse()
        ->and($bytes->getStatusCode())->toBe(200)
        ->and($bytes->getContent())->toBe(Streams::pdf(3_000, 'ana'))
        ->and($bytes->headers->get('Content-Disposition'))->toContain('attachment')
        ->and($bytes->headers->get('Cache-Control'))->toContain('no-store');
    // The page props carry no tenant, no other document and no other person.
    $json = json_encode($props);
    expect($json)->not->toContain('Segredo')->not->toContain($this->anaActor->tenantId)->not->toContain('ana@example.test');
    // The web routes always act in the person's own workspace, so these are misses by construction; the library of the
    // inviting tenant is closed to a signer at the domain level (SignerAccessTest, DocumentIntakeTest).
    foreach (["/documentos/{$this->doc->documentId}", "/documentos/{$this->other->documentId}",
        "/documentos/{$this->doc->documentId}/versoes/1/arquivo", "/documentos/{$this->doc->documentId}/versoes/1/visualizar"] as $path) {
        expect(sg('GET', $path)->getStatusCode())->toBe(404);
    }
    expect(sgPage('/documentos')['documents'])->toBe([]);
});

it('answers a request that is not the person as it answers one that does not exist', function (): void {
    $request = sgInvite();
    sgSignIn('ana@example.test');
    // The administrator is not the signer of that request.
    foreach (["/assinaturas/$request", "/assinaturas/$request/documento"] as $path) {
        expect(sg('GET', $path)->getStatusCode())->toBe(404);
    }
    expect(sg('POST', "/assinaturas/$request/cancelar")->getStatusCode())->toBe(404)
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe('open')
        ->and(sg('GET', '/assinaturas/'.Str::uuid7())->getStatusCode())->toBe(404);
});

it('lets the signer withdraw, and stops serving the document afterwards', function (): void {
    $request = sgInvite();
    sgSignIn('bia@example.test');
    expect(sg('POST', "/assinaturas/$request/cancelar")->getStatusCode())->toBe(303)
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe('cancelled')
        ->and(sg('GET', "/assinaturas/$request/documento")->getStatusCode())->toBe(404);
    // Withdrawing again changes nothing and is not an error page.
    expect(sg('POST', "/assinaturas/$request/cancelar")->getStatusCode())->toBe(303);
});

it('never says a request was cancelled when it had already been closed', function (): void {
    $request = sgInvite();
    sgSignIn('bia@example.test');
    // `closed` is only reachable through a signed attempt (MVP-5); the state is placed here without the guard.
    DB::unprepared('ALTER TABLE signing_requests DISABLE TRIGGER USER');
    DB::table('signing_requests')->where('id', $request)->update(['status' => 'closed']);
    DB::unprepared('ALTER TABLE signing_requests ENABLE TRIGGER USER');
    $response = sg('POST', "/assinaturas/$request/cancelar");
    expect($response->getStatusCode())->toBe(303)
        ->and(DB::table('signing_requests')->where('id', $request)->value('status'))->toBe('closed')
        ->and(session('status'))->not->toBe('Solicitação cancelada.');
});

it('serves the bound version as a download too, and tells the audit which of the two it was', function (): void {
    $request = sgInvite();
    sgSignIn('bia@example.test');
    expect(sg('GET', "/assinaturas/$request/documento")->getStatusCode())->toBe(200)
        ->and(sg('GET', "/assinaturas/$request/arquivo")->getStatusCode())->toBe(200);
    $kinds = DB::table('audit_events')->where('event_type', 'document.downloaded')->orderBy('id')->pluck('details')->map(fn ($m) => json_decode((string) $m, true)['kind'] ?? null)->all();
    expect($kinds)->toBe(['preview', 'download']);
});

it('refuses asking to sign without a session, with a missing version and for someone else document', function (): void {
    expect(sg('POST', "/documentos/{$this->doc->documentId}/versoes/1/assinatura")->getStatusCode())->toBeIn([302, 303, 401, 403, 419]);
    sgSignIn('bia@example.test');
    expect(sg('POST', "/documentos/{$this->doc->documentId}/versoes/1/assinatura")->getStatusCode())->toBe(404);
    sgSignIn('ana@example.test');
    expect(sg('POST', "/documentos/{$this->doc->documentId}/versoes/7/assinatura")->getStatusCode())->toBe(404)
        ->and(DB::table('signing_requests')->count())->toBe(0);
});
