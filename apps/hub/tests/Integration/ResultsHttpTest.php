<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\DomainRefused;
use App\Domain\Engine\AttemptOutcomes;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\ResultState;
use App\Domain\Finalization\SignedResults;
use App\Domain\Finalization\ValidationRead;
use App\Domain\Finalization\ValidationStart;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Dispatch;
use Tests\Support\FinalizationFake;
use Tests\Support\Finalized;
use Tests\Support\Hub;
use Tests\Support\Invited;
use Tests\Support\TransportFixture;

/**
 * The result of a signing request over HTTP, for the signer, the owner and a stranger. The published result is a
 * scripted fixture (`Finalized`): what is proved here is who may read what, never that an Engine said `valid`.
 */
final class ResultsBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    [$this->hub] = Hub::withActiveKey();
    config()->set('signport.development_notice', true);
    ResultsBrowser::$cookies = [];
    ResultsBrowser::$csrf = null;
    app(SecretAdministration::class)->rotate(SecretKind::Sealing);
    app(SecretAdministration::class)->rotate(SecretKind::Hmac);
    $this->engine = TransportFixture::fresh();
    Dispatch::point($this->engine->url());
    $this->p = Invited::people();
    [$this->request, $token] = $this->p->invite(days: 1);
    app(HostedInvitation::class)->claim($this->p->bia, $this->request, hash('sha256', $token));
    $this->signer = new Actor($this->p->owner->tenantId, $this->p->bia);
    $this->fake = new FinalizationFake;
    app()->instance(FinalizationEngine::class, $this->fake);
    app(AccountService::class)->createVerified('Caio Teste', 'caio@example.test', Invited::PASSWORD);
});

afterEach(function (): void {
    $this->hub->destroy();
});

function rs(string $method, string $path, array $server = [], array $form = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (ResultsBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = ResultsBrowser::$csrf;
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, ResultsBrowser::$cookies, [], [...$headers, ...$server]);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            ResultsBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            ResultsBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function rsSignIn(string $email): void
{
    ResultsBrowser::$cookies = [];
    ResultsBrowser::$csrf = null;
    rs('GET', '/entrar', ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect(rs('POST', '/entrar', ['HTTP_X_INERTIA' => 'true'], ['email' => $email, 'password' => Invited::PASSWORD])->getStatusCode())->toBeIn([200, 303]);
}

/** @return array<string, mixed> */
function rsPage(string $path): array
{
    $response = rs('GET', $path, ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect($response->getStatusCode())->toBe(200);

    return $response->json('props');
}

it('says what is true at each step and never "signed" before publication', function (): void {
    $attempt = Finalized::admitted();
    rsSignIn('bia@example.test');
    expect(rsPage("/assinaturas/{$this->request}/resultado")['result'])->toMatchArray(['state' => 'received', 'signedAvailable' => false, 'moving' => true]);

    $this->fake->script('complete', Finalized::artifact($attempt))->script('start', ValidationStart::accepted('val_1'))
        ->script('read', ValidationRead::decided('invalid', false, true, true, ['integrity' => 'failed'], ['INTEGRITY']));
    Finalized::run($attempt);

    $result = rsPage("/assinaturas/{$this->request}/resultado")['result'];
    expect($result)->toMatchArray(['state' => 'invalid', 'signedAvailable' => false, 'environment' => 'sandbox'])
        ->and($result['validation'])->toMatchArray(['decision' => 'invalid', 'dimensions' => ['integrity' => 'failed']])
        ->and(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(404);
});

it('serves the published result to the signer and to the owner, with safe headers, and audits it', function (): void {
    $attempt = Finalized::published();

    foreach (['bia@example.test', 'ana@example.test'] as $email) {
        rsSignIn($email);
        $page = rsPage("/assinaturas/{$this->request}/resultado")['result'];
        expect($page)->toMatchArray(['state' => 'signed', 'signedAvailable' => true, 'environment' => 'sandbox'])
            ->and($page['validation']['decision'])->toBe('valid')->and(array_keys($page['validation']['dimensions']))->toContain('revocation', 'chain');
        $download = rs('GET', "/assinaturas/{$this->request}/assinado");
        expect($download->getStatusCode())->toBe(200)
            ->and($download->headers->get('Content-Type'))->toBe('application/pdf')
            ->and($download->headers->get('X-Content-Type-Options'))->toBe('nosniff')
            ->and((string) $download->headers->get('Content-Disposition'))->toContain('attachment')->toContain('-assinado-v1.pdf')
            ->and((string) $download->headers->get('Cache-Control'))->toContain('private')
            ->and($download->getContent())->toStartWith('%PDF-')
            ->and(strlen((string) $download->getContent()))->toBe(DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('size_bytes'));
    }
    expect(DB::table('audit_events')->where('event_type', 'signature.downloaded')->where('target_id', $attempt)->count())->toBe(2)
        ->and(json_encode(DB::table('audit_events')->where('event_type', 'signature.downloaded')->get()))->not->toContain('synthetic signed artifact');
});

it('answers a stranger exactly as a request that does not exist', function (): void {
    Finalized::published();
    $missing = '01a29649-0000-7000-8000-000000000000';
    rsSignIn('caio@example.test');

    foreach (['resultado', 'resultado/estado', 'assinado'] as $path) {
        $real = rs('GET', "/assinaturas/{$this->request}/$path");
        $none = rs('GET', "/assinaturas/$missing/$path");
        expect($real->getStatusCode())->toBe(404)->and($none->getStatusCode())->toBe(404)->and(str_replace($this->request, 'X', $real->getContent()))->toBe(str_replace($missing, 'X', $none->getContent()));
    }
});

it('never serves a published file whose bytes changed', function (): void {
    $attempt = Finalized::published();
    rsSignIn('bia@example.test');
    $path = $this->hub->path('signed').'/'.DB::table('signed_artifacts')->where('attempt_id', $attempt)->value('storage_ref');
    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(200);

    chmod($path, 0600);
    file_put_contents($path, '%PDF-1.7 tampered ......');
    $response = rs('GET', "/assinaturas/{$this->request}/assinado");

    expect($response->getStatusCode())->toBe(503)->and($response->getContent())->not->toContain('tampered');
});

it('does not serve the result while an incident of its attempt is open', function (): void {
    $attempt = Finalized::published();
    rsSignIn('bia@example.test');

    DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->p->owner->tenantId, $attempt, 'test_incident'));

    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(503);
});

it('reads the state without changing anything, and never caches it', function (): void {
    $attempt = Finalized::admitted();
    rsSignIn('bia@example.test');
    $before = [DB::table('signing_attempts')->where('id', $attempt)->value('state_version'), DB::table('audit_events')->count(), DB::table('signing_finalizations')->value('state')];

    $response = rs('GET', "/assinaturas/{$this->request}/resultado/estado");
    rs('GET', "/assinaturas/{$this->request}/resultado/estado");

    expect($response->json())->toBe(['state' => 'received', 'moving' => true, 'signedAvailable' => false])
        ->and((string) $response->headers->get('Cache-Control'))->toContain('no-store')
        ->and([DB::table('signing_attempts')->where('id', $attempt)->value('state_version'), DB::table('audit_events')->count(), DB::table('signing_finalizations')->value('state')])->toBe($before);
});

it('counts real signatures on the start page, for the signer and for the sender', function (): void {
    Finalized::published();

    foreach (['bia@example.test', 'ana@example.test'] as $email) {
        rsSignIn($email);
        expect(rsPage('/')['signatureCounts'])->toBe(['pending' => 0, 'processing' => 0, 'done' => 1, 'problem' => 0]);
    }
    rsSignIn('caio@example.test');
    expect(rsPage('/')['signatureCounts'])->toBe(['pending' => 0, 'processing' => 0, 'done' => 0, 'problem' => 0]);
});

it('lists the result state of each signature, and the signed one under Concluídas for both parties', function (): void {
    Finalized::published();
    rsSignIn('bia@example.test');
    $props = rsPage('/assinaturas');
    expect(array_column([...$props['pending'], ...$props['history']], 'resultState'))->toBe(['signed']);
    rsSignIn('ana@example.test');
    expect(array_column(rsPage('/assinaturas')['sent'], 'resultState'))->toBe(['signed']);
});

it('sends no byte while the installation recovers', function (): void {
    Finalized::published();
    rsSignIn('bia@example.test');
    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(200);

    DB::unprepared('SET session_replication_role = replica');
    DB::update("UPDATE installation SET service_state = 'recovering', recovery_id = uuidv7()");
    DB::unprepared('SET session_replication_role = origin');

    expect(rs('GET', "/assinaturas/{$this->request}/assinado")->getStatusCode())->toBe(503);
});

it('does not let a member that only signs read a result through the library door', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $owner = $this->p->owner;
    $signerOnly = new Actor($owner->tenantId, $this->p->bia);

    expect($results->forLibrary($owner, $this->request)->party)->toBe('library')
        ->and(fn () => $results->forLibrary($signerOnly, $this->request))->toThrow(DomainRefused::class)
        ->and(fn () => $results->forLibrary($owner, '01a29649-0000-7000-8000-000000000000'))->toThrow(DomainRefused::class);
});

it('names each state from the stored facts and never calls a closed request anything but signed', function (): void {
    $of = ResultState::of(...);

    expect($of('closed', false, 'signed', null, 'published'))->toBe('signed')
        ->and($of('open', false, 'signing', null, 'admitted'))->toBe('received')
        ->and($of('open', false, 'signing', null, 'completed'))->toBe('processing')
        ->and($of('open', false, 'signing', null, 'validating'))->toBe('validating')
        ->and($of('open', false, 'reconciliation_required', null, null))->toBe('reconciliation')
        ->and($of('open', false, 'failed', 'validation_invalid', 'failed'))->toBe('invalid')
        ->and($of('open', false, 'failed', 'holder_mismatch', 'failed'))->toBe('invalid')
        ->and($of('open', false, 'failed', 'validation_indeterminate', 'failed'))->toBe('not_confirmed')
        ->and($of('open', true, 'failed', null, null))->toBe('expired')
        ->and($of('cancelled', false, null, null, null))->toBe('cancelled')
        ->and($of('expired', false, null, null, null))->toBe('expired')
        ->and($of('open', false, 'awaiting_consent', null, null))->toBe('awaiting_signature');
});

it('offers no signed file while an incident of its attempt is open, as the download refuses it', function (): void {
    Finalized::published();
    $results = app(SignedResults::class);
    $ref = $results->forLibrary($this->p->owner, $this->request);
    expect($results->view($ref)->signedAvailable)->toBeTrue();

    $attempt = (string) DB::table('signing_attempts')->where('signing_request_id', $this->request)->value('id');
    DB::transaction(fn () => app(AttemptOutcomes::class)->openIncident($this->p->owner->tenantId, $attempt, 'test_incident'));

    expect($results->view($ref)->signedAvailable)->toBeFalse();
});
