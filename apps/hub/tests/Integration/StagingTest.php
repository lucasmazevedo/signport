<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Consent\Consents;
use App\Domain\Documents\DocumentIntake;
use App\Domain\DomainRefused;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\EngineDispatcher;
use App\Domain\Engine\StartAttempt;
use App\Domain\Finalization\FinalizationEngine;
use App\Domain\Finalization\Finalizer;
use App\Domain\Finalization\TrustBundle;
use App\Domain\Finalization\UnconfiguredFinalizationEngine;
use App\Domain\Finalization\UnimplementedHolderPolicy;
use App\Domain\Installation\ActionRefused;
use App\Domain\Installation\AuthorizationAction;
use App\Domain\Installation\Mode;
use App\Domain\Installation\OperatingMode;
use App\Domain\Installation\StageGate;
use App\Domain\LocalAuthorization\ConsumeAuthorization;
use App\Domain\LocalAuthorization\ConsumeRequest;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Domain\LocalAuthorization\Secrets\SecretAdministration;
use App\Domain\LocalAuthorization\Secrets\SecretKind;
use App\Domain\Refusal;
use App\Domain\Signatures\AttemptStatus;
use App\Domain\Signatures\BrowserSelection;
use App\Domain\Signatures\LaboratorySelection;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\ResultAdmission;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Http\Middleware\HandleInertiaRequests;
use App\Infrastructure\Engine\EngineSettings;
use App\Infrastructure\Engine\MonotonicDeadline;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use Tests\Support\Domain;
use Tests\Support\Hub;
use Tests\Support\Streams;

// ADR-0026 on PostgreSQL: a staging installation from its first command to the selection of a certificate, and no further.

function stgAround(string $environment): void
{
    app()->detectEnvironment(fn (): string => $environment);
    config()->set('app.env', $environment);
}

beforeEach(function (): void {
    $this->hub = Hub::fresh();
    stgAround('staging');
    config()->set('app.debug', false);
    foreach (['operating_mode' => 'staging', 'console_origin' => 'https://console.example.test', 'api_origin' => null, 'registration' => 'closed',
        'staging_origins' => Hub::ORIGIN.',https://console.example.test', 'browser_selection' => true, 'lab_finalization' => false] as $name => $value) {
        config()->set("signport.$name", $value);
    }
    config()->set('signport.engine.base_url', 'http://172.30.40.10:8080');
    config()->set('signport.engine.service_token', str_repeat('t', 32));
    Hub::must('signport:installation:init');
    Hub::must('signport:keys:activate', ['kid' => Hub::generate()]);
    $this->a = Domain::tenant('a');
});

afterEach(function (): void {
    stgAround('testing');
    $this->hub->destroy();
});

it('initializes, makes keys, takes requests and selects a certificate', function (): void {
    expect(DB::table('installation')->value('environment'))->toBe('staging')
        ->and(DB::table('authorization_signing_keys')->value('environment'))->toBe('staging')
        ->and(app(SecretAdministration::class)->rotate(SecretKind::cases()[0]))->toBeString();

    $request = app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->a->version(), $this->a->membership, Purpose::ReportSignature);
    $issued = app(BrowserSelection::class)->issue($this->a->user, $request);
    expect(DB::table('selection_authorizations')->where('jti', $issued['jti'])->value('status'))->toBe('pending');
});

it('signs nothing: no consent, attempt, authorization, dispatch, finalization or recovery', function (): void {
    $attempt = $this->a->prepared();
    $refusal = function (Closure $call): ?Refusal {
        try {
            $call();
        } catch (DomainRefused $refused) {
            return $refused->refusal;
        }

        return null;
    };

    expect($refusal(fn () => app(Consents::class)->preview($this->a->actor(), $attempt)))->toBe(Refusal::Unavailable)
        ->and($refusal(fn () => app(Consents::class)->record($this->a->actor(), $attempt, str_repeat('0', 64))))->toBe(Refusal::Unavailable)
        ->and($refusal(fn () => app(AttemptStatus::class)->of($this->a->actor(), $attempt)))->toBe(Refusal::Unavailable);
    foreach (AuthorizationAction::cases() as $action) {
        expect(fn () => app(OperatingMode::class)->require($action))->toThrow(ActionRefused::class);
        $this->artisan('signport:gate:check', ['action' => $action->value])->assertExitCode(1);
    }
    $before = DB::table('signing_attempts')->where('id', $attempt)->first();
    $refused = fn (Closure $call) => expect($call)->toThrow(ActionRefused::class, 'staging mode');
    $refused(fn () => app(StartAttempt::class)->start($this->a->actor(), $this->a->request(), 'MAMCAQE=', [], Hub::ORIGIN));
    $refused(fn () => app(IssueAuthorization::class)->issue($this->a->user, $attempt, null));
    $refused(fn () => app(ConsumeAuthorization::class)->consume(new ConsumeRequest('a.b.c', $attempt, str_repeat('0', 64), str_repeat('0', 64)), new MonotonicDeadline(5.0)));
    $refused(fn () => app(RevokeAuthorization::class)->revoke($this->a->user, $attempt, 'user', null));
    expect($refusal(fn () => app(ResultAdmission::class)->admit($this->a->actor(), $attempt, str_repeat('s', 256))))->toBe(Refusal::Unavailable)
        ->and($refusal(fn () => app(LaboratorySelection::class)))->toBe(Refusal::Unavailable)
        ->and(app(EngineDispatcher::class)->create($this->a->tenant, $this->a->attempt()))->toBe(CreateEnd::NotDispatched)
        ->and(app(Finalizer::class)->runDue())->toBe(0)
        ->and(app(UnimplementedHolderPolicy::class)->evaluate($this->a->tenant, $attempt))
        ->toEqual((new UnimplementedHolderPolicy(new OperatingMode('production', 'production', 'production', false, StageGate::ofThisBuild(), fn () => throw new LogicException)))->evaluate($this->a->tenant, $attempt));
    foreach (['signport:reconcile' => [], 'signport:engine:incident:materialize' => [], 'signport:recover-after-restore' => ['--begin' => true, '--new' => true, '--source' => 'x']] as $command => $options) {
        $this->artisan($command, $options)->assertExitCode(1);
    }
    expect(DB::table('signing_attempts')->where('id', $attempt)->first())->toEqual($before);
    config()->set('signport.lab_finalization', true);
    expect(app(FinalizationEngine::class))->toBeInstanceOf(UnconfiguredFinalizationEngine::class)
        ->and(TrustBundle::admissible('lab-2026.12', Mode::Staging))->toBeFalse();
});

it('closes again when one setting around it changes', function (string $name, mixed $value): void {
    config()->set($name, $value);

    expect(fn () => app(SigningWorkflow::class)->createRequest($this->a->actor(), $this->a->version(), $this->a->membership, Purpose::ReportSignature))
        ->toThrow(DomainRefused::class)
        ->and(BrowserSelection::isOpen(config(), app(OperatingMode::class)))->toBeFalse();
    $this->artisan('signport:keys:generate')->assertExitCode(1);
})->with([
    ['app.debug', true], ['app.env', 'local'], ['signport.registration', 'open'], ['signport.staging_origins', null],
    ['signport.console_origin', 'https://other.example.test'], ['signport.lab_finalization', true],
]);

it('serves the selection over HTTP and none of what signs', function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    $cookies = [];
    $token = null;
    $http = function (string $method, string $path, ?array $body = null) use (&$cookies, &$token): TestResponse {
        app('session')->forgetDrivers();
        app()->forgetInstance('session.store');
        $response = $this->call($method, Hub::ORIGIN.$path, [], $cookies, [], array_filter(['HTTP_ACCEPT' => 'application/json', 'HTTP_X_INERTIA' => 'true',
            'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '', 'HTTP_X_XSRF_TOKEN' => $token,
            'CONTENT_TYPE' => $body === null ? null : 'application/json'], is_string(...)), $body === null ? null : (string) json_encode($body));
        foreach ($response->headers->getCookies() as $cookie) {
            if ($cookie->getName() === 'XSRF-TOKEN') {
                $token = $cookie->getValue();
            } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '') {
                $cookies[$cookie->getName()] = $cookie->getValue();
            }
        }

        return $response;
    };
    $ana = app(AccountService::class)->createVerified('Ana Teste', 'ana@example.test', 'synthetic correct horse battery');
    $actor = new Actor((string) DB::table('tenants')->where('owner_user_id', $ana)->value('id'), $ana);
    $document = app(DocumentIntake::class)->createDocument($actor, Streams::of(Streams::pdf(3_000, 'ana')), 'Contrato.pdf');
    $http('GET', '/entrar');
    expect($http('POST', '/entrar', ['email' => 'ana@example.test', 'password' => 'synthetic correct horse battery'])->getStatusCode())->toBeIn([200, 303]);
    $started = $http('POST', "/documentos/{$document->documentId}/versoes/1/assinatura");
    $request = basename((string) $started->headers->get('Location'));

    expect($started->getStatusCode())->toBe(303)
        ->and($http('GET', "/assinaturas/$request")->json('props.selectionOpen'))->toBeTrue()
        ->and($http('POST', "/assinaturas/$request/selecao")->getStatusCode())->toBe(200)
        ->and(DB::table('selection_authorizations')->where('signing_request_id', $request)->value('status'))->toBe('pending')
        // Past the gate: refused for its body, before the Engine is asked.
        ->and($http('POST', "/assinaturas/$request/selecao/certificado", ['jti' => 'x'])->getStatusCode())->toBe(422);
    $routes = collect(app('router')->getRoutes()->getRoutes())->filter(fn ($route): bool => preg_grep('/^signport\\.gate:(issue|consume|revoke|start_attempt)$/', $route->gatherMiddleware()) !== []);
    expect($routes->count())->toBeGreaterThanOrEqual(4);
    foreach ($routes as $route) {
        $path = '/'.preg_replace('/\\{[^}]+\\}/', $request, $route->uri());
        expect($http($route->methods()[0], $path, [])->getStatusCode())->toBe(503, $path);
    }

    config()->set('app.debug', true);
    foreach (['/entrar', '/cadastro', '/documentos', "/assinaturas/$request"] as $path) {
        expect($http('GET', $path)->getStatusCode())->toBe(503, $path);
    }
});

it('refuses development on the same server', function (): void {
    config()->set('signport.operating_mode', 'development');

    expect(app(OperatingMode::class)->modeRefusalReason())->toBe('staging environment without the staging mode')
        ->and(BrowserSelection::isOpen(config(), app(OperatingMode::class)))->toBeFalse();
});

it('reaches the Engine by a private address, and by nothing while it is not right', function (): void {
    expect(app(EngineSettings::class)->origin())->toBe('http://172.30.40.10:8080');

    config()->set('app.debug', true);
    expect(fn () => app(EngineSettings::class))->toThrow(InvalidArgumentException::class);
});
