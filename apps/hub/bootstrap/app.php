<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Console\Commands\Accounts\CreateAccount;
use App\Console\Commands\Accounts\RunOutbox;
use App\Console\Commands\CheckAuthorizationGate;
use App\Console\Commands\CheckReadiness;
use App\Console\Commands\DestroySecret;
use App\Console\Commands\ExpireAuthorizationsCommand;
use App\Console\Commands\Incidents\Acknowledge;
use App\Console\Commands\Incidents\Clear;
use App\Console\Commands\Incidents\Investigate;
use App\Console\Commands\Incidents\Materialize;
use App\Console\Commands\Incidents\Resolve;
use App\Console\Commands\InitializeInstallation;
use App\Console\Commands\InvalidateSelection;
use App\Console\Commands\Keys\ActivateKey;
use App\Console\Commands\Keys\CleanupKeys;
use App\Console\Commands\Keys\GenerateKey;
use App\Console\Commands\Keys\QuarantineKey;
use App\Console\Commands\Keys\ReconcileKeys;
use App\Console\Commands\Keys\RetireKeys;
use App\Console\Commands\Keys\RevokeKey;
use App\Console\Commands\Keys\RotateKey;
use App\Console\Commands\PruneAudit;
use App\Console\Commands\PurgeCompromisedSecrets;
use App\Console\Commands\Reconcile;
use App\Console\Commands\RecordDeployment;
use App\Console\Commands\RecoverAfterRestore;
use App\Console\Commands\RotateSecret;
use App\Console\Commands\ShowInstallation;
use App\Console\Commands\SuspendAuthority;
use App\Domain\DomainRefused;
use App\Domain\LocalAuthorization\ConsumeRefused;
use App\Domain\LocalAuthorization\IssuanceRefused;
use App\Exceptions\SanitizedExceptionHandler;
use App\Http\CanonicalErrorRenderer;
use App\Http\Middleware\AuthenticateApplication;
use App\Http\Middleware\CorrelationId;
use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\IssuerScheme;
use App\Http\Middleware\LimitRequestBody;
use App\Http\Middleware\PageSecurity;
use App\Http\Middleware\RefuseMethodOverride;
use App\Http\Middleware\RequireApiHost;
use App\Http\Middleware\RequireAuthorizationAction;
use App\Http\Middleware\RequireBrowserSelection;
use App\Http\Middleware\RequireCsrfToken;
use App\Http\Middleware\RequireDeveloperAccess;
use App\Http\Middleware\RequireIssuerHost;
use App\Http\Middleware\RequireRecordedDeployment;
use App\Http\Middleware\RequireScope;
use App\Http\Middleware\RequireSession;
use App\Http\Middleware\RequireWebUser;
use App\Http\Middleware\SelectSurface;
use App\Http\Middleware\ThrottleConsoleMutation;
use App\Http\Middleware\TrustedProxies;
use App\Http\Middleware\ValidatePostSizeExceptUploads;
use App\Http\Middleware\WebSecurity;
use App\Http\Session\StartMinimalSession;
use App\Http\Surfaces;
use App\Infrastructure\Cryptography\Jws\JwsRejected;
use App\Providers\SignPortServiceProvider;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

$app = Application::configure(basePath: dirname(__DIR__))
    ->withRouting(api: __DIR__.'/../routes/api.php', apiPrefix: '', then: static function (): void {
        // The web surfaces. Routes are keyed by domain, so the App and a Console on its own host can both have /entrar;
        // SelectSurface still checks the Host header, the port included.
        // Without an issuer origin (a console command, a test that sets it later) nothing can be keyed yet; the
        // Host check of SelectSurface still applies to every request.
        $configured = is_string(config('signport.issuer_origin')) && config('signport.issuer_origin') !== '';
        $surfaces = new Surfaces;
        $surfaces->apiOrigin();
        $appRoutes = $configured ? Route::domain($surfaces->appHostname()) : Route::middleware([]);
        $appRoutes->group(__DIR__.'/../routes/app.php');
        // The documents of the App (MVP-2): the same origin, in a file of their own.
        ($configured ? Route::domain($surfaces->appHostname()) : Route::middleware([]))->group(__DIR__.'/../routes/documents.php');
        // The signatures of the App (MVP-4a).
        ($configured ? Route::domain($surfaces->appHostname()) : Route::middleware([]))->group(__DIR__.'/../routes/signatures.php');
        // The hosted signing link: the address of MVP-3 (`/sign/{request}`).
        ($configured ? Route::domain($surfaces->appHostname()) : Route::middleware([]))->group(__DIR__.'/../routes/sign.php');
        $consoleRoutes = $configured ? Route::domain($surfaces->consoleHostname())->prefix($surfaces->consolePrefix()) : Route::prefix('/console');
        $consoleRoutes->group(__DIR__.'/../routes/console-surface.php');
        // The public API has its own host (or the issuer's), and its own guard on top of the route's domain.
        $apiRoutes = $configured ? Route::domain($surfaces->apiHostname()) : Route::middleware([]);
        $apiRoutes->group(__DIR__.'/../routes/public-api.php');
    })
    ->withProviders([SignPortServiceProvider::class], withBootstrapProviders: false)
    ->withCommands([
        CheckAuthorizationGate::class,
        InitializeInstallation::class,
        CheckReadiness::class,
        ShowInstallation::class,
        GenerateKey::class,
        ActivateKey::class,
        RotateKey::class,
        RevokeKey::class,
        RetireKeys::class,
        QuarantineKey::class,
        ReconcileKeys::class,
        CleanupKeys::class,
        Acknowledge::class,
        Investigate::class,
        Materialize::class,
        Resolve::class,
        Clear::class,
        PruneAudit::class,
        RecoverAfterRestore::class,
        RotateSecret::class,
        DestroySecret::class,
        PurgeCompromisedSecrets::class,
        ExpireAuthorizationsCommand::class,
        Reconcile::class,
        SuspendAuthority::class,
        InvalidateSelection::class,
        CreateAccount::class,
        RunOutbox::class,
        RecordDeployment::class,
    ])
    ->withMiddleware(function (Middleware $middleware): void {
        // Explicit global stack. No input trimming or null conversion (signed bytes must not be altered),
        // no CORS (no cross-origin consumer exists). Only the routes that need one start a session.
        $middleware->use([
            TrustedProxies::class,
            IssuerScheme::class,
            CorrelationId::class,
            ValidatePostSizeExceptUploads::class,
            LimitRequestBody::class,
            RefuseMethodOverride::class,
            RequireRecordedDeployment::class,
        ]);
        $middleware->group('signport.session', [EncryptCookies::class, AddQueuedCookiesToResponse::class, StartMinimalSession::class]);
        // The React surfaces: their headers, then the Inertia page protocol. Run after the session has started.
        $middleware->group('signport.web', [WebSecurity::class, HandleInertiaRequests::class]);
        $middleware->encryptCookies(except: ['XSRF-TOKEN']);
        $middleware->alias([
            'signport.host' => RequireIssuerHost::class, 'signport.gate' => RequireAuthorizationAction::class,
            'signport.user' => RequireSession::class, 'signport.csrf' => RequireCsrfToken::class,
            'signport.page' => PageSecurity::class,
            'signport.surface' => SelectSurface::class,
            'signport.web-user' => RequireWebUser::class,
            'signport.browser-selection' => RequireBrowserSelection::class,
            'signport.developer' => RequireDeveloperAccess::class,
            'signport.console-limit' => ThrottleConsoleMutation::class,
            'signport.api' => RequireApiHost::class,
            'signport.application' => AuthenticateApplication::class,
            'signport.scope' => RequireScope::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // A refused token is an expected client outcome, not an application error, and its trace would carry
        // request data. Auditing refusals belongs to the consume path (A6a).
        $exceptions->dontReport([JwsRejected::class, IssuanceRefused::class, ConsumeRefused::class, DomainRefused::class]);
        // The Hub is JSON only: every error, whatever APP_DEBUG says, is a canonical HttpError.
        $exceptions->render(fn (Throwable $e, Request $request) => CanonicalErrorRenderer::render($e, $request));
    })
    ->create();

// After withExceptions(), which binds the framework handler: the same configuration applies to the subclass.
$app->singleton(ExceptionHandler::class, SanitizedExceptionHandler::class);

return $app;
