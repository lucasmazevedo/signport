<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);
use App\Domain\Documents\ApplicationIdentity;
use App\Domain\Tenancy\Actor;

arch('domain code does not depend on HTTP or the console')
    ->expect('App\Domain')
    ->not->toUse(['App\Http', 'App\Console', 'Illuminate\Http', 'Symfony\Component\HttpFoundation']);

arch('every application file declares strict types')->expect('App')->toUseStrictTypes();

arch('no debugging helpers reach the code')->expect(['dd', 'dump', 'var_dump', 'ray'])->not->toBeUsed();

arch('infrastructure does not depend on HTTP or the console')
    ->expect('App\Infrastructure')
    ->not->toUse(['App\Http', 'App\Console', 'Illuminate\Http\Request', 'Illuminate\Http\Response',
        'Illuminate\Http\JsonResponse', 'Illuminate\Http\RedirectResponse', 'Symfony\Component\HttpFoundation']);

// A4a: one outbound HTTP path, the bounded Engine transport; no other code reaches the HTTP client or Guzzle.
arch('only the Engine transport reaches the HTTP client')
    ->expect(['Illuminate\Http\Client', 'GuzzleHttp'])
    ->toOnlyBeUsedIn(['App\Infrastructure\Engine\EngineTransport', 'App\Infrastructure\Engine\BoundedSink']);

arch('the Engine client reaches the network only through its transport')
    ->expect('App\Infrastructure\Engine\EngineClient')
    ->not->toUse(['Illuminate\Http\Client', 'GuzzleHttp', 'Illuminate\Support\Facades\Http']);

// D-A02: the library's parser keeps the last duplicate member, so only its signer may be reached.
arch('the JWT library token parser and validator are never used')
    ->expect(['Lcobucci\JWT\Token', 'Lcobucci\JWT\Encoding', 'Lcobucci\JWT\Validation', 'Lcobucci\JWT\Configuration', 'Lcobucci\JWT\JwtFacade'])
    ->not->toBeUsedIn('App');

// Lenient decoders would silently bypass the strict profile.
arch('cryptographic code uses only the strict decoders')
    ->expect(['json_decode', 'openssl_sign', 'openssl_verify'])
    ->not->toBeUsedIn(['App\Infrastructure', 'App\Domain']);

it('exposes the identity routes, the three authorization routes and the signer pages, and nothing else', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2).'/routes/api.php');
    preg_match_all("/Route::(get|post|put|patch|delete|options|any|match)\('([^']+)'/", $source, $routes);
    expect(array_map(null, $routes[1], $routes[2]))->toBe([
        ['post', '/api/v1/local/authorizations'],
        ['post', '/api/v1/local/authorizations/consume'],
        ['post', '/api/v1/local/authorizations/{authorization}/revoke'],
        ['get', '/login'], ['post', '/login'], ['post', '/logout'],
        ['get', '/consent/{attempt}'], ['get', '/consent/{attempt}/document'], ['post', '/consent/{attempt}'],
        ['post', '/consent/{attempt}/withdraw'], ['get', '/attempts/{attempt}'],
        ['get', '/.well-known/jwks.json'], ['get', '/api/v1/instance'], ['options', '/{path}'],
    ]);
});

// Only the installation domain writes identity and key rows (plan §5.1), and keys are read through SigningKeyring.
// An array given to expect() made the rules below pass without checking anything (a probe showed that the same
// namespace, alone, fails on a real violation), so each subject has its own rule.
foreach (['App\Domain\Installation\Keys\KeyAdministration', 'App\Domain\Installation\InitializeInstallation', 'App\Infrastructure\Cryptography\Keyring\Keyring'] as $subject) {
    arch("key administration stays out of the HTTP layer: $subject")->expect($subject)->not->toBeUsedIn('App\Http');
}

// Plan §5.1: one module writes authorizations, one writes the audit log, and neither is reached over HTTP yet.
it('has one writer for authorizations and one for the audit log', function (): void {
    $app = dirname(__DIR__, 2).'/app';
    $writers = ['local_authorizations' => [], 'audit_events' => []];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($app, FilesystemIterator::SKIP_DOTS)) as $file) {
        $source = (string) file_get_contents((string) $file);
        foreach ($writers as $table => $found) {
            if (preg_match("/(INSERT INTO|UPDATE|DELETE FROM) $table\b/", $source) === 1) {
                $writers[$table][] = substr((string) $file, strlen($app) + 1);
            }
        }
    }
    sort($writers['audit_events']);
    sort($writers['local_authorizations']);

    expect($writers)->toBe([
        'local_authorizations' => ['Domain/LocalAuthorization/AuthorizationRevocation.php', 'Domain/LocalAuthorization/ConsumeAuthorization.php',
            'Domain/LocalAuthorization/IssueAuthorization.php'],
        'audit_events' => ['Domain/Audit/AuditRecorder.php', 'Domain/Audit/AuditRetention.php'],
    ]);
});

// The status enum is the one read model the signer's status page may show; nothing else of these namespaces.
// The only classes of the signing domain the HTTP layer may name: a display enum and the narrow entry points of MVP-4a
// (a signer's own request, and the owner's "sign this document"). They are facades: the one request they create is the
// person's own, and the one thing they cancel is the person's own request. Starting an attempt, the Engine and the
// authorization writes are reached by no other class of the signing domain from the HTTP layer.
const HTTP_SIGNATURE_ENTRY_POINTS = [
    'App\Domain\Signatures\AttemptStatus', 'App\Domain\Signatures\AssignedRequest',
    'App\Domain\Signatures\SignerAccess', 'App\Domain\Signatures\OwnSigning',
];

foreach (['App\Domain\Engine', 'App\Domain\Reconciliation', 'App\Domain\Signatures', 'App\Domain\LocalAuthorization\AuthorizationRevocation'] as $subject) {
    arch("request creation, Engine work and authorization writes stay out of the HTTP layer: $subject")
        ->expect($subject)->not->toBeUsedIn('App\Http')->ignoring(HTTP_SIGNATURE_ENTRY_POINTS);
}
// Independent of the arch engine: scans the HTTP sources for imports of the forbidden namespaces.
function httpImportsOf(string $source, array $namespaces, array $allowed): array
{
    preg_match_all('/^use\s+([A-Za-z0-9_\\\\]+)/m', $source, $uses);

    return array_values(array_filter($uses[1], static function (string $import) use ($namespaces, $allowed): bool {
        foreach ($namespaces as $namespace) {
            if (($import === $namespace || str_starts_with($import, $namespace.'\\')) && ! in_array($import, $allowed, true)) {
                return true;
            }
        }

        return false;
    }));
}
it('has a scan that sees a forbidden import in the HTTP layer', function (): void {
    expect(httpImportsOf("use App\\Domain\\Signatures\\SigningWorkflow;\nuse App\\Domain\\Tenancy\\Actor;", ['App\\Domain\\Signatures'], []))
        ->toBe(['App\\Domain\\Signatures\\SigningWorkflow']);
});
it('keeps the forbidden namespaces out of the HTTP sources', function (): void {
    $found = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/app/Http', FilesystemIterator::SKIP_DOTS)) as $file) {
        $hits = httpImportsOf((string) file_get_contents((string) $file), ['App\\Domain\\Engine', 'App\\Domain\\Reconciliation', 'App\\Domain\\Signatures', 'App\\Domain\\LocalAuthorization\\AuthorizationRevocation'], HTTP_SIGNATURE_ENTRY_POINTS);
        if ($hits !== []) {
            $found[(string) $file] = $hits;
        }
    }
    expect($found)->toBe([]);
});

// Only the dispatcher and the observation path use the preparation client in the domain.
arch('only the dispatcher sends Engine creates and deletes')
    ->expect('App\Infrastructure\Engine\EngineClient')
    ->toOnlyBeUsedIn(['App\Domain\Engine\EngineDispatcher', 'App\Domain\Engine\EngineObservations', 'App\Infrastructure\Engine\CertificateInspector', 'App\Providers']);

it('only lets the dispatcher call the mutating Engine client methods', function (): void {
    $app = dirname(__DIR__, 2).'/app';
    $callers = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($app, FilesystemIterator::SKIP_DOTS)) as $file) {
        if (preg_match('/->(?:createPreparation|cancelPreparation)\(/', (string) file_get_contents((string) $file)) === 1) {
            $callers[] = substr((string) $file, strlen($app) + 1);
        }
    }

    expect($callers)->toBe(['Domain/Engine/EngineDispatcher.php']);
});

it('writes the dispatch tables from the Engine domain only', function (): void {
    $app = dirname(__DIR__, 2).'/app';
    $writers = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($app, FilesystemIterator::SKIP_DOTS)) as $file) {
        if (preg_match('/(INSERT INTO|UPDATE|DELETE FROM) engine_dispatches\b/', (string) file_get_contents((string) $file)) === 1) {
            $writers[] = substr((string) $file, strlen($app) + 1);
        }
    }

    expect($writers)->toBe(['Domain/Engine/EngineDispatcher.php']);
});

it('keeps every state-changing web route behind its surface, session and CSRF middleware', function (): void {
    foreach (['app' => 'routes/app.php', 'console' => 'routes/console-surface.php'] as $surface => $file) {
        $source = (string) file_get_contents(dirname(__DIR__, 2).'/'.$file);
        expect($source)->toContain("Route::middleware(['signport.surface:$surface', 'signport.session', 'signport.web', 'signport.csrf'])->group(")
            // Nothing is registered outside that one group.
            ->and(preg_match_all('/^Route::/m', $source))->toBe(1);
    }
});

it('pins the paths of the web surfaces and of the public API, which has its own guard', function (): void {
    $paths = static function (string $file): array {
        preg_match_all("/Route::(get|post|put|patch|delete)\\('([^']+)'/", (string) file_get_contents(dirname(__DIR__, 2).'/'.$file), $found, PREG_SET_ORDER);

        return array_map(static fn (array $m): string => strtoupper($m[1]).' '.$m[2], $found);
    };
    expect($paths('routes/app.php'))->toBe([
        'GET /entrar', 'POST /entrar', 'GET /cadastro', 'POST /cadastro', 'GET /verificar-email', 'POST /verificar-email',
        'GET /reenviar-confirmacao', 'POST /reenviar-confirmacao', 'GET /recuperar-senha', 'POST /recuperar-senha',
        'GET /redefinir-senha', 'POST /redefinir-senha', 'GET /', 'GET /configuracoes', 'PUT /configuracoes/perfil',
        'PUT /configuracoes/senha', 'POST /sair', 'POST /sair/todos',
    ])
        ->and($paths('routes/console-surface.php'))->toBe([
            'GET /entrar', 'POST /entrar', 'GET /', 'POST /sair', 'POST /developer-access', 'GET /applications', 'GET /applications/new',
            'POST /applications', 'GET /applications/{application}', 'PUT /applications/{application}',
            'POST /applications/{application}/disable', 'POST /applications/{application}/credentials',
            'POST /applications/{application}/credentials/{credential}/rotate', 'POST /applications/{application}/credentials/{credential}/revoke',
        ])
        // The public API: bearer-only, behind its host guard and the application authentication, nothing else.
        ->and($paths('routes/public-api.php'))->toBe(['GET /api/v1/application'])
        ->and((string) file_get_contents(dirname(__DIR__, 2).'/routes/public-api.php'))
        ->toContain("Route::middleware(['signport.api', 'signport.application'])")
        ->not->toContain('signport.session')->not->toContain('signport.web')->not->toContain('signport.csrf');
});

it('lets only the account domain write users, memberships and account tokens', function (): void {
    $writers = [];
    $root = dirname(__DIR__, 2).'/app';
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
        if (preg_match_all('/(?:INSERT INTO|UPDATE|DELETE FROM)\s+(users|tenants|tenant_memberships|account_tokens|outbox_events)\b/', (string) file_get_contents($file->getPathname()), $found)) {
            foreach ($found[1] as $table) {
                $writers[$table][substr($file->getPathname(), strlen($root) + 1)] = true;
            }
        }
    }
    ksort($writers);
    expect(array_map(static function (array $files): array {
        $names = array_keys($files);
        sort($names);

        return $names;
    }, $writers))->toBe([
        'account_tokens' => ['Domain/Accounts/AccountTokens.php', 'Domain/Installation/RestoreRecovery.php'],
        'outbox_events' => ['Infrastructure/Outbox/Outbox.php'],
        'tenant_memberships' => ['Domain/Accounts/Workspaces.php', 'Domain/Applications/DeveloperAccess.php'],
        'tenants' => ['Domain/Accounts/Workspaces.php'],
        'users' => ['Domain/Accounts/AccountService.php'],
    ]);
});

// MVP-2: documents and their versions are written by the document domain only (intake and archive), so that every write
// passes the actor check, the locks and the audit event. Tests insert fixtures directly, which is not application code.
it('lets only the document domain write documents and versions', function (): void {
    $writers = [];
    $root = dirname(__DIR__, 2).'/app';
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
        if (preg_match_all('/(?:INSERT INTO|UPDATE|DELETE FROM)\s+(documents|document_versions|document_type_labels)\b/', (string) file_get_contents($file->getPathname()), $found)) {
            foreach ($found[1] as $table) {
                $writers[$table][substr($file->getPathname(), strlen($root) + 1)] = true;
            }
        }
    }
    ksort($writers);
    expect(array_map(static function (array $files): array {
        $names = array_keys($files);
        sort($names);

        return $names;
    }, $writers))->toBe([
        'document_type_labels' => ['Domain/Accounts/Workspaces.php'],
        'document_versions' => ['Domain/Documents/DocumentIntake.php'],
        'documents' => ['Domain/Documents/DocumentIntake.php', 'Domain/Documents/DocumentLibrary.php'],
    ]);
});

it('keeps the document routes behind one guard and pins their paths', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2).'/routes/documents.php');
    preg_match_all("/(?:Route::|->)(get|post|put|patch|delete)\\('([^']+)'/", $source, $found, PREG_SET_ORDER);
    expect($source)->toContain("Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf', 'signport.web-user'])->group(")
        // The one route outside the guard is public code: the viewer's worker, on the App origin only, without a session.
        ->and(preg_match_all('/^Route::/m', $source))->toBe(2)
        ->and($source)->toContain("Route::middleware('signport.surface:app')->get('/pdfjs-worker/{version}.js', PdfWorkerController::class)")
        ->and(array_map(static fn (array $m): string => strtoupper($m[1]).' '.$m[2], $found))->toBe([
            'GET /documentos', 'POST /documentos', 'GET /documentos/{document}', 'POST /documentos/{document}/arquivar',
            'POST /documentos/{document}/versoes',
            'GET /documentos/{document}/versoes/{number}/arquivo', 'GET /documentos/{document}/versoes/{number}/visualizar',
            'GET /pdfjs-worker/{version}.js',
        ]);
});

it('keeps the signature routes behind the same guard and pins their paths', function (): void {
    $source = (string) file_get_contents(dirname(__DIR__, 2).'/routes/signatures.php');
    preg_match_all("/(?:Route::|->)(get|post|put|patch|delete)\\('([^']+)'/", $source, $found, PREG_SET_ORDER);
    expect($source)->toContain("Route::middleware(['signport.surface:app', 'signport.session', 'signport.web', 'signport.csrf', 'signport.web-user'])->group(")
        ->and(preg_match_all('/^Route::/m', $source))->toBe(1)
        ->and(array_map(static fn (array $m): string => strtoupper($m[1]).' '.$m[2], $found))->toBe([
            'GET /assinaturas', 'GET /assinaturas/{signing}', 'GET /assinaturas/{signing}/documento', 'GET /assinaturas/{signing}/arquivo',
            'POST /assinaturas/{signing}/cancelar', 'POST /documentos/{document}/versoes/{number}/assinatura',
        ]);
});

it('keeps the image and the body limits consistent: post_max_size stays low, no PHP file uploads, uploads exempt only by route', function (): void {
    $docker = (string) file_get_contents(dirname(__DIR__, 2).'/docker/Dockerfile');
    $config = require dirname(__DIR__, 2).'/config/signport.php';
    $bootstrap = (string) file_get_contents(dirname(__DIR__, 2).'/bootstrap/app.php');
    expect($docker)->toContain('post_max_size=128K')->toContain('file_uploads=Off')
        ->and($config['max_body_bytes'])->toBe(65536)
        ->and($config['max_document_bytes'])->toBe(20 * 1024 * 1024)
        ->and($bootstrap)->toContain('ValidatePostSizeExceptUploads::class')->not->toContain('ValidatePostSize::class');
});

it('keeps an application apart from a person in the document services and refuses applications by default', function (): void {
    $properties = array_map(fn (ReflectionProperty $property): string => $property->getName(), (new ReflectionClass(ApplicationIdentity::class))->getProperties());
    $provider = (string) file_get_contents(dirname(__DIR__, 2).'/app/Providers/SignPortServiceProvider.php');
    expect($properties)->toBe(['tenantId', 'applicationId', 'credentialId'])
        ->and((new ReflectionClass(ApplicationIdentity::class))->isFinal())->toBeTrue()
        ->and(is_subclass_of(ApplicationIdentity::class, Actor::class))->toBeFalse()
        ->and($provider)->toContain('ApplicationDocumentPolicy::class, DenyApplicationDocuments::class');
    // Only DocumentAccess picks the audit actor type of a read or a write; the one fixed use left is the archive, which
    // only a person can do.
    $root = dirname(__DIR__, 2).'/app/Domain/Documents';
    // MVP-2 must compile and pass without MVP-3: nothing in Documents names the Applications namespace.
    foreach (glob("$root/*.php") ?: [] as $file) {
        expect((string) file_get_contents($file))->not->toContain('App\\Domain\\Applications');
    }
    expect((string) file_get_contents("$root/DocumentIntake.php"))->not->toContain('ActorType::')
        ->and(substr_count((string) file_get_contents("$root/DocumentLibrary.php"), 'ActorType::'))->toBe(1);
});
