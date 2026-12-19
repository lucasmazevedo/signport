<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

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
foreach (['App\Domain\Engine', 'App\Domain\Reconciliation', 'App\Domain\Signatures', 'App\Domain\LocalAuthorization\AuthorizationRevocation'] as $subject) {
    arch("request creation, Engine work and authorization writes stay out of the HTTP layer: $subject")
        ->expect($subject)->not->toBeUsedIn('App\Http')->ignoring('App\Domain\Signatures\AttemptStatus');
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
        $hits = httpImportsOf((string) file_get_contents((string) $file), ['App\\Domain\\Engine', 'App\\Domain\\Reconciliation', 'App\\Domain\\Signatures', 'App\\Domain\\LocalAuthorization\\AuthorizationRevocation'], ['App\\Domain\\Signatures\\AttemptStatus']);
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
