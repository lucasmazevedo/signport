<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Signatures\Purpose;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use App\Http\Controllers\Web\Documents\DocumentFileController;
use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\RequireWebUser;
use App\Http\UploadRoutes;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Tests\Support\Hub;
use Tests\Support\Streams;

/** MVP-2 part A over HTTP, on a real PostgreSQL: the upload and the bytes of a version, for a signed-in person. */
final class DocumentsBrowser
{
    /** @var array<string, string> */
    public static array $cookies = [];

    public static ?string $csrf = null;
}

const DOCUMENTS_PASSWORD = 'synthetic correct horse battery';

beforeEach(function (): void {
    app()->usePublicPath(storage_path('framework/no-public'));
    $this->withoutVite();
    $this->hub = Hub::initialized();
    config()->set('signport.development_notice', true);
    DocumentsBrowser::$cookies = [];
    DocumentsBrowser::$csrf = null;
    $this->ana = app(AccountService::class)->createVerified('Ana Teste', 'ana@example.test', DOCUMENTS_PASSWORD);
    $this->bia = app(AccountService::class)->createVerified('Bia Teste', 'bia@example.test', DOCUMENTS_PASSWORD);
});

afterEach(function (): void {
    $this->hub->destroy();
});

/** @param array<string, string> $server */
function dw(string $method, string $path, array $server = [], ?string $content = null, array $form = []): TestResponse
{
    app('session')->forgetDrivers();
    app()->forgetInstance('session.store');
    $headers = ['HTTP_ACCEPT' => 'application/json'];
    if (DocumentsBrowser::$csrf !== null) {
        $headers['HTTP_X_XSRF_TOKEN'] = DocumentsBrowser::$csrf;
    }
    $response = test()->call($method, Hub::ORIGIN.$path, $form, DocumentsBrowser::$cookies, [], [...$headers, ...$server], $content);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->getName() === 'XSRF-TOKEN') {
            DocumentsBrowser::$csrf = $cookie->getValue();
        } elseif ($cookie->getExpiresTime() !== 1 && $cookie->getValue() !== '' && $cookie->getExpiresTime() >= 0) {
            DocumentsBrowser::$cookies[$cookie->getName()] = $cookie->getValue();
        }
    }

    return $response;
}

function dwSignIn(string $email): void
{
    DocumentsBrowser::$cookies = [];
    DocumentsBrowser::$csrf = null;
    dw('GET', '/entrar', ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    $response = dw('POST', '/entrar', ['HTTP_X_INERTIA' => 'true'], null, ['email' => $email, 'password' => DOCUMENTS_PASSWORD]);
    expect($response->getStatusCode())->toBeIn([200, 303]);
}

/** @return array<string, string> the headers of one raw PDF upload */
function dwPdf(string $name = 'Contrato.pdf', ?int $length = null): array
{
    $server = ['CONTENT_TYPE' => 'application/pdf', 'HTTP_X_NOME_DO_ARQUIVO' => rawurlencode($name)];
    if ($length !== null) {
        $server['CONTENT_LENGTH'] = (string) $length;
    }

    return $server;
}

/** @return list<string> every file (hidden ones too) under the storage directory */
function dwFiles(Hub $hub): array
{
    $root = $hub->path('documents');
    $found = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
        $found[] = substr((string) $file, strlen($root) + 1);
    }
    sort($found);

    return $found;
}

function dwActor(string $userId): Actor
{
    return new Actor((string) DB::table('tenants')->where('owner_user_id', $userId)->value('id'), $userId);
}

it('creates a document from one raw PDF body for a signed-in person', function (): void {
    dwSignIn('ana@example.test');
    $bytes = Streams::pdf(4_000, 'http');
    $response = dw('POST', '/documentos', dwPdf('Contrato de locação.pdf'), $bytes);
    $response->assertCreated();
    $json = $response->json();
    $stored = DB::table('document_versions')->first();
    expect($json['version'])->toBe(1)->and($json['url'])->toBe('/documentos/'.$json['document_id'])
        ->and($stored->sha256)->toBe(hash('sha256', $bytes))
        ->and(file_get_contents($this->hub->path("documents/{$stored->storage_ref}")))->toBe($bytes)
        ->and(DB::table('documents')->where('id', $json['document_id'])->value('file_name'))->toBe('Contrato de locação.pdf')
        ->and($response->headers->get('Cache-Control'))->toContain('no-store');
});

it('adds a version to the same document and refuses an archived one', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000, 'v1'))->json('document_id');
    $second = dw('POST', "/documentos/$id/versoes", dwPdf(), Streams::pdf(1_500, 'v2'));
    expect($second->getStatusCode())->toBe(201)->and($second->json('version'))->toBe(2);
    app(DocumentLibrary::class)->archive(dwActor($this->ana), $id);
    expect(dw('POST', "/documentos/$id/versoes", dwPdf(), Streams::pdf(1_500, 'v3'))->getStatusCode())->toBe(409)
        ->and(DB::table('document_versions')->count())->toBe(2);
});

it('delivers the exact bytes as an attachment, with the headers that keep them from being opened', function (): void {
    dwSignIn('ana@example.test');
    $bytes = Streams::pdf(5_000, 'download')."\x00\x01\xfe";
    $id = dw('POST', '/documentos', dwPdf('Exame "teste" ção.pdf'), $bytes)->json('document_id');
    foreach (['arquivo', 'visualizar'] as $route) {
        $response = dw('GET', "/documentos/$id/versoes/1/$route", ['HTTP_ACCEPT' => 'application/pdf']);
        $response->assertOk();
        expect($response->getContent())->toBe($bytes)
            ->and(hash('sha256', $response->getContent()))->toBe(hash('sha256', $bytes))
            ->and($response->headers->get('Content-Type'))->toBe('application/pdf')
            ->and($response->headers->get('Content-Disposition'))->toStartWith('attachment;')->toContain('filename*=utf-8\'\'')
            ->and($response->headers->get('Content-Disposition'))->not->toContain("\n")
            ->and($response->headers->get('X-Content-Type-Options'))->toBe('nosniff')
            ->and($response->headers->get('Cache-Control'))->toContain('no-store')
            ->and($response->headers->get('Content-Length'))->toBe((string) strlen($bytes))
            ->and($response->headers->get('Cross-Origin-Resource-Policy'))->toBe('same-origin')
            ->and(implode(' ', array_map('strval', array_keys($response->headers->all()))))->not->toContain('x-powered')
            ->and($response->headers->get('Content-Disposition'))->not->toContain($this->hub->directory)
            ->and($response->headers->get('Content-Disposition'))->not->toContain('originals');
    }
    expect(DB::table('audit_events')->where('event_type', 'document.downloaded')->count())->toBe(2);
});

it('sets the safe download headers itself, not only through the web middleware', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000, 'direct'))->json('document_id');
    $request = Request::create("/documentos/$id/versoes/1/arquivo");
    $request->attributes->set(RequireWebUser::PROFILE, ['id' => $this->ana, 'name' => 'Ana', 'email' => 'ana@example.test']);
    $headers = app(DocumentFileController::class)->download($request, $id, 1)->headers;
    expect($headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and($headers->get('Cache-Control'))->toBe('no-store, private')
        ->and($headers->get('Cross-Origin-Resource-Policy'))->toBe('same-origin')
        ->and($headers->get('Referrer-Policy'))->toBe('no-referrer');
});

it('answers not found, not a file, for another person, another version or a malformed identifier', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000))->json('document_id');
    dwSignIn('bia@example.test');
    foreach ([
        ['GET', "/documentos/$id/versoes/1/arquivo"], ['GET', "/documentos/$id/versoes/1/visualizar"],
        ['POST', "/documentos/$id/versoes"], ['GET', "/documentos/$id/versoes/9/arquivo"],
        ['GET', '/documentos/não-é-uuid/versoes/1/arquivo'], ['GET', "/documentos/$id/versoes/um/arquivo"],
    ] as [$method, $path]) {
        $server = $method === 'POST' ? dwPdf() : [];
        $response = dw($method, $path, $server, $method === 'POST' ? Streams::pdf(500) : null);
        expect($response->getStatusCode())->toBe(404, "$method $path")->and($response->getContent())->not->toContain('%PDF');
    }
    expect(DB::table('document_versions')->count())->toBe(1);
});

it('requires a signed-in person and the session token for every document route', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000))->json('document_id');
    foreach (['/documentos', "/documentos/$id/versoes"] as $path) {
        DocumentsBrowser::$csrf = 'wrong-token';
        expect(dw('POST', $path, dwPdf(), Streams::pdf(1_000))->getStatusCode())->toBe(403);
    }
    DocumentsBrowser::$cookies = [];
    DocumentsBrowser::$csrf = null;
    foreach ([['GET', "/documentos/$id/versoes/1/arquivo"], ['GET', "/documentos/$id/versoes/1/visualizar"]] as [$method, $path]) {
        $response = dw($method, $path);
        expect($response->getStatusCode())->toBeIn([302, 303, 401, 403])->and($response->getContent())->not->toContain('%PDF');
    }
    expect(DB::table('document_versions')->count())->toBe(1);
});

it('does not serve the documents from the Console host or an unknown host', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000))->json('document_id');
    foreach (['console.example.test', 'other.example.test'] as $host) {
        app('session')->forgetDrivers();
        $response = test()->call('GET', "https://$host/documentos/$id/versoes/1/arquivo", [], DocumentsBrowser::$cookies, [], ['HTTP_ACCEPT' => 'application/json']);
        expect($response->getStatusCode())->toBe(404);
    }
});

it('refuses a body that is not a PDF, empty, or of another type, and stores nothing', function (string $type, string $body, int $status, string $code): void {
    dwSignIn('ana@example.test');
    $response = dw('POST', '/documentos', ['CONTENT_TYPE' => $type, 'HTTP_X_NOME_DO_ARQUIVO' => 'x.pdf'], $body);
    expect($response->getStatusCode())->toBe($status)->and($response->json('code'))->toBe($code)
        ->and(DB::table('document_versions')->count())->toBe(0)
        ->and(dwFiles($this->hub))->toBe([]);
})->with([
    'empty' => ['application/pdf', '', 422, 'empty'],
    'text' => ['application/pdf', "plain text\n", 422, 'not_pdf'],
    'html' => ['application/pdf', '<script>alert(1)</script>', 422, 'not_pdf'],
    'json type' => ['application/json', '{"a":1}', 415, 'unsupported_type'],
    'octet stream' => ['application/octet-stream', "%PDF-1.7\n", 415, 'unsupported_type'],
    'pdf as text' => ['text/plain', "%PDF-1.7\n", 415, 'unsupported_type'],
]);

it('accepts a media type with parameters and any case', function (): void {
    dwSignIn('ana@example.test');
    expect(dw('POST', '/documentos', ['CONTENT_TYPE' => 'Application/PDF; charset=binary'], Streams::pdf(500))->getStatusCode())->toBe(201);
});

it('refuses multipart, whatever it carries', function (): void {
    dwSignIn('ana@example.test');
    $boundary = 'xyzzy';
    $body = "--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf\r\n\r\n".Streams::pdf(500)."\r\n--$boundary--\r\n";
    $response = dw('POST', '/documentos', ['CONTENT_TYPE' => "multipart/form-data; boundary=$boundary", 'CONTENT_LENGTH' => (string) strlen($body)], $body);
    expect($response->getStatusCode())->toBe(422)->and(DB::table('document_versions')->count())->toBe(0);
});

it('takes exactly 20 MiB and refuses one byte more, with or without a declared length', function (): void {
    dwSignIn('ana@example.test');
    $max = 20 * 1024 * 1024;
    expect($max)->toBe(config()->integer('signport.max_document_bytes'));
    $exact = Streams::pdf($max, 'limit');
    expect(dw('POST', '/documentos', dwPdf('limite.pdf', $max), $exact)->getStatusCode())->toBe(201)
        ->and((int) DB::table('document_versions')->value('size_bytes'))->toBe($max);
    $over = Streams::pdf($max + 1, 'limit');
    $declared = dw('POST', '/documentos', dwPdf('limite.pdf', $max + 1), $over);
    $undeclared = dw('POST', '/documentos', dwPdf(), $over);
    expect($declared->getStatusCode())->toBe(413)
        ->and($undeclared->getStatusCode())->toBe(413)->and($undeclared->json('code'))->toBe('too_large')
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(dwFiles($this->hub))->toHaveCount(1);
});

it('does not trust a Content-Length that is smaller, larger or false', function (): void {
    dwSignIn('ana@example.test');
    $bytes = Streams::pdf(70_000);
    // Declared below the 64 KiB of other routes but the body is longer: the intake counts what really arrives.
    expect(dw('POST', '/documentos', dwPdf('x.pdf', 100), $bytes)->json('code'))->toBe('incomplete');
    // Declared above what arrives (a connection that closed early): incomplete as well.
    expect(dw('POST', '/documentos', dwPdf('x.pdf', 80_000), $bytes)->json('code'))->toBe('incomplete');
    // Absent: accepted, because the real count is the one that is checked.
    $server = dwPdf('x.pdf');
    expect(dw('POST', '/documentos', $server, $bytes)->getStatusCode())->toBe(201)
        ->and(DB::table('document_versions')->count())->toBe(1)
        ->and(dwFiles($this->hub))->toHaveCount(1);
});

// (The test client trims a trailing slash, so '/documentos/' is covered by the matcher test below instead.)
it('keeps every other route at 64 KiB, with or without a lying Content-Length', function (): void {
    dwSignIn('ana@example.test');
    $big = str_repeat('a', 65_537);
    foreach ([['POST', '/configuracoes/perfil'], ['POST', '/entrar'], ['POST', '/documentos/abc'], ['PUT', '/configuracoes/senha'],
        ['POST', '/api/v1/local/authorizations'], ['POST', '/api/v1/local/authorizations/consume'], ['POST', '/login']] as [$method, $path]) {
        foreach ([null, '100', (string) strlen($big)] as $declared) {
            $server = ['CONTENT_TYPE' => 'application/pdf'] + ($declared === null ? [] : ['CONTENT_LENGTH' => $declared]);
            $status = dw($method, $path, $server, $big)->getStatusCode();
            expect($status)->toBe(413, "$method $path declared ".var_export($declared, true));
        }
    }
    // Exactly at the old limit still passes the body check (and fails later, for its own reason).
    expect(dw('POST', '/entrar', ['CONTENT_TYPE' => 'application/json'], str_repeat('a', 65_536))->getStatusCode())->not->toBe(413)
        ->and(DB::table('document_versions')->count())->toBe(0);
});

it('limits only the two upload routes: a path that merely resembles them keeps 64 KiB', function (): void {
    $make = fn (string $method, string $path): Request => Request::create($path, $method);
    $id = '0199e0aa-1111-7222-8333-444455556666';
    expect(UploadRoutes::matches($make('POST', '/documentos')))->toBeTrue()
        ->and(UploadRoutes::matches($make('POST', "/documentos/$id/versoes")))->toBeTrue()
        ->and(UploadRoutes::matches($make('PUT', '/documentos')))->toBeFalse()
        ->and(UploadRoutes::matches($make('GET', '/documentos')))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', '/documentos/')))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', '/documentos//versoes')))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', "/documentos/$id/versoes/")))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', "/documentos/$id/arquivar")))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', "/documentos/$id/versoes/1/arquivo")))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', '/console/documentos')))->toBeFalse()
        ->and(UploadRoutes::matches($make('POST', '/api/v1/documentos')))->toBeFalse();
});

it('ties the exception to the routes that exist: every registered upload route is matched and nothing else is', function (): void {
    $found = [];
    foreach (Route::getRoutes()->getRoutes() as $route) {
        $uri = '/'.ltrim($route->uri(), '/');
        $sample = (string) preg_replace('/\{[^}]+\}/', '0199e0aa-1111-7222-8333-444455556666', $uri);
        foreach ($route->methods() as $method) {
            if ($method !== 'HEAD' && UploadRoutes::matches(Request::create($sample, $method))) {
                $found[] = "$method $uri";
            }
        }
    }
    sort($found);
    // The two of the App and the two of the public API (MVP-3); nothing else gets the upload limit.
    expect($found)->toBe(['POST /api/v1/documents', 'POST /api/v1/documents/{document}/versions', 'POST /documentos', 'POST /documentos/{document}/versoes']);
});

it('answers 429 when one person uploads too often', function (): void {
    dwSignIn('ana@example.test');
    config()->set('signport.uploads_per_minute_per_user', 2);
    $statuses = [];
    for ($i = 0; $i < 4; $i++) {
        $statuses[] = dw('POST', '/documentos', dwPdf(), Streams::pdf(500, "n$i"))->getStatusCode();
    }
    expect($statuses)->toBe([201, 201, 429, 429]);
});

it('reports a storage that fails as unavailable, without a path or a name', function (): void {
    dwSignIn('ana@example.test');
    config()->set('signport.document_storage_dir', null);
    $response = dw('POST', '/documentos', dwPdf('Segredo.pdf'), Streams::pdf(500));
    expect($response->getStatusCode())->toBe(503)->and($response->json())->toBe(['code' => 'storage_unavailable'])
        ->and($response->getContent())->not->toContain('Segredo')->not->toContain('SIGNPORT_DOCUMENT_STORAGE_DIR')
        ->and(DB::table('document_versions')->count())->toBe(0);
});

it('does not serve a damaged file over HTTP and says only that it is unavailable', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(2_000))->json('document_id');
    $path = $this->hub->path('documents/'.DB::table('document_versions')->value('storage_ref'));
    chmod($path, 0o600);
    file_put_contents($path, 'tampered', FILE_APPEND);
    $response = dw('GET', "/documentos/$id/versoes/1/arquivo");
    expect($response->getStatusCode())->toBe(503)->and($response->getContent())->not->toContain('%PDF')->not->toContain('tampered')
        ->and($response->headers->get('Content-Disposition'))->toBeNull();
});

it('keeps the private name out of the application log and the audit log', function (): void {
    dwSignIn('ana@example.test');
    $name = 'Nome-Privado-Do-Paciente-9876.pdf';
    $id = dw('POST', '/documentos', dwPdf($name), Streams::pdf(800))->json('document_id');
    dw('GET', "/documentos/$id/versoes/1/arquivo");
    dw('POST', '/documentos', dwPdf($name), 'broken');
    $logs = '';
    foreach (glob(storage_path('logs/*')) ?: [] as $file) {
        $logs .= (string) file_get_contents($file);
    }
    expect($logs)->not->toContain('Nome-Privado')
        ->and(json_encode(DB::table('audit_events')->get()->all()))->not->toContain('Nome-Privado')->not->toContain('9876');
});

/** @return array{component: string, props: array<string, mixed>, url: string} the Inertia page a signed-in GET answers */
function dwPage(string $path): array
{
    $response = dw('GET', $path, ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    expect($response->getStatusCode())->toBe(200);
    $page = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);
    expect($page)->toBeArray()->toHaveKeys(['component', 'props', 'url']);

    return $page;
}

/** @return list<string> the names of the documents a list page shows */
function dwNames(array $page): array
{
    return array_map(static fn (array $d): string => $d['name'], $page['props']['documents']);
}

it('lists only the signed-in person\'s documents, newest first, with real counts', function (): void {
    dwSignIn('ana@example.test');
    foreach (['Um.pdf', 'Dois.pdf', 'Três.pdf'] as $i => $name) {
        dw('POST', '/documentos', dwPdf($name), Streams::pdf(1_000 + $i, "list$i"));
    }
    dwSignIn('bia@example.test');
    dw('POST', '/documentos', dwPdf('Da Bia.pdf'), Streams::pdf(1_000, 'bia'));

    dwSignIn('ana@example.test');
    $page = dwPage('/documentos');
    expect($page['component'])->toBe('app/documents/index')
        ->and(dwNames($page))->toBe(['Três.pdf', 'Dois.pdf', 'Um.pdf'])
        ->and($page['props']['counts'])->toBe(['open' => 3, 'archived' => 0])
        ->and($page['props']['limits'])->toBe(['maxBytes' => 20 * 1024 * 1024])
        ->and($page['props']['filters'])->toBe(['q' => '', 'estado' => 'ativos', 'cursor' => null])
        ->and(array_keys($page['props']['documents'][0]))->toBe(['id', 'name', 'typeLabel', 'createdAt', 'archivedAt', 'version', 'sizeBytes', 'updatedAt'])
        ->and(json_encode($page))->not->toContain('storage_ref')->not->toContain('originals/')->not->toContain('Da Bia');
});

it('searches by part of the name and ignores wildcard characters', function (): void {
    dwSignIn('ana@example.test');
    foreach (['Laudo 100%.pdf', 'Laudo final.pdf', 'Contrato.pdf'] as $i => $name) {
        dw('POST', '/documentos', dwPdf($name), Streams::pdf(1_000 + $i, "q$i"));
    }
    expect(dwNames(dwPage('/documentos?q=laudo')))->toBe(['Laudo final.pdf', 'Laudo 100%.pdf'])
        ->and(dwNames(dwPage('/documentos?q='.rawurlencode('%'))))->toBe(['Laudo 100%.pdf'])
        ->and(dwNames(dwPage('/documentos?q='.rawurlencode('_'))))->toBe([])
        ->and(dwPage('/documentos?q=laudo')['props']['filters']['q'])->toBe('laudo');
});

it('serves the viewer worker with its own policy, on the App origin, and nothing else from that path', function (): void {
    $public = $this->hub->path('public');
    mkdir("$public/build/pdfjs/6.5.438", 0700, true);
    file_put_contents("$public/build/pdfjs/6.5.438/pdf.worker.min.js", 'self.synthetic = true;');
    app()->usePublicPath($public);
    $data = Hub::ORIGIN.'/build/pdfjs/6.5.438/';
    $response = test()->get(Hub::ORIGIN.'/pdfjs-worker/6.5.438.js');
    expect($response->getStatusCode())->toBe(200)
        ->and($response->getContent())->toBe('self.synthetic = true;')
        ->and($response->headers->get('Content-Security-Policy'))->toBe("default-src 'none'; script-src $data; connect-src $data")
        ->and($response->headers->get('Cross-Origin-Resource-Policy'))->toBe('same-origin')
        ->and($response->headers->get('Cache-Control'))->toContain('private')->toContain('immutable')->not->toContain('public')
        ->and($response->headers->get('Content-Type'))->toStartWith('text/javascript')
        ->and($response->headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and($response->headers->getCookies())->toBe([]);
    foreach (['/pdfjs-worker/6.5.439.js', '/pdfjs-worker/6.5.438', '/pdfjs-worker/..%2f..%2findex.js'] as $path) {
        expect(test()->get(Hub::ORIGIN.$path)->getStatusCode())->toBe(404);
    }
    expect(test()->get('https://other.example.test/pdfjs-worker/6.5.438.js')->getStatusCode())->toBe(404);
    // An empty file (a build in progress) is not a worker to keep for a year.
    file_put_contents("$public/build/pdfjs/6.5.438/pdf.worker.min.js", '');
    $empty = test()->get(Hub::ORIGIN.'/pdfjs-worker/6.5.438.js');
    expect($empty->getStatusCode())->toBe(503)->and($empty->headers->get('Cache-Control'))->toContain('no-store')->not->toContain('immutable');
});

it('treats a search that is not valid UTF-8 as an empty search, not as an error', function (): void {
    dwSignIn('ana@example.test');
    dw('POST', '/documentos', dwPdf('Laudo.pdf'), Streams::pdf(1_000, 'enc'));
    expect(dwNames(dwPage('/documentos?q=%C3')))->toHaveCount(1);
});

it('pages through a long list by cursor and falls back to the first page for a cursor that is not ours', function (): void {
    dwSignIn('ana@example.test');
    foreach (range(1, 22) as $i) {
        dw('POST', '/documentos', dwPdf(sprintf('Doc %02d.pdf', $i)), Streams::pdf(500 + $i, "p$i"));
    }
    $first = dwPage('/documentos');
    expect($first['props']['documents'])->toHaveCount(20)->and($first['props']['nextCursor'])->toBeString();
    $second = dwPage('/documentos?cursor='.$first['props']['nextCursor']);
    expect(dwNames($second))->toBe(['Doc 02.pdf', 'Doc 01.pdf'])->and($second['props']['nextCursor'])->toBeNull()
        ->and($second['props']['filters']['cursor'])->toBe($first['props']['nextCursor']);
    $stale = dwPage('/documentos?cursor=nao-e-um-cursor');
    expect($stale['props']['documents'])->toHaveCount(20)->and($stale['props']['filters']['cursor'])->toBeNull();
});

it('shows one document with its versions, the chosen version and the recorded requests', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf('Exame.pdf'), Streams::pdf(1_000, 'a'))->json('document_id');
    dw('POST', "/documentos/$id/versoes", dwPdf(), Streams::pdf(1_200, 'b'));
    $page = dwPage("/documentos/$id");
    expect($page['component'])->toBe('app/documents/show')
        ->and($page['props']['viewing'])->toBe(2)
        ->and($page['props']['canArchive'])->toBeTrue()
        ->and(array_column($page['props']['document']['versions'], 'number'))->toBe([2, 1])
        ->and($page['props']['document']['name'])->toBe('Exame.pdf')
        ->and($page['props']['document']['requests'])->toBe([])
        ->and(dwPage("/documentos/$id?versao=1")['props']['viewing'])->toBe(1)
        ->and(dwPage("/documentos/$id?versao=9")['props']['viewing'])->toBe(2)
        ->and(dwPage("/documentos/$id?versao=abc")['props']['viewing'])->toBe(2)
        ->and(json_encode($page))->not->toContain('storage_ref')->not->toContain('originals/');
    $membership = (string) DB::table('tenant_memberships')->where('user_id', $this->ana)->value('id');
    $version = (string) DB::table('document_versions')->where('document_id', $id)->where('version_number', 1)->value('id');
    app(SigningWorkflow::class)->createRequest(dwActor($this->ana), $version, $membership, Purpose::ReportSignature);
    $requests = dwPage("/documentos/$id")['props']['document']['requests'];
    expect($requests)->toHaveCount(1)->and($requests[0])->toMatchArray(['version' => 1, 'status' => 'open', 'signed' => false])
        ->and($requests[0]['id'])->toBe((string) DB::table('signing_requests')->value('id'));
});

it('does not show another person\'s document, nor an unknown one, as anything but not found', function (): void {
    dwSignIn('bia@example.test');
    $bia = dw('POST', '/documentos', dwPdf('Da Bia.pdf'), Streams::pdf(1_000, 'bia'))->json('document_id');
    dwSignIn('ana@example.test');
    foreach (["/documentos/$bia", '/documentos/0190a000-0000-7000-8000-000000000999', '/documentos/abc'] as $path) {
        expect(dw('GET', $path, ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? ''])->getStatusCode())->toBe(404);
    }
    expect(dw('POST', "/documentos/$bia/arquivar")->getStatusCode())->toBe(404)
        ->and(DB::table('documents')->where('id', $bia)->value('archived_at'))->toBeNull();
});

it('archives from the page, moves the document to the archived list and records one event', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf('Velho.pdf'), Streams::pdf(1_000, 'old'))->json('document_id');
    $response = dw('POST', "/documentos/$id/arquivar", ['HTTP_X_INERTIA' => 'true']);
    expect($response->getStatusCode())->toBe(303)->and($response->headers->get('Location'))->toEndWith('/documentos')
        ->and(dwNames(dwPage('/documentos')))->toBe([])
        ->and(dwNames(dwPage('/documentos?estado=arquivados')))->toBe(['Velho.pdf'])
        ->and(dwPage('/documentos')['props']['counts'])->toBe(['open' => 0, 'archived' => 1])
        ->and(dwPage("/documentos/$id")['props']['document']['archivedAt'])->not->toBeNull();
    dw('POST', "/documentos/$id/arquivar", ['HTTP_X_INERTIA' => 'true']);
    expect(DB::table('audit_events')->where('event_type', 'document.archived')->count())->toBe(1);
});

it('explains why a document with an open signing request is not archived, and leaves it as it was', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf('Em uso.pdf'), Streams::pdf(1_000, 'use'))->json('document_id');
    $membership = (string) DB::table('tenant_memberships')->where('user_id', $this->ana)->value('id');
    $version = (string) DB::table('document_versions')->where('document_id', $id)->value('id');
    app(SigningWorkflow::class)->createRequest(dwActor($this->ana), $version, $membership, Purpose::ReportSignature);
    $response = dw('POST', "/documentos/$id/arquivar", ['HTTP_X_INERTIA' => 'true', 'HTTP_X_INERTIA_VERSION' => app(HandleInertiaRequests::class)->version(request()) ?? '']);
    $page = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);
    expect($response->getStatusCode())->toBe(200)->and($page['component'])->toBe('app/documents/show')
        ->and($page['props']['errors']['archive'])->toContain('em andamento')
        ->and(DB::table('documents')->where('id', $id)->value('archived_at'))->toBeNull();
});

it('needs the session and the token for the pages, and archiving is a state change', function (): void {
    dwSignIn('ana@example.test');
    $id = dw('POST', '/documentos', dwPdf(), Streams::pdf(1_000, 'csrf'))->json('document_id');
    $token = DocumentsBrowser::$csrf;
    DocumentsBrowser::$csrf = 'wrong';
    expect(dw('POST', "/documentos/$id/arquivar")->getStatusCode())->toBe(403)
        ->and(DB::table('documents')->where('id', $id)->value('archived_at'))->toBeNull();
    DocumentsBrowser::$csrf = $token;
    DocumentsBrowser::$cookies = [];
    DocumentsBrowser::$csrf = null;
    foreach (['/documentos', "/documentos/$id"] as $path) {
        expect(dw('GET', $path)->getStatusCode())->toBeIn([302, 303, 401])
            ->and(dw('GET', $path)->getContent())->not->toContain('laudo');
    }
});

it('shows the start page with the five most recent documents and the real counts', function (): void {
    dwSignIn('bia@example.test');
    $page = dwPage('/');
    expect($page['component'])->toBe('app/home')->and($page['props']['recent'])->toBe([])
        ->and($page['props']['counts'])->toBe(['open' => 0, 'archived' => 0]);
    foreach (range(1, 7) as $i) {
        dw('POST', '/documentos', dwPdf("R$i.pdf"), Streams::pdf(500 + $i, "r$i"));
    }
    $page = dwPage('/');
    expect(array_column($page['props']['recent'], 'name'))->toBe(['R7.pdf', 'R6.pdf', 'R5.pdf', 'R4.pdf', 'R3.pdf'])
        ->and($page['props']['counts'])->toBe(['open' => 7, 'archived' => 0]);
});
