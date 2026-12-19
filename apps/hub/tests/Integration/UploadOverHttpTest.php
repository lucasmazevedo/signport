<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Accounts\AccountService;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Hub;
use Tests\Support\Streams;

/*
 * The upload limits over real HTTP: a separate PHP server process with the ini values of the derived image
 * (post_max_size=128K, file_uploads=Off, PHP's default memory_limit) and a socket client that controls the framing. This
 * is evidence for PHP and the application in front of each other, not for a web server or PHP-FPM in front of them.
 */

const UPLOAD_PASSWORD = 'synthetic correct horse battery';

const UPLOAD_MAX = 20 * 1024 * 1024;

beforeEach(function (): void {
    $this->hub = Hub::initialized();
    app(AccountService::class)->createVerified('Ana Teste', 'ana@example.test', UPLOAD_PASSWORD);
    $probe = stream_socket_server('tcp://127.0.0.1:0');
    $this->port = (int) substr(strrchr((string) stream_socket_get_name($probe, false), ':') ?: ':0', 1);
    fclose($probe);
    $this->server = new Child(
        [PHP_BINARY, '-d', 'post_max_size=128K', '-d', 'file_uploads=Off', '-d', 'memory_limit=128M', '-d', 'display_errors=0',
            '-S', "127.0.0.1:{$this->port}", '-t', 'public', 'public/index.php'],
        [...$this->hub->environment(), 'CACHE_STORE' => 'array'], // the login and upload limiters are not what this measures
    );
    $deadline = microtime(true) + 10;
    while (($socket = @fsockopen('127.0.0.1', $this->port)) === false) {
        expect(microtime(true))->toBeLessThan($deadline);
        usleep(50_000);
    }
    fclose($socket);
});

afterEach(function (): void {
    $this->server->kill();
    $this->hub->destroy();
});

/** @return array{int, string, array<string, string>} status, body and the cookies the response set */
function ovWire(int $port, string $request): array
{
    $socket = fsockopen('127.0.0.1', $port, $code, $message, 10);
    stream_set_timeout($socket, 30);
    for ($sent = 0; $sent < strlen($request); $sent += $written) {
        $written = @fwrite($socket, substr($request, $sent, 65536));
        if ($written === false || $written === 0) {
            break;
        }
    }
    stream_socket_shutdown($socket, STREAM_SHUT_WR);
    $response = (string) stream_get_contents($socket);
    fclose($socket);
    [$head, $body] = [...explode("\r\n\r\n", $response, 2), '', ''];
    preg_match('#\AHTTP/1\.[01] (\d{3})#', $head, $status);
    preg_match_all('/^Set-Cookie: ([^=]+)=([^;\r\n]*)/mi', $head, $matches, PREG_SET_ORDER);
    $cookies = [];
    foreach ($matches as $cookie) {
        $cookies[$cookie[1]] = $cookie[2];
    }

    return [(int) ($status[1] ?? 0), $body, $cookies];
}

/** @param array<string, string> $cookies @param list<string> $headers */
function ovRequest(string $method, string $path, array $cookies, array $headers, string $framing, string $body): string
{
    $lines = ["$method $path HTTP/1.1", 'Host: hub.example.test', 'Accept: application/json', 'Connection: close', ...$headers];
    if ($cookies !== []) {
        $lines[] = 'Cookie: '.implode('; ', array_map(fn (string $n, string $v): string => "$n=$v", array_keys($cookies), $cookies));
    }
    if (isset($cookies['XSRF-TOKEN'])) {
        $lines[] = 'X-XSRF-TOKEN: '.urldecode($cookies['XSRF-TOKEN']);
    }
    if ($framing !== '') {
        $lines[] = $framing;
    }

    return implode("\r\n", $lines)."\r\n\r\n".$body;
}

/** @return array<string, string> the cookies of a signed-in session */
function ovSignIn(int $port): array
{
    [, , $cookies] = ovWire($port, ovRequest('GET', '/entrar', [], ['X-Inertia: true'], '', ''));
    $form = http_build_query(['email' => 'ana@example.test', 'password' => UPLOAD_PASSWORD]);
    [$status, , $after] = ovWire($port, ovRequest('POST', '/entrar', $cookies, ['X-Inertia: true', 'Content-Type: application/x-www-form-urlencoded'], 'Content-Length: '.strlen($form), $form));
    expect($status)->toBeIn([200, 302, 303]);

    return [...$cookies, ...$after];
}

/** @param array<string, string> $cookies @return array{int, string, array<string, string>} */
function ovUpload(int $port, array $cookies, string $body, ?int $declared = null, string $type = 'application/pdf', bool $chunked = false): array
{
    $framing = 'Content-Length: '.($declared ?? strlen($body));
    if ($chunked) {
        $framing = 'Transfer-Encoding: chunked';
        $body = implode('', array_map(fn (string $part): string => dechex(strlen($part))."\r\n$part\r\n", str_split($body, 65536)))."0\r\n\r\n";
    }

    return ovWire($port, ovRequest('POST', '/documentos', $cookies, ["Content-Type: $type", 'X-Nome-Do-Arquivo: Teste.pdf'], $framing, $body));
}

/** @return list<string> every stored or temporary file */
function ovFiles(Hub $hub): array
{
    $found = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($hub->path('documents'), FilesystemIterator::SKIP_DOTS)) as $file) {
        $found[] = (string) $file;
    }

    return $found;
}

function ovHashes(): array
{
    return DB::table('document_versions')->orderBy('size_bytes')->pluck('sha256')->all();
}

it('accepts a small PDF and one of exactly 20 MiB, byte for byte, although post_max_size is 128K', function (): void {
    $cookies = ovSignIn($this->port);
    $small = Streams::pdf(2_000, 'small');
    $exact = Streams::pdf(UPLOAD_MAX, 'exact');
    [$first] = ovUpload($this->port, $cookies, $small);
    [$second, $body] = ovUpload($this->port, $cookies, $exact);
    expect([$first, $second])->toBe([201, 201])
        ->and(strlen($exact))->toBe(UPLOAD_MAX)
        ->and(ovHashes())->toBe([hash('sha256', $small), hash('sha256', $exact)])
        ->and($body)->toContain('document_id');
});

it('refuses 20 MiB and one byte, with and without a declared length, and stores nothing', function (): void {
    $cookies = ovSignIn($this->port);
    $over = Streams::pdf(UPLOAD_MAX + 1, 'over');
    [$declared] = ovUpload($this->port, $cookies, $over);
    [$chunked] = ovUpload($this->port, $cookies, $over, chunked: true);
    expect([$declared, $chunked])->toBe([413, 413])->and(ovHashes())->toBe([])->and(ovFiles($this->hub))->toBe([]);
});

it('takes a body without Content-Length and never more than a declared length', function (): void {
    $cookies = ovSignIn($this->port);
    $pdf = Streams::pdf(200_000, 'chunked');
    [$chunked] = ovUpload($this->port, $cookies, $pdf, chunked: true);
    // More bytes than declared: the server hands over the declared ones, never the rest.
    $surplus = Streams::pdf(3_000, 'longer');
    [$longer] = ovUpload($this->port, $cookies, $surplus, declared: 2_500);
    // Fewer bytes than declared: the upload is incomplete and nothing is stored.
    [$shorter] = ovUpload($this->port, $cookies, Streams::pdf(1_000, 'shorter'), declared: 5_000);
    $sizes = DB::table('document_versions')->orderBy('size_bytes')->pluck('size_bytes')->map(fn ($size): int => (int) $size)->all();
    // PHP's server drops a request with a surplus (no answer) or takes exactly the declared bytes; both are safe, and
    // neither ever stores the surplus.
    expect($chunked)->toBe(201)->and($longer)->toBeIn([201, 0])->and($shorter)->not->toBe(201)
        ->and(array_values(array_diff($sizes, [2_500])))->toBe([200_000]);
    // Whatever was stored for the longer body is exactly its declared prefix, and an answer of 201 means it was stored.
    $prefix = DB::table('document_versions')->where('size_bytes', 2_500)->pluck('sha256')->all();
    expect($prefix)->toBeIn([[], [hash('sha256', substr($surplus, 0, 2_500))]]);
    if ($longer === 201) {
        expect($prefix)->not->toBe([]);
    }
});

it('refuses another content type and multipart on the upload route', function (): void {
    $cookies = ovSignIn($this->port);
    [$text] = ovUpload($this->port, $cookies, Streams::pdf(2_000, 'text'), type: 'text/plain');
    $multipart = "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf\r\n\r\n".Streams::pdf(2_000, 'multi')."\r\n--x--\r\n";
    [$form] = ovUpload($this->port, $cookies, $multipart, type: 'multipart/form-data; boundary=x');
    expect($text)->toBeIn([415, 422])->and($form)->toBeIn([415, 422])->and(ovHashes())->toBe([]);
});

it('keeps every other route at 64 KiB, form, multipart or raw', function (string $type, int $size): void {
    $cookies = ovSignIn($this->port);
    $body = 'email='.str_repeat('a', $size);
    [$status, $answer] = ovWire($this->port, ovRequest('POST', '/entrar', $cookies, ["Content-Type: $type"], 'Content-Length: '.strlen($body), $body));
    expect($status)->toBe(413)->and($answer)->toContain('PAYLOAD_TOO_LARGE')->not->toContain('Warning');
})->with([
    'form above the application limit' => ['application/x-www-form-urlencoded', 70_000],
    'form above post_max_size' => ['application/x-www-form-urlencoded', 1_000_000],
    'multipart' => ['multipart/form-data; boundary=x', 1_000_000],
    'raw pdf on another route' => ['application/pdf', 1_000_000],
]);

it('keeps 64 KiB on paths that only look like an upload route', function (string $path): void {
    $cookies = ovSignIn($this->port);
    [$status] = ovWire($this->port, ovRequest('POST', $path, $cookies, ['Content-Type: application/pdf'], 'Content-Length: 70000', Streams::pdf(70_000, 'near')));
    expect($status)->toBe(413)->and(ovHashes())->toBe([]);
})->with([
    'trailing slash' => ['/documentos/'],
    'upper-case id' => ['/documentos/0190A000-0000-7000-8000-000000000001/versoes'],
    'archive' => ['/documentos/0190a000-0000-7000-8000-000000000001/arquivar'],
    'percent-encoded' => ['/%64ocumentos'],
]);
