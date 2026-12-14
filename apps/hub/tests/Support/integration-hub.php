<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\DomainRefused;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\StartAttempt;
use App\Domain\LocalAuthorization\IssuanceRefused;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use App\Infrastructure\Engine\CertificateRefused;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Tests\Support\Child;
use Tests\Support\Dispatch;
use Tests\Support\Domain;
use Tests\Support\Hub;

/*
 * The Hub of the P2 D6 integration run (tests/integration/p2_signing.py), for tests only. It serves the real
 * application over HTTP (consume-server.php) and performs, through the real domain actions, what only P5 will
 * expose: an attempt, its consent and its authorization. One JSON command per line in, one JSON answer per line out.
 *
 * A command that fails is answered {"failure": ...} with the stage and controlled words only, never an exception
 * message, a trace, a query or anything from the certificate; the process then ends with status 1, because nothing is
 * assumed about the state it leaves behind.
 */
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
// Nothing but the answers may reach stdout.
ini_set('display_errors', '0');

/** @return array<string, int|string> */
function failureOf(string $stage, Throwable $failure): array
{
    $described = ['stage' => $stage, 'code' => 'unexpected_exception', 'exception' => (new ReflectionClass($failure))->getShortName()];
    if ($failure instanceof CertificateRefused) {
        return ['stage' => 'certificate_inspection', 'code' => $failure->reason] + $described;
    }
    if ($failure instanceof DomainRefused || $failure instanceof IssuanceRefused) {
        return ['code' => (string) $failure->refusal->value] + $described;
    }
    if ($failure instanceof QueryException) {
        return ['code' => 'database', 'sqlstate' => (string) $failure->getCode()] + $described;
    }

    return $described;
}

$hub = null;
$server = null;
$domain = null;
$engineStorage = '';
$issuer = '';

$exit = 0;

while (($line = fgets(STDIN)) !== false) {
    $stage = 'command';
    $failed = null;
    $encoded = '';
    ob_start();
    try {
        /** @var array<string, mixed> $command */
        $command = json_decode($line, true, 32, JSON_THROW_ON_ERROR);
        switch ($command['op']) {
            case 'setup':
                $stage = 'setup';
                $issuer = (string) $command['issuer'];
                $engineStorage = (string) $command['engine_storage'];
                $hub = Hub::fresh();
                config()->set('signport.issuer_origin', $issuer);
                Hub::must('signport:installation:init');
                Hub::must('signport:keys:activate', ['kid' => Hub::generate()]);
                Dispatch::point((string) $command['engine_url'], (string) $command['engine_token'], 600, 90);
                $domain = Domain::tenant('a');
                $server = new Child(
                    [PHP_BINARY, '-S', '127.0.0.1:'.(int) $command['port'], __DIR__.'/consume-server.php'],
                    [...$hub->environment(), 'SIGNPORT_ISSUER_ORIGIN' => $issuer, 'PHP_CLI_SERVER_WORKERS' => '4',
                        'ENGINE_BASE_URL' => (string) $command['engine_url'], 'ENGINE_SERVICE_TOKEN' => (string) $command['engine_token']],
                );
                Artisan::call('signport:installation:show');
                $answer = ['show' => Artisan::output()];
                break;
            case 'authorize':
                $stage = 'document_version';
                config()->set('signport.authorization_ttl_seconds', (int) ($command['ttl'] ?? 120));
                $pdf = (string) file_get_contents((string) $command['pdf']);
                $version = app(Documents::class)->addVersion($domain->actor(), $domain->document, $pdf);
                // The Engine reads the original from its own storage at the reference the Hub stored.
                @mkdir("$engineStorage/originals/{$domain->tenant}", 0750, true);
                file_put_contents("$engineStorage/{$version->storageRef}", $pdf);
                // Inspects the certificate through the Engine, then reserves; a refused certificate names itself.
                $stage = 'attempt_reservation';
                $attempt = app(StartAttempt::class)->start($domain->actor(), $domain->request($version->id),
                    (string) $command['certificate_b64'], array_values((array) $command['chain_b64']), $issuer);
                $stage = 'engine_preparation';
                $end = Dispatch::dispatcher()->create($domain->tenant, $attempt);
                if ($end !== CreateEnd::Bound) {
                    $sent = DB::selectOne('SELECT http_status, error_code FROM engine_dispatches WHERE attempt_id = ? ORDER BY seq DESC LIMIT 1', [$attempt]);
                    $failed = ['stage' => $stage, 'code' => $end->value,
                        'engine_code' => (string) $sent?->error_code, 'http_status' => (int) $sent?->http_status];
                    break;
                }
                $stage = 'consent';
                $consents = app(Consents::class);
                $consents->record($domain->actor(), $attempt, $consents->preview($domain->actor(), $attempt)->sha256);
                $stage = 'authorization_issuance';
                $issued = json_decode(app(IssueAuthorization::class)->issue($domain->user, $attempt, null), true, 32, JSON_THROW_ON_ERROR);
                $row = DB::selectOne('SELECT preparation_id, certificate_sha256, signed_attributes_digest_b64 FROM engine_preparations WHERE attempt_id = ?', [$attempt]);
                $answer = [
                    'attempt_id' => $attempt, 'authorization_id' => $issued['authorization_id'], 'jws' => $issued['jws'],
                    'preparation_id' => $row->preparation_id, 'certificate_sha256' => $row->certificate_sha256,
                    'signed_attributes_digest_b64' => $row->signed_attributes_digest_b64,
                ];
                break;
            case 'status':
                $stage = 'status';
                $answer = ['status' => DB::selectOne('SELECT status FROM local_authorizations WHERE id = ?', [$command['authorization_id']])?->status];
                break;
            case 'revoke':
                $stage = 'revocation';
                app(RevokeAuthorization::class)->revoke($domain->user, (string) $command['authorization_id'], 'user_cancelled', null);
                $answer = ['revoked' => true];
                break;
            default:
                throw new InvalidArgumentException('unknown operation');
        }
        if ($failed === null) {
            $stage = 'response_serialization';
            $encoded = json_encode($answer, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }
    } catch (Throwable $failure) {
        $failed = failureOf($stage, $failure);
    } finally {
        ob_end_clean();
    }
    if ($failed !== null) {
        echo json_encode(['failure' => $failed], JSON_PARTIAL_OUTPUT_ON_ERROR), "\n";
        $exit = 1;
        break;
    }
    echo $encoded, "\n";
}

try {
    $server?->kill();
    $hub?->destroy();
} catch (Throwable) {
    $exit = 1;
}
exit($exit);
