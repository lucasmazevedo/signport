<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Documents\Documents;
use App\Domain\Engine\CreateEnd;
use App\Domain\Engine\StartAttempt;
use App\Domain\LocalAuthorization\IssueAuthorization;
use App\Domain\LocalAuthorization\RevokeAuthorization;
use Illuminate\Contracts\Console\Kernel;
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
 */
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();

$hub = null;
$server = null;
$domain = null;
$engineStorage = '';
$issuer = '';

while (($line = fgets(STDIN)) !== false) {
    /** @var array<string, mixed> $command */
    $command = json_decode($line, true, 32, JSON_THROW_ON_ERROR);
    switch ($command['op']) {
        case 'setup':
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
            config()->set('signport.authorization_ttl_seconds', (int) ($command['ttl'] ?? 120));
            $pdf = (string) file_get_contents((string) $command['pdf']);
            $version = app(Documents::class)->addVersion($domain->actor(), $domain->document, $pdf);
            // The Engine reads the original from its own storage at the reference the Hub stored.
            @mkdir("$engineStorage/originals/{$domain->tenant}", 0750, true);
            file_put_contents("$engineStorage/{$version->storageRef}", $pdf);
            $attempt = app(StartAttempt::class)->start($domain->actor(), $domain->request($version->id),
                (string) $command['certificate_b64'], array_values((array) $command['chain_b64']), $issuer);
            $end = Dispatch::dispatcher()->create($domain->tenant, $attempt);
            if ($end !== CreateEnd::Bound) {
                throw new RuntimeException('the Engine preparation was not bound: '.$end->name);
            }
            $consents = app(Consents::class);
            $consents->record($domain->actor(), $attempt, $consents->preview($domain->actor(), $attempt)->sha256);
            $issued = json_decode(app(IssueAuthorization::class)->issue($domain->user, $attempt, null), true, 32, JSON_THROW_ON_ERROR);
            $row = DB::selectOne('SELECT preparation_id, certificate_sha256, signed_attributes_digest_b64 FROM engine_preparations WHERE attempt_id = ?', [$attempt]);
            $answer = [
                'attempt_id' => $attempt, 'authorization_id' => $issued['authorization_id'], 'jws' => $issued['jws'],
                'preparation_id' => $row->preparation_id, 'certificate_sha256' => $row->certificate_sha256,
                'signed_attributes_digest_b64' => $row->signed_attributes_digest_b64,
            ];
            break;
        case 'status':
            $answer = ['status' => DB::selectOne('SELECT status FROM local_authorizations WHERE id = ?', [$command['authorization_id']])?->status];
            break;
        case 'revoke':
            app(RevokeAuthorization::class)->revoke($domain->user, (string) $command['authorization_id'], 'user_cancelled', null);
            $answer = ['revoked' => true];
            break;
        default:
            break 2;
    }
    echo json_encode($answer, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), "\n";
}

$server?->kill();
$hub?->destroy();
