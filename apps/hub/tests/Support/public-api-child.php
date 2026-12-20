<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Documents\ApplicationIdentity;
use App\Domain\DomainRefused;
use App\Domain\PublicApi\ApiDocuments;
use App\Domain\PublicApi\SigningRequests;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;

// One public API operation in its own process and database session, so that two of them really compete.
// usage: public-api-child.php create|cancel|url|crash <tenant> <application> <credential> <key> <version or request>
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
config()->set('signport.operating_mode', 'testing');
config()->set('signport.deployment', 'self_hosted');
[, $action, $tenant, $application, $credential, $key, $target] = $argv;
$who = new ApplicationIdentity($tenant, $application, $credential);
$requests = $app->make(SigningRequests::class);
$create = fn (): array => $requests->create($who, $key, ['document_version_id' => $target, 'signer_email' => 'signer@example.test',
    'purpose_code' => 'document_signature', 'policy' => 'icpbr-pades-rb']);
// Every child waits here until the parent releases them together.
if (($barrier = getenv('SIGNPORT_TEST_BARRIER')) !== false) {
    DB::select('SELECT pg_advisory_lock_shared(?)', [(int) $barrier]);
    DB::select('SELECT pg_advisory_unlock_shared(?)', [(int) $barrier]);
}
try {
    if ($action === 'crash') {
        // Everything done, nothing committed, and the process is gone.
        DB::beginTransaction();
        $create();
        fwrite(STDOUT, "ok dying\n");
        fflush(STDOUT);
        posix_kill(getmypid(), 9); // SIGKILL, without needing pcntl for its name
    }
    $answer = match ($action) {
        'create' => $create()['replayed'] ? 'replayed' : 'created',
        'cancel' => $requests->cancel($who, $target)['status'],
        'upload' => $app->make(ApiDocuments::class)->create($who, $key, ($stream = tmpfile()) && fwrite($stream, "%PDF-1.7\n$target\n") && rewind($stream) ? $stream : null, hash('sha256', "%PDF-1.7\n$target\n"), null, "$target.pdf")['replayed'] ? 'replayed' : 'created',
        'url' => $requests->issueUrl($who, $target)['signing_url'] !== '' ? 'issued' : 'none',
        default => throw new LogicException($action),
    };
} catch (DomainRefused $refused) {
    $answer = $refused->refusal->value;
}
fwrite(STDOUT, "ok $answer\n");
