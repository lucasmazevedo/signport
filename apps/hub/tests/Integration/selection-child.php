<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Audit\AuditRecorder;
use App\Domain\DomainRefused;
use App\Domain\Installation\InstallationIdentity;
use App\Domain\Installation\Keys\SigningKeyring;
use App\Domain\Installation\OperatingMode;
use App\Domain\Signatures\SelectionBinding;
use App\Domain\Signatures\SelectionInvalidation;
use App\Domain\Signatures\SelectionInvalidationReason;
use App\Domain\Signatures\SelectionLedger;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\DB;

// One ledger action in its own process and database session, so that two of them really compete.
// usage: selection-child.php <issue|accept|accept-keyed|invalidate|withdraw> <user> <request> [jti]
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
config()->set('signport.operating_mode', 'testing');
[, $action, $user, $request] = $argv;
$ledger = new SelectionLedger(DB::connection(), $app->make(InstallationIdentity::class), $app->make(OperatingMode::class),
    $app->make(TenantContext::class), 'https://console.example.test', $app->make(AuditRecorder::class),
    $action === 'accept-keyed' ? $app->make(SigningKeyring::class) : null);
try {
    if ($action === 'issue') {
        $answer = $ledger->issue($user, $request, static fn (SelectionBinding $binding): string => $binding->jti);
    } elseif ($action === 'invalidate') {
        $answer = $app->make(SelectionInvalidation::class)->invalidate($request, SelectionInvalidationReason::Security);
    } elseif ($action === 'withdraw') {
        $answer = $app->make(SelectionInvalidation::class)->withdraw($user, $request, $argv[4]);
    } else {
        $ledger->accept($user, $request, $argv[4], static fn (SelectionBinding $binding): bool => DB::table('selection_receipts')->insert([
            'jti' => $binding->jti, 'tenant_id' => $binding->tenantId, 'signing_request_id' => $binding->requestId,
            'certificate_sha256' => hash('sha256', 'synthetic certificate'),
        ]));
        $answer = 'accepted';
    }
    fwrite(STDOUT, "ok $answer\n");
} catch (DomainRefused $refused) {
    fwrite(STDOUT, "refused {$refused->refusal->value}\n");
}
