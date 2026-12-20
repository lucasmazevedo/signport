<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Consent\Consents;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\Documents;
use App\Domain\DomainRefused;
use App\Domain\Signatures\OwnSigning;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Tests\Support\Domain;
use Tests\Support\Streams;

// One domain action in its own process and database session, so that two of them really compete.
// usage: domain-child.php <action> <tenant> <user> <id> [manifest sha256 | version number]
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
config()->set('signport.operating_mode', 'testing');
[, $action, $tenant, $user, $id] = $argv;
$actor = new Actor($tenant, $user);
try {
    $answer = match ($action) {
        'cancel-attempt' => $app->make(SigningWorkflow::class)->cancelAttempt($actor, $id),
        'cancel-request' => $app->make(SigningWorkflow::class)->cancelRequest($actor, $id),
        'consent' => $app->make(Consents::class)->record($actor, $id, $app->make(Consents::class)->preview($actor, $id)->sha256),
        'record-shown' => $app->make(Consents::class)->record($actor, $id, $argv[5]),
        'add-version' => $app->make(Documents::class)->addVersion($actor, $id, Domain::PDF)->versionNumber,
        'intake-version' => $app->make(DocumentIntake::class)->addVersion($actor, $id, Streams::of(Streams::pdf(1_500, bin2hex(random_bytes(6)))))->version->versionNumber,
        'own-sign' => $app->make(OwnSigning::class)->start($actor, $id, (int) $argv[5]),
        'archive-document' => $app->make(DocumentLibrary::class)->archive($actor, $id),
        default => throw new LogicException($action),
    };
    fwrite(STDOUT, 'ok '.($answer ?? '')."\n");
} catch (DomainRefused $refused) {
    fwrite(STDOUT, "refused {$refused->refusal->value}\n");
}
