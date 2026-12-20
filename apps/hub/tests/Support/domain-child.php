<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\Applications;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Consent\Consents;
use App\Domain\Documents\DocumentIntake;
use App\Domain\Documents\DocumentLibrary;
use App\Domain\Documents\Documents;
use App\Domain\DomainRefused;
use App\Domain\PublicApi\Entitlements;
use App\Domain\Signatures\HostedInvitation;
use App\Domain\Signatures\InvitationDelivery;
use App\Domain\Signatures\OwnSigning;
use App\Domain\Signatures\SentRequests;
use App\Domain\Signatures\SigningWorkflow;
use App\Domain\Tenancy\Actor;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;
use Tests\Support\Domain;
use Tests\Support\Streams;

// One domain action in its own process and database session, so that two of them really compete.
// usage: domain-child.php <action> <tenant> <user> <id> [manifest sha256 | version number | token sha256]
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
        'claim' => $app->make(HostedInvitation::class)->claim($user, $id, $argv[5]),
        'sent-cancel' => $app->make(SentRequests::class)->cancel($actor, $id),
        'sent-replace' => $app->make(InvitationDelivery::class)->deliver($tenant, $id) === null ? 'nothing' : 'replaced',
        'disable-application' => $app->make(Applications::class)->disable(new DeveloperContext($tenant, $user), $id),
        'release-expired' => (string) $app->make(Entitlements::class)->releaseExpired(),
        'archive-document' => $app->make(DocumentLibrary::class)->archive($actor, $id),
        default => throw new LogicException($action),
    };
    fwrite(STDOUT, 'ok '.($answer ?? '')."\n");
} catch (DomainRefused $refused) {
    fwrite(STDOUT, "refused {$refused->refusal->value}\n");
}
