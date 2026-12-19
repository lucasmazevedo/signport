<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\ApplicationInvalid;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Applications\Scope;
use App\Domain\DomainRefused;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Foundation\Application;

// One credential action in its own process and database session, so that two of them really compete.
// usage: credentials-child.php create|rotate <tenant> <user> <application> [<credential>]
require dirname(__DIR__, 2).'/vendor/autoload.php';

/** @var Application $app */
$app = require dirname(__DIR__, 2).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
config()->set('signport.operating_mode', 'testing');
[, $action, $tenant, $user, $application] = $argv;
$context = new DeveloperContext($tenant, $user);
$credentials = $app->make(ApplicationCredentials::class);
try {
    $answer = match ($action) {
        'create' => $credentials->create($context, $application, 'Concorrente', [Scope::DocumentsRead], null) ? 'created' : 'none',
        'rotate' => $credentials->rotate($context, $application, $argv[5], null) ? 'created' : 'none',
        default => throw new LogicException($action),
    };
} catch (ApplicationInvalid $invalid) {
    $answer = isset($invalid->errors['credentials']) ? 'limit' : 'invalid';
} catch (DomainRefused $refused) {
    $answer = $refused->refusal->value;
}
fwrite(STDOUT, "ok $answer\n");
