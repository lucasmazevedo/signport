<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Account;

use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Applications;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\PublicApi\Entitlements;
use App\Domain\PublicApi\SigningRequests;
use App\Http\Middleware\RequireWebUser;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/** The Console's start page: the activation of developer access, or the overview once it is on. */
final readonly class ConsoleController
{
    public function __construct(private DeveloperAccess $access, private Applications $applications, private ApplicationCredentials $credentials, private SigningRequests $requests, private Entitlements $entitlements) {}

    public function __invoke(Request $request): Response
    {
        $userId = RequireWebUser::profile($request)['id'];
        $context = $this->access->contextOf($userId);
        if ($context === null) {
            $emergency = $this->access->revocationContextOf($userId);
            if ($emergency !== null) {
                return Inertia::render('console/suspended', ['credentials' => $this->credentials->usableOfWorkspace($emergency->tenantId)]);
            }

            return Inertia::render('console/activation', ['mayActivate' => $this->access->mayActivate($userId)]);
        }
        $applications = $this->applications->list($context->tenantId);

        $done = $this->credentials->progress($context->tenantId);

        $requests = $this->requests->listForConsole($context->tenantId, 5);

        return Inertia::render('console/overview', [
            'recentRequests' => $requests,
            'usage' => $this->entitlements->usage($context->tenantId),
            'progress' => ['access' => true, 'application' => $applications !== [], 'credential' => $done['credential'], 'firstCall' => $done['first_call']],
            'totals' => [
                'applications' => count(array_filter($applications, static fn (array $a): bool => $a['status'] === 'active')),
                'credentials' => array_sum(array_map(static fn (array $a): int => $a['usable_credentials'], $applications)),
            ],
            'recent' => array_slice(array_map(static fn (array $a): array => ['id' => $a['id'], 'name' => $a['name'], 'status' => $a['status'], 'usable_credentials' => $a['usable_credentials']], $applications), 0, 5),
        ]);
    }
}
