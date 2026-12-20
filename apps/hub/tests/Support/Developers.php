<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Accounts\AccountService;
use App\Domain\Applications\ApplicationCredentials;
use App\Domain\Applications\Applications;
use App\Domain\Applications\DeveloperAccess;
use App\Domain\Applications\DeveloperContext;
use App\Domain\Applications\IssuedCredential;
use App\Domain\Applications\Scope;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;

/** Synthetic developers, applications and credentials, made through the domain, and raw API calls. */
final class Developers
{
    public const string PASSWORD = 'synthetic correct horse battery';

    public static function context(string $email = 'dev@example.test', bool $activate = true): DeveloperContext
    {
        $userId = app(AccountService::class)->createVerified('Dev Sintético', $email, self::PASSWORD);
        if ($activate) {
            app(DeveloperAccess::class)->activate($userId);
        }

        return app(DeveloperAccess::class)->contextOf($userId) ?? new DeveloperContext(self::tenantOf($userId), $userId);
    }

    public static function tenantOf(string $userId): string
    {
        return (string) DB::table('tenants')->where('owner_user_id', $userId)->value('id');
    }

    public static function application(DeveloperContext $context, string $name = 'Sistema ERP', string $urls = ''): string
    {
        return app(Applications::class)->create($context, $name, '', $urls === '' ? [] : explode("\n", $urls));
    }

    /** @param list<Scope> $scopes */
    public static function credential(DeveloperContext $context, string $applicationId, array $scopes = [Scope::DocumentsRead], ?int $days = null, string $label = 'Servidor'): IssuedCredential
    {
        return app(ApplicationCredentials::class)->create($context, $applicationId, $label, $scopes, $days);
    }

    /** @param array<string, string> $headers */
    public static function call(string $method, string $path, ?string $token, array $headers = [], ?string $host = null, string $body = '', ?string $contentType = null): TestResponse
    {
        $server = ['HTTP_ACCEPT' => 'application/json'];
        if ($token !== null) {
            $server['HTTP_AUTHORIZATION'] = "Bearer $token";
        }
        if ($contentType !== null) {
            $server['CONTENT_TYPE'] = $contentType;
        }
        foreach ($headers as $name => $value) {
            $server['HTTP_'.strtoupper(str_replace('-', '_', $name))] = $value;
        }

        return test()->call($method, ($host !== null ? "https://$host" : Hub::ORIGIN).$path, [], [], [], $server, $body);
    }
}
