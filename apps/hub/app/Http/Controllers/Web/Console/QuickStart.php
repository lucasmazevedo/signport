<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

namespace App\Http\Controllers\Web\Console;

use App\Http\Surfaces;

/**
 * The integration examples the Console shows. They are built from the configured API origin and read the token from an
 * environment variable, so no example holds a credential. A test runs each one against the application.
 */
final readonly class QuickStart
{
    public const string TOKEN_VARIABLE = 'SIGNPORT_API_TOKEN';

    public function __construct(private Surfaces $surfaces) {}

    /** @return list<array{id: string, title: string, command: string}> */
    public function examples(): array
    {
        $api = $this->surfaces->apiServedOrigin();

        return [
            ['id' => 'whoami', 'title' => 'Confirmar a credencial',
                'command' => 'export '.self::TOKEN_VARIABLE."='<cole aqui a credencial>'\ncurl -sS {$api}/api/v1/application \\\n  -H \"Authorization: Bearer \$".self::TOKEN_VARIABLE.'"'],
        ];
    }
}
