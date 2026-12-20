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
            // The secret is typed at a silent prompt: it is never part of the command, so it is not in the shell history,
            // in this page or in the clipboard. It is neither exported nor an argument of curl (-H @- reads it from
            // standard input), so it is not in the environment of other processes or in their process list. `read -rs` and `printf` behave the same in bash and zsh.
            ['id' => 'whoami', 'title' => 'Confirmar a credencial',
                'command' => "printf 'Cole a credencial e tecle Enter: '; read -rs ".self::TOKEN_VARIABLE.'; echo'
                    ."\ncurl -sS --fail-with-body {$api}/api/v1/application -H @- <<<\"Authorization: Bearer \$".self::TOKEN_VARIABLE.'"'],
        ];
    }
}
