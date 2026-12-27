<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

use App\Http\Surfaces;
use Illuminate\Support\Facades\DB;
use Tests\Support\Hub;

/** What tools/lab/lab.ps1 hands to the Hub and asks of its database, checked against the Hub itself (D5-LAB). */
function labScript(): string
{
    return (string) file_get_contents(base_path('../../tools/lab/lab.ps1'));
}

it('gives the laboratory a Console on its own host name, without which no certificate can be selected', function (): void {
    preg_match_all("#'(SIGNPORT_(?:ISSUER|CONSOLE)_ORIGIN)=([^']*)'#", labScript(), $found);
    $set = array_combine($found[1], $found[2]);
    config()->set('signport.issuer_origin', $set['SIGNPORT_ISSUER_ORIGIN'] ?? null);
    config()->set('signport.console_origin', $set['SIGNPORT_CONSOLE_ORIGIN'] ?? null);
    $surfaces = new Surfaces;

    expect($surfaces->consoleHostname())->not->toBe($surfaces->appHostname())
        ->and($surfaces->consolePrefix())->toBe('');
});

it('collects evidence with a query the migrated schema accepts', function (): void {
    $hub = Hub::initialized();
    try {
        expect(preg_match('#^\s*\$sql = "(.+)"$#m', labScript(), $found))->toBe(1)
            ->and(DB::select($found[1]))->toBe([]);
    } finally {
        $hub->destroy();
    }
});
