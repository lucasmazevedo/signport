<?php

// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

declare(strict_types=1);

/** The signer reads a sentence; the codes of the ledger stay in the details. */
it('says the state of an attempt in Portuguese and keeps the codes in the details', function (string $status, string $sentence): void {
    $page = view('attempt-status', ['status' => $status, 'reason' => 'consent_withdrawn', 'authorization' => null, 'token' => 't'])->render();
    [$shown, $details] = explode('<details>', $page, 2);

    expect($shown)->toContain($sentence)->not->toContain('<code>')
        ->and($details)->toContain("<code>$status</code>", '<code>consent_withdrawn</code>', '<code>nenhuma</code>');
})->with([
    ['preparing', 'está sendo preparada'], ['awaiting_consent', 'Aguardando o seu consentimento'],
    ['awaiting_signature', 'Falta assinar'], ['signing', 'em processamento'], ['signed', 'foi assinado'],
    ['reconciliation_required', 'em verificação'], ['failed', 'Nenhum documento assinado foi publicado'], ['cancelled', 'foi cancelada'], ['expired', 'expirou'],
]);
