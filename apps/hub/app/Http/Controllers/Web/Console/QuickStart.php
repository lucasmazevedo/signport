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
        $api = $this->surfaces->apiServedOrigin().'/api/v1';
        $variable = self::TOKEN_VARIABLE;
        // Every command sends the secret through curl's standard input (-H @-).
        $call = static fn (string $rest): string => "curl -sS --fail-with-body {$rest} -H @- <<<\"Authorization: Bearer \$$variable\"";

        return [
            // The secret is typed at a silent prompt: it is never part of the command, so it is not in the shell history,
            // in this page or in the clipboard. It is neither exported nor an argument of curl (-H @- reads it from
            // standard input), so it is not in the environment of other processes or in their process list. `read -rs` and `printf` behave the same in bash and zsh.
            ['id' => 'whoami', 'title' => 'Confirmar a credencial',
                'command' => "printf 'Cole a credencial e tecle Enter: '; read -rs $variable; echo\n".$call("$api/application")],
            ['id' => 'upload', 'title' => 'Enviar um PDF (guarde latest_version.id)',
                'command' => $call("$api/documents -H 'Idempotency-Key: exemplo-documento-0001' -H 'Content-Type: application/pdf' --data-binary @exemplo.pdf")],
            ['id' => 'request', 'title' => 'Criar a solicitação (a resposta traz o signing_url, uma única vez)',
                'command' => $call("$api/signing-requests -H 'Idempotency-Key: exemplo-pedido-000001' -H 'Content-Type: application/json' -d '{\"document_version_id\":\"ID_DA_VERSAO\",\"signer_email\":\"assinante@example.test\",\"purpose_code\":\"document_signature\",\"policy\":\"icpbr-pades-rb\"}'")],
            ['id' => 'status', 'title' => 'Consultar o estado', 'command' => $call("$api/signing-requests/ID_DA_SOLICITACAO")],
            ['id' => 'result', 'title' => 'Consultar o resultado (documento assinado disponível, decisão da validação; exige artifacts:read)',
                'command' => $call("$api/signing-requests/ID_DA_SOLICITACAO/result")],
            ['id' => 'validation', 'title' => 'Ler o resumo da validação (sem certificado, assinatura ou dados pessoais)',
                'command' => $call("$api/signing-requests/ID_DA_SOLICITACAO/validation")],
            ['id' => 'download', 'title' => 'Baixar o PDF assinado (só existe com estado signed; sandbox, sem valor legal)',
                'command' => $call("-o assinado.pdf $api/signing-requests/ID_DA_SOLICITACAO/signed-document")],
            ['id' => 'link', 'title' => 'Gerar um novo link (encerra o anterior)', 'command' => $call("-X POST $api/signing-requests/ID_DA_SOLICITACAO/signing-url")],
            ['id' => 'cancel', 'title' => 'Cancelar', 'command' => $call("-X POST $api/signing-requests/ID_DA_SOLICITACAO/cancel")],
        ];
    }
}
