{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Situação da tentativa — SignPort</title>
<style>{!! \App\Http\Middleware\PageSecurity::STYLE !!}</style>
</head>
<body>
<main>
<p><a href="/assinaturas">← Minhas assinaturas</a></p>
<h1>Situação da tentativa</h1>
<p><strong>{{ [
    'preparing' => 'A assinatura está sendo preparada.',
    'awaiting_consent' => 'Aguardando o seu consentimento.',
    'awaiting_signature' => 'Consentimento registrado. Falta assinar no seu computador.',
    'signing' => 'A assinatura está em processamento. Não repita a operação.',
    'signed' => 'O documento foi assinado.',
    'reconciliation_required' => 'O resultado da última operação está em verificação.',
    'failed' => 'A tentativa falhou. Nenhum documento assinado foi publicado.',
    'cancelled' => 'A tentativa foi cancelada.',
    'expired' => 'A tentativa expirou antes de terminar.',
][$status] ?? 'Situação não reconhecida.' }}</strong></p>
@if ($status === 'reconciliation_required')
<p>A tentativa está retida para análise e não volta a ser usada. Aguarde o operador.</p>
@elseif ($status === 'signing' && $authorization === 'consumed')
<p>A autorização já foi usada e o Hub não conhece o resultado da assinatura. Ela não pode ser usada de novo.</p>
@endif
<details>
<summary>Detalhes técnicos</summary>
<p>Tentativa: <code>{{ $status }}</code></p>
@if ($reason !== null)
<p>Motivo: <code>{{ $reason }}</code></p>
@endif
<p>Autorização: <code>{{ $authorization ?? 'nenhuma' }}</code></p>
</details>
<form method="post" action="/logout">
<input type="hidden" name="_token" value="{{ $token }}">
<p><button type="submit">Sair</button></p>
</form>
</main>
</body>
</html>
