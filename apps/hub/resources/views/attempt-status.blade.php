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
<p>Tentativa: <code>{{ $status }}</code></p>
@if ($reason !== null)
<p>Motivo: <code>{{ $reason }}</code></p>
@endif
<p>Autorização: <code>{{ $authorization ?? 'nenhuma' }}</code></p>
@if ($status === 'reconciliation_required')
<p>A tentativa está retida para análise e não volta a ser usada. Aguarde o operador.</p>
@elseif ($status === 'signing' && $authorization === 'consumed')
<p>A autorização já foi usada e o Hub não conhece o resultado da assinatura. Ela não pode ser usada de novo.</p>
@endif
<form method="post" action="/logout">
<input type="hidden" name="_token" value="{{ $token }}">
<p><button type="submit">Sair</button></p>
</form>
</main>
</body>
</html>
