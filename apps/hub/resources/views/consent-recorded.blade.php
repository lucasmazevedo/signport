{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Consentimento registrado — SignPort</title>
<style>{!! \App\Http\Middleware\PageSecurity::STYLE !!}</style>
</head>
<body>
<main>
<p><a href="/assinaturas">← Minhas assinaturas</a></p>
<h1>Consentimento registrado</h1>
<p><a href="/assinaturas/{{ $request }}">Voltar à solicitação para assinar</a></p>
<p><a href="/consent/{{ $attempt }}/document" target="_blank" rel="noopener">Abrir o PDF consentido</a></p>
<form method="post" action="/consent/{{ $attempt }}/withdraw">
<input type="hidden" name="_token" value="{{ $token }}">
<p><button type="submit">Retirar o consentimento (cancela a tentativa)</button></p>
</form>
</main>
</body>
</html>
