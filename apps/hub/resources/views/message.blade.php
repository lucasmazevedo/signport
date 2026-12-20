{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ $title }} — SignPort</title>
<style>{!! \App\Http\Middleware\PageSecurity::STYLE !!}</style>
</head>
<body>
<main>
<h1>{{ $title }}</h1>
@if ($logout)
<form method="post" action="/logout">
<input type="hidden" name="_token" value="{{ $token }}">
<p><button type="submit">Sair</button></p>
</form>
@endif
</main>
</body>
</html>
