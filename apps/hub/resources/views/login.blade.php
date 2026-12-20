{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Entrar — SignPort</title>
<style>{!! \App\Http\Middleware\PageSecurity::STYLE !!}</style>
</head>
<body>
<main>
<h1>Entrar</h1>
@if ($failed)
<p role="alert">E-mail ou senha incorretos.</p>
@endif
<form method="post" action="/login">
<input type="hidden" name="_token" value="{{ $token }}">
<p><label>E-mail <input type="email" name="email" autocomplete="username" required maxlength="254"></label></p>
<p><label>Senha <input type="password" name="password" autocomplete="current-password" required></label></p>
<p><button type="submit">Entrar</button></p>
</form>
</main>
</body>
</html>
