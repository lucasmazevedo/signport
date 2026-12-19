{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<link rel="icon" href="data:,">
@if (Illuminate\Support\Facades\Vite::cspNonce())
<meta property="csp-nonce" nonce="{{ Illuminate\Support\Facades\Vite::cspNonce() }}">
@endif
@viteReactRefresh
@vite('resources/js/app.tsx')
@inertiaHead
</head>
<body>
@inertia
</body>
</html>
