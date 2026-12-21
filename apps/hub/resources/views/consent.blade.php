{{-- SPDX-License-Identifier: AGPL-3.0-or-later --}}
{{-- SPDX-FileCopyrightText: 2026 Lucas Azevedo --}}
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Consentimento — SignPort</title>
<style>{!! \App\Http\Middleware\PageSecurity::STYLE !!}</style>
</head>
<body>
<main>
<p><a href="/assinaturas">← Minhas assinaturas</a></p>
<h1>Consentimento para assinatura</h1>
<p>Instância: {{ $manifest['instance']['name'] }} ({{ $manifest['instance']['origin'] }})</p>
<p>Finalidade: {{ $manifest['purpose'] }}</p>
<p>Signatário: {{ $manifest['signer']['display_name'] }}</p>
<p>Documento: {{ $manifest['document']['title'] }}, versão {{ $manifest['document']['version_number'] }}</p>
<p>SHA-256 do documento: <code>{{ $manifest['document']['document_sha256'] }}</code></p>
<p>Certificado: {{ $manifest['certificate']['subject'] }}</p>
<p>SHA-256 do certificado: <code>{{ $manifest['certificate']['certificate_sha256'] }}</code></p>
<p><a href="/consent/{{ $attempt }}/document" target="_blank" rel="noopener">Abrir o PDF exato que será assinado</a></p>
<form method="post" action="/consent/{{ $attempt }}">
<input type="hidden" name="_token" value="{{ $token }}">
<input type="hidden" name="manifest_sha256" value="{{ $sha256 }}">
<p><button type="submit">Li o documento e consinto com a assinatura</button></p>
</form>
</main>
</body>
</html>
