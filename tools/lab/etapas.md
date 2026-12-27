<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# D5-LAB: resultado por etapa

Marque PASS, FAIL ou NÃO EXECUTADO. "Pessoa" exercita a interface real; "script" é automatizado. Nada aqui é simulado:
o que não foi feito fica como NÃO EXECUTADO. Não copie senhas, tokens, certificados ou nomes reais.

| # | Etapa | Quem | Resultado | Observado |
|---|---|---|---|---|
| 1 | Abrir https://localhost no perfil novo, sem aviso de certificado | pessoa | | |
| 2 | Entrar como remetente@signport.test | pessoa | | |
| 3 | Enviar o documento sintético (pasta documentos) | pessoa | | |
| 4 | Criar a solicitação para signatario@signport.test | pessoa | | |
| 5 | Abrir o convite em http://127.0.0.1:8025 e entrar como signatário | pessoa | | |
| 6 | Selecionar o certificado sintético na janela do SignPort | pessoa | | |
| 7 | Aprovar o consentimento na janela do SignPort | pessoa | | |
| 8 | Assinatura com a chave sintética do Windows | produto | | |
| 9 | Conclusão e validação pelo Engine | produto | | |
| 10 | Ver o resultado "assinado" na página | pessoa | | |
| 11 | Baixar o PDF assinado | pessoa | | |
| 12 | Revalidar o PDF baixado (`lab.ps1 collect -Pdf ...`) | script | | |
