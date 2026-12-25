<!--
SPDX-License-Identifier: CC-BY-4.0
SPDX-FileCopyrightText: 2026 Lucas Azevedo
-->
# API pública do SignPort: primeiros passos (sandbox)

Contrato canônico: [`packages/protocol/openapi/hub-public.v1.yaml`](../../packages/protocol/openapi/hub-public.v1.yaml). Este texto explica o uso; se houver divergência, vale o contrato. Tudo aqui é **sandbox**: nenhum resultado é assinatura ICP-Brasil válida e nada é cobrado.

## O que existe hoje

Todas as operações do contrato estão implementadas: confirmar a credencial, enviar documentos e versões, criar, consultar e cancelar solicitações de assinatura e gerar um novo link. Há também três leituras do resultado (`result`, `validation` e `signed-document`, escopo `artifacts:read`). **Ainda não é possível assinar de verdade neste ambiente**: a assinatura operacional está desligada e o adaptador do Engine para a finalização ainda não está ligado. Por isso nenhuma solicitação real chega a `signed` aqui; os exemplos abaixo mostram o formato que ela terá, e os testes usam resultados sintéticos de fixture.

## Conceitos

- **Aplicação**: o sistema que integra o SignPort (um ERP, um prontuário). Pertence a um espaço de trabalho, é sempre de sandbox e guarda credenciais e endereços de retorno (https exato, até 10).
- **Credencial**: o segredo que o seu **servidor** envia em `Authorization: Bearer`. Formato `sp_sandbox_<id>_<segredo>`. Uma aplicação tem no máximo **duas** credenciais usáveis.
- A API serve integração servidor a servidor: não há cookie, sessão nem CORS. Uma credencial nunca consente, inicia tentativa, obtém autorização local, alcança o motor de assinatura, lista certificados ou assina; isso é feito pelo signatário, no computador dele.

## Como ativar o acesso

1. Entre no Console com a conta do seu espaço de trabalho.
2. Em "Ativar acesso de desenvolvedor", confirme. Só o administrador do espaço pessoal pode; a ativação fica registrada na auditoria.

## Como gerar e guardar uma credencial

1. Crie uma aplicação (nome, descrição opcional, endereços de retorno).
2. Em "Credenciais", dê um nome, escolha as **permissões** estritamente necessárias e, se quiser, uma validade.
3. O segredo aparece **uma única vez**. O SignPort guarda apenas uma impressão digital (SHA-256) e não consegue mostrá-lo de novo. Copie e guarde em um cofre de segredos ou em variável de ambiente do servidor; nunca em código, repositório, chamado de suporte ou mensagem.

Permissões: `documents:read`, `documents:write`, `requests:read`, `requests:write`. `GET /api/v1/application` não exige nenhuma.

## Primeira chamada

O exemplo da página da aplicação lê o segredo em um prompt silencioso, sem deixá-lo no histórico do shell:

```sh
printf 'Cole a credencial e tecle Enter: '; read -rs SIGNPORT_API_TOKEN; echo
curl -sS --fail-with-body https://api.SEU-DOMINIO/api/v1/application -H @- <<<"Authorization: Bearer $SIGNPORT_API_TOKEN"
```

O cabeçalho vai pela entrada padrão do `curl` (`-H @-`): o segredo não aparece na lista de processos nem é exportado para processos filhos.

Resposta `200`: nome e identificador da aplicação, ambiente `sandbox`, o identificador público da credencial e as permissões dela. Nunca traz o segredo. A resposta é `Cache-Control: no-store`.

## Jornada completa

Pré-requisitos: acesso de desenvolvedor ativado, uma aplicação de sandbox e uma credencial com as quatro permissões. Os exemplos usam a função abaixo, que envia o cabeçalho com o segredo pela entrada padrão do `curl`:

```sh
API=https://api.SEU-DOMINIO/api/v1
printf 'Cole a credencial e tecle Enter: '; read -rs SIGNPORT_API_TOKEN; echo
signport() { curl -sS --fail-with-body -H @- "$@" <<<"Authorization: Bearer $SIGNPORT_API_TOKEN"; }
```

Confirme a credencial, envie o PDF (o corpo é o próprio arquivo, até 20 MiB; o nome vai codificado em `X-File-Name` e é um dado privado) e guarde `latest_version.id` da resposta:

```sh
signport "$API/application"
signport "$API/documents" -H 'Idempotency-Key: pedido-42-documento' \
  -H 'Content-Type: application/pdf' -H 'X-File-Name: exemplo.pdf' --data-binary @exemplo.pdf
```

Crie a solicitação para uma versão imutável. Uma versão nova do documento não muda uma solicitação já criada:

```sh
signport "$API/signing-requests" -H 'Idempotency-Key: pedido-42-assinatura' -H 'Content-Type: application/json' -d '{
  "document_version_id": "ID_DA_VERSAO",
  "signer_email": "assinante@example.test",
  "purpose_code": "document_signature",
  "policy": "icpbr-pades-rb",
  "external_reference": "pedido:42"
}'
```

A resposta `201` traz o `signing_url` para você entregar ao signatário. Consulte o estado, e, quando precisar, gere um novo link ou cancele:

```sh
signport "$API/signing-requests/ID_DA_SOLICITACAO"
signport -X POST "$API/signing-requests/ID_DA_SOLICITACAO/signing-url"
signport -X POST "$API/signing-requests/ID_DA_SOLICITACAO/cancel"
```

**Resposta perdida:** repita a criação com a mesma `Idempotency-Key` e o mesmo conteúdo para recuperar o `id` (`200`, sem link) e peça um novo link com `signing-url`.

Sem `return_url` registrado na aplicação, omita o campo; quando informado, precisa ser idêntico a um endereço registrado. O prazo (`expires_in_seconds`) vai de 3600 a 2592000; o padrão é 7 dias. Expirada ou cancelada, a solicitação não reabre.

## Resultado e documento assinado

Três leituras, todas `GET`, sem efeito colateral e com o escopo `artifacts:read` (a credencial precisa tê-lo; credenciais antigas não o ganham sozinhas):

```sh
signport "$API/signing-requests/ID_DA_SOLICITACAO/result"
signport "$API/signing-requests/ID_DA_SOLICITACAO/validation"
signport -o assinado.pdf "$API/signing-requests/ID_DA_SOLICITACAO/signed-document"
```

- `result` diz o `status`, a decisão da validação (`validation_decision`) e, **só quando `status` é `signed`**, os dados do arquivo (`signed_document`: tamanho, SHA-256, quando foi publicado).
- `validation` traz a decisão e o resultado de cada dimensão conferida (integridade, assinatura, certificado, cadeia, revogação, política). Não traz certificado, bytes da assinatura, caminhos nem dados pessoais. Antes de o Engine responder, `validation` é `null`.
- `signed-document` entrega o PDF (`application/pdf`, `attachment`, `nosniff`, sem cache). O Hub confere tamanho e SHA-256 do arquivo guardado antes de enviar o primeiro byte. Sem `signed`, a resposta é `409 CONFLICT`: uma assinatura inválida, não confirmada, cancelada ou expirada **nunca** vira PDF assinado. `503` significa que o Hub não pode servir agora (recuperação em andamento, arquivo em revisão); tente depois, nada se perdeu.
- O documento assinado é uma cópia derivada. A versão original continua intacta e baixável pelo documento.
- Consulte com espaçamento crescente (3 s até 30 s) enquanto o estado for `finalizing` ou `validating`; pare em qualquer estado final. Nenhuma dessas chamadas inicia ou repete uma assinatura.
- Solicitação de outra aplicação responde como uma que não existe (`404`).
- Tudo é sandbox: o resultado não é prova de validade jurídica, de conformidade ICP-Brasil nem de aprovação operacional.

## Estados

`awaiting_signer` (aguarda o signatário), `awaiting_certificate`, `preparing`, `awaiting_consent`, `awaiting_signature`, `finalizing` (assinatura recebida, documento sendo montado), `validating`, `signed`, `failed`, `validation_indeterminate` ("não confirmado": sem PDF assinado), `cancelled` e `expired`. `signed` só existe depois de uma validação válida e da publicação do arquivo. O cancelamento é repetível; uma solicitação encerrada de outra forma ou em assinatura responde `409 CONFLICT`.

Em um Hub de desenvolvimento, [`tools/dev/demo-api.sh`](../../tools/dev/demo-api.sh) percorre a jornada de criação com dados sintéticos, sem escrever credenciais ou links.

## Erros

Todo erro é JSON no formato canônico (`code`, `message`, `correlation_id`). Guarde o `correlation_id` ao pedir suporte.

- `401 UNAUTHENTICATED`: credencial ausente, malformada, desconhecida, errada, expirada ou revogada, ou aplicação desativada. A resposta é igual para todos esses casos e traz `WWW-Authenticate: Bearer`.
- `403 FORBIDDEN`: a credencial é válida, mas não tem a permissão da rota.
- `404 NOT_FOUND`: rota, host ou objeto inexistente ou de outra aplicação ou espaço (nunca se distingue). Documentos que uma pessoa enviou pelo App não são visíveis para aplicações.
- `413`, `422`: arquivo grande demais, corpo que não é PDF ou campo fora do contrato.
- `503 SERVICE_UNAVAILABLE`: instalação sem `SIGNPORT_DEPLOYMENT` válido, sem provedor de entitlement (Cloud) ou armazenamento indisponível.
- `429 RATE_LIMITED`: limite por credencial, por espaço ou por rede; espere `Retry-After` segundos.

## Expiração, rotação e revogação

- Uma credencial pode ter validade (de 1 a 365 dias; o Console oferece 30, 90, 180 e 365) ou não. Depois de expirar, passa a responder 401.
- **Rotação segura**: gere a segunda credencial (botão "Rotacionar", mesmas permissões), publique o novo segredo no seu servidor, confirme que o tráfego usa o novo e só então revogue a antiga. Durante a janela as duas valem. Com duas credenciais usáveis, revogue uma antes de criar outra.
- **Revogação** é imediata e definitiva. Se suspeitar de vazamento, revogue primeiro e gere outra depois.
- Desativar a aplicação revoga todas as credenciais e não pode ser desfeito.

## Idempotência

Toda operação que **cria** algo exige o cabeçalho `Idempotency-Key` (16 a 128 caracteres `A-Za-z0-9_-`, por exemplo um UUID aleatório), válido por 24 horas e restrito ao espaço, à aplicação e à operação.

- Primeira criação com sucesso: `201 Created`.
- Mesma chave e mesmo conteúdo: `200 OK` com `Idempotent-Replay: true`. Nunca cria outro recurso, executa de novo ou gera consumo duplicado. Uma repetição também é autenticada: credencial expirada, revogada ou sem permissão recebe 401 ou 403, nunca a resposta guardada.
- Mesma chave, conteúdo diferente: `409 IDEMPOTENCY_CONFLICT`. Operação original ainda em andamento: `409 CONFLICT`; tente de novo em instantes com a mesma chave.
- Em caso de tempo esgotado, **repita com a mesma chave**; não assuma que nada foi criado.

## Link de assinatura: divulgação única

- O `signing_url` aparece **só** na resposta `201` da criação da solicitação (e na resposta de um novo link). O convite é guardado apenas como SHA-256, então o SignPort não consegue reproduzi-lo; nenhum GET e nenhuma repetição o devolve. Trate-o como segredo: está no fragmento (`#t=`), que o navegador não envia a servidores.
- A repetição (`200`) devolve a identidade da solicitação e os campos fixados na criação, com `replayed: true`, **sem** `signing_url` e **sem** estado (`status`, `expires_at`, `cancelled_at`); consulte `GET /signing-requests/{id}` para o estado atual. Repetir nunca invalida um link que o signatário já recebeu.
- Se a resposta original se perdeu, recupere a identidade pela repetição e peça, explicitamente, `POST /signing-requests/{id}/signing-url`. Isso **encerra o link anterior** (se duas chamadas se cruzarem, vale o link de maior `issued_at`), só vale enquanto a solicitação aguarda o signatário, não cria solicitação nem tentativa e não conta como novo uso.
- Toda resposta com segredo ou `signing_url` é `Cache-Control: no-store`.
