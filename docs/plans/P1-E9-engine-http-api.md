# P1 E9 — API HTTP do Engine (plano executivo)

Status: autorizada em 08/12/2026 (E9.1–E9.4 numa rodada). Especializa a E9 de `docs/plans/P1-engine-cryptographic-core.md`. Fontes canônicas: ADR-0014, `packages/protocol/openapi/engine.v1.yaml`, os JSON Schemas P0 e `packages/protocol/errors/registry.json`. Base: `main` `add3e83`.

Etiquetas: **[R]** requisito já estabelecido (ADR, SPEC, P0, planos aprovados); **[D]** decisão interna nova desta etapa, registrada para revisão.

## 1. Arquitetura

`signport_engine/api/` é uma camada fina de adaptação sobre os serviços E2–E8 [R]. A camada HTTP não contém criptografia, CMS, ByteRange, persistência, normatividade nem recuperação.

| Módulo | Papel |
|---|---|
| `config.py` | `HttpSettings.from_env`: perfil, token, TLS, proxies confiáveis, storage, limites (fail closed) |
| `contract.py` | Validadores JSON Schema 2020-12 e registro de erros, lidos de `packages/protocol` por `$id`, sem rede |
| `errors.py` | `ApiError` e mensagens fixas por código |
| `storage.py` | Storage privado compartilhado (`ENGINE_STORAGE_DIR`): leitura limitada sem symlink nem traversal; exportação atômica do artefato |
| `runtime.py` | Serviços abertos uma vez no lifespan, concorrência limitada em threads, readiness, políticas e capacidades |
| `app.py` | Guard ASGI (correlação, transporte, logs, erro sanitizado), autenticação, corpo estrito, idempotência, as 12 rotas |
| `__main__.py` | Launcher uvicorn: TLS e mTLS opcional, proxies confiáveis explícitos, sem `Server`, sem access log |

## 2. Rotas (ADR-0014, exatamente 12) [R]

| Rota | Auth | Serviço | Sucesso | Idempotency-Key |
|---|---|---|---|---|
| `POST /v1/pdf/preparations` | sim | storage → `PreparationService.prepare` | 201 `Preparation` | sim |
| `GET /v1/pdf/preparations/{id}` | sim | `get` | 200 `Preparation` | — |
| `DELETE /v1/pdf/preparations/{id}` | sim | `cancel` (idempotente) | 200 `CancelPreparationResponse` | — |
| `POST /v1/pdf/preparations/{id}/complete` | sim | `complete` → exportação | 200 `CompletePreparationResponse` | sim |
| `POST /v1/pdf/validations` | sim | `validate_artifact` / storage → `validate_pdf` | 202 `ValidationAccepted` | sim |
| `GET /v1/pdf/validations/{id}` | sim | `ValidationService.get` | 200 `ValidationReport` | — |
| `POST /v1/certificates/inspect` | sim | `CertificateService.inspect` | 200 `CertificateInfo` | — |
| `POST /v1/certificates/validate` | sim | `CertificateService.validate` | 200 `CertificateValidation` | — |
| `GET /v1/policies` | sim | registro | 200 `PolicyList` | — |
| `GET /v1/capabilities` | sim | settings, registro | 200 `Capabilities` | — |
| `GET /health/live` | não (`security: []`) | — | 200 `Liveness` | — |
| `GET /health/ready` | não | readiness | 200/503 `Readiness` | — |

Comportamento fora das rotas:
- **[D]** Nenhum `/docs`, `/redoc` ou `/openapi.json`; o OpenAPI P0 é a descrição canônica.
- **[D]** Sem redirecionamento de barra final.
- **[D]** Rota ou método desconhecido responde 404 `NOT_FOUND`. O 405 também vira 404: o contrato não tem erro por método e o conjunto de rotas não é revelado.
- **[D]** Em `/v1` a autenticação vem antes do roteamento: sem token, a resposta é 401 mesmo para rota inexistente.
- Um teste compara as rotas efetivas com o OpenAPI.

## 3. Autenticação e fronteira de confiança

- **[R]** `Authorization: Bearer <ENGINE_SERVICE_TOKEN>` em todos os perfis. TLS nunca substitui o token. Não há token padrão nem segredo no código.
- **[D]** O token tem no mínimo 32 caracteres b64token. O cabeçalho deve ser único (ausente, duplicado, esquema diferente ou credencial com espaço dão 401).
- **[D]** A comparação é em tempo constante entre os SHA-256. O token nunca aparece em URL, erro ou log.
- **[R]** Os health probes não exigem autenticação.
- **[R]** Sem autorização por usuário ou tenant: o único chamador é o Hub, em rede privada. A autorização multitenant é do Hub (P1.5/P5).

## 4. TLS, EXC-01 e proxies

- **[R]** HTTP só nos perfis `development`/`test`.
- **[D]** `ENGINE_PROFILE` tem padrão `production`: a ausência de configuração não abre o modo inseguro.
- **[R]/[D]** Em produção, a inicialização é recusada:
  - sem token;
  - com `ENGINE_BASE_URL` `http://`;
  - sem TLS próprio (`ENGINE_TLS_CERT_FILE` + `ENGINE_TLS_KEY_FILE`) e sem `ENGINE_TRUSTED_PROXIES`.
- **[D]** Cada requisição de produção precisa chegar com `scheme == "https"`, como reportado pelo servidor ASGI. Caso contrário, 403 `FORBIDDEN`: o contrato não tem código para transporte, então o caso é tratado como "não permitido". Uma URL https na configuração nunca prova o transporte.
- **[D]** Exceção: `/health/live` e `/health/ready`, apenas nos caminhos exatos. Não carregam credencial nem dados e ficam na rede privada, onde orquestradores sondam por HTTP.
- **[D]** O uvicorn não tem timeout para cabeçalho ou corpo incompletos (slowloris). Em produção, um proxy com timeouts de cabeçalho e de corpo é requisito; o limite de conexões do uvicorn é só uma salvaguarda.
- **[D]** `X-Forwarded-Proto` e `X-Forwarded-For` só são aceitos dos IPs exatos de `ENGINE_TRUSTED_PROXIES`, nunca `*`. Sem proxies configurados, os cabeçalhos são ignorados.
- **[R]** mTLS é opcional (`ENGINE_TLS_CLIENT_CA_FILE`, certificado de cliente obrigatório) e se soma ao token.
- Responsabilidades:
  - Engine: recusar configuração e transporte inseguros;
  - servidor ASGI: TLS e confiança em proxies;
  - proxy: terminar TLS e sobrescrever, nunca repassar, os cabeçalhos do cliente.

## 5. Runtime e lifecycle

- **[R]** O lifespan abre `EngineRuntime` uma vez, com `open_engine`, trust bundle obrigatório, policy bundle, keyring, catálogo, checkpoint, migrações sob lock exclusivo, contratos P0 e storage.
- Qualquer falha impede a subida, sem atender requisições. Não há chave gerada silenciosamente, fallback em memória nem reset de catálogo ou checkpoint.
- **[R]** A aceitação da LPA continua sendo manutenção do operador (`accept_policy_lpa`), fora da API.

## 6. Requisições e respostas

- **[D]** Leitura com limite real de bytes (`ENGINE_HTTP_MAX_BODY_BYTES`, padrão 512 KiB): os corpos P0 não carregam PDF, só referências.
  - `Content-Length` acima do limite dá 413 antes de ler.
  - Um fluxo chunked é cortado no limite.
  - Tamanho declarado divergente do recebido dá 422.
  - `Content-Encoding` diferente de `identity` dá 422.
- **[D]** JSON estrito:
  - `Content-Type: application/json`;
  - UTF-8 estrito;
  - membros duplicados recusados, inclusive após escapes;
  - sem NaN/Infinity;
  - objeto na raiz.
- **[R]** Validação pelo schema P0, sem coerção e sem remover campos desconhecidos. Viola o schema, recebe 422 `VALIDATION_FAILED` com `details` (ponteiro JSON e palavra-chave, nunca o valor).
- **[R]** Toda resposta 2xx é validada contra o schema P0 antes de sair. Uma violação vira 500 `INTERNAL_ERROR`; nada fora do contrato é emitido.

## 7. Erros

- **[R]** `HttpError` P0. O status e o `retryable` vêm do registro canônico.
- **[D]** A mensagem é fixa por código; a mensagem interna nunca é repassada.
- **[D]** Mapeamento por tipo de exceção:

| Origem | Código |
|---|---|
| `EngineError(code)` | o próprio código |
| `StateIntegrityError` e qualquer exceção desconhecida | `INTERNAL_ERROR` |
| `OSError`, `ConfigurationError` em tempo de execução | `SERVICE_UNAVAILABLE` |

- Sem stack trace. O log de erro interno registra só o tipo da exceção.

## 8. X-Correlation-Id

- **[R]** Propagado em resposta, `HttpError` e logs.
- **[D]** Precisa ser um UUID canônico P0 e único. Valor inválido ou duplicado dá 422, sem eco do valor.
- **[D]** Ausente, o Engine gera um UUIDv4.
- **[D]** Fica isolado por requisição (`contextvars`) e nunca é credencial.

## 9. Idempotency-Key

- **[R]** Aceito nos três POSTs mutáveis. A mesma chave com corpo diferente dá 409 `IDEMPOTENCY_CONFLICT`.
- **[D]** Persistência em `idempotency_keys` (migração v4, aditiva, uma transação, linha com MAC, catálogo formato 4 inalterado). Um Engine anterior recusa o schema novo. O par `(escopo, SHA-256 da chave)` fica vinculado ao SHA-256 do pedido canônico e ao recurso.
- Escopos: `create-preparation`, `complete:<preparation_id>` e `create-validation`.
- Comportamento:
  - **Repetição idêntica**: devolve o recurso existente (mesmo status, estado atual).
  - **Concorrência**: as duas requisições executam; a primeira vinculação vence. A preparação perdedora é cancelada; a validação perdedora é só um relatório a mais.
  - **Reinício do processo**: o vínculo persiste.
  - **Expiração**: `ENGINE_IDEMPOTENCY_RETENTION_SECONDS`, padrão 24 h, removida pelo `cleanup`.
  - **Rotação de chaves**: as linhas entram no uso de chaves e no `rewrap`.
- **[R]** A finalização continua idempotente pela própria E4 em `(preparação, tentativa, assinatura)`. A chave só acrescenta a detecção de divergência. Uma resposta perdida após a conclusão é reconciliada pela repetição.

## 10. Storage

- **[R]** `storage_ref` e `artifact_ref` são chaves autorizadas, nunca URL ou caminho (ADR-0014). O original vem do storage privado gravado pelo Hub.
- **[D]** Raiz em `ENGINE_STORAGE_DIR`, diferente do diretório de dados. Cada componente é aberto relativo ao anterior com `O_NOFOLLOW`. A leitura é limitada a `max_pdf_bytes`.
- Respostas:
  - ref inexistente, symlink, diretório ou especial: 422 `STORAGE_REF_INVALID`;
  - tamanho acima do limite: 413;
  - falha de E/S: 503.
- **[D]** Entrega ao Hub (plano E3–E6 §2: "a entrega ao Hub (E9) decifra em memória"), sem rota nova:
  - a finalização exporta o PDF assinado, decifrado em memória, para o storage compartilhado exatamente em `artifact_ref` (`artifacts/<preparation_id>/<sha256>.bin`);
  - a escrita é atômica por `link` de temporário, idempotente para os mesmos bytes e erro de integridade para bytes diferentes; nunca sobrescreve;
  - a cópia cifrada do Engine continua sendo a autoritativa: `POST /v1/pdf/validations` com referência de artefato do Engine valida essa cópia;
  - outras referências leem o storage compartilhado e conferem `expected_sha256`.
- **[R]** Nenhuma busca por URL: nenhuma superfície SSRF além da E5c.

## 11. Decision window (pendência E7B-REV-07)

- **[D]** `authorize_publication(decision_window=...)` passa a ser keyword obrigatória, sem padrão, no protocolo e na implementação.
- Estrutura inválida (ausente, `None`, sem dois elementos, sem datetimes, naive) é recusada antes de qualquer leitura.
- Janela vazia ou invertida é recusa temporal (`DecisionWindowElapsed`): o horizonte pode coincidir com o instante da decisão.
- O único chamador de produção (`service._complete`) já passava `(decided_at, horizon)`. Os helpers de teste passam janelas explícitas.

## 12. Limites e concorrência

- **[D]** Toda operação do Engine roda numa thread de trabalho com loop próprio. No máximo `ENGINE_HTTP_MAX_CONCURRENCY` (padrão 4) rodam ao mesmo tempo; quem espera mais de `ENGINE_HTTP_QUEUE_TIMEOUT_MS` (padrão 2 s) recebe 503. Não há fila ilimitada.
- **[D]** A desconexão do cliente não abandona a operação: ela termina e persiste, e a repetição idempotente reconcilia.
- **[D]** Limite de páginas `MAX_PDF_PAGES = 1000`, pelo `/Pages /Count` declarado, aplicado no leitor estrutural comum à preparação e à validação e anunciado em Capabilities. Os limites E6 (revisões, assinaturas, campos, profundidade) continuam.
- **[R]** O timeout do `asyncio` não limita CPU. Limite efetivo de CPU e memória, deadline do processamento completo e isolamento de PDFs não confiáveis são obrigatórios na E10 (plano P1-E5-E6 §19), em relação com a P8.

## 13. Policies, Capabilities e health

- **Policies:**
  - entradas de geração habilitadas do registro com `PolicyId` P0 (hoje só `icpbr-pades-rb`, AD-RB 1.3);
  - `policy_oid` e `requires_timestamp: false`;
  - `validation_status: iti_validated_samples` só para a entrada exata (id interno + hash do arquivo da PA) aprovada na E8; qualquer outra entrada é `experimental`;
  - lista a capacidade implementada, não a disponibilidade do contexto normativo naquele instante: uma LPA ausente ou expirada recusa a preparação (`UNSUPPORTED_POLICY` ou 503) sem alterar a lista;
  - nunca homologação.
- **Capabilities:** versão SemVer do pacote, `v1`, SHA-256, `RSA_PKCS1_V1_5`, as políticas acima e os limites reais. Não anuncia TSA, AD-RT/RC/RA, Bird ID, PKCS#11, Desktop nem Keychain (este é evidência experimental da E8).
- **Readiness** **[D]** (o contrato tem três checks):

| Check | O que verifica |
|---|---|
| `storage` | raiz compartilhada acessível (r/w) |
| `trust_bundle` | bundle fixado ainda íntegro em disco e igual ao servido |
| `state_store` | catálogo de chaves autenticado legível |

  - Qualquer falha dá 503 `not_ready`.
  - O contexto normativo não entra no readiness: validação e certificados não dependem dele, e a geração o recusa por operação.
  - Sem paths nem erros na resposta.
- **Liveness:** sempre 200 `ok`, sem verificação pesada.

## 14. Logs

- **[D]** Uma linha JSON por requisição em stderr: timestamp, correlation id, método, rota normalizada (template), status, duração e código de erro.
- Nunca: corpo, PDF, cabeçalhos, token, CPF/CNPJ, certificado, assinatura, digests, chaves, URLs de revogação ou exceções com entrada.
- Sem dependência de observabilidade.

## 15. Dependências [D]

Adicionadas com versão exata, todas sob o `exclude-newer` de 2026-11-26 e sem alterar nenhuma versão existente do lock:
- **runtime:** `fastapi==0.165.0` (MIT), `uvicorn==0.54.0` (BSD-3);
- **runtime, antes só dev:** `jsonschema==4.26.0` e `referencing==0.37.0` (MIT), agora usadas para validar o P0;
- **transitivas:** `starlette` 1.10.0 (BSD-3), `pydantic` 2.14.4 e `pydantic-core` (MIT), `anyio` (MIT), `click` (BSD-3), `h11` (MIT), `annotated-doc`, `annotated-types` e `typing-inspection` (MIT), `opentelemetry-api` 1.45.2 (Apache-2.0).

O `opentelemetry-api` é dependência obrigatória do FastAPI 0.165: só API, sem SDK nem exportador; o Engine não configura telemetria. Nenhuma dependência de teste nova: o cliente ASGI dos testes é próprio (`tests/support/asgi.py`).

## 16. Testes e mutações

- **Contrato:** rotas efetivas iguais às do OpenAPI; fixtures P0 positivas aceitas e negativas com 422; respostas validadas contra os schemas; códigos de erro iguais ao registro.
- **Integração HTTP com PKI sintética:**
  - preparar → consultar → assinar fora → finalizar (exportação) → validar → relatório;
  - certificados, políticas, capacidades e health;
  - assinatura incremental;
  - reinício;
  - revogação online pelo laboratório E5c.
- **Negativos e segurança:**
  - autenticação, perfis e proxy;
  - corpo (limites, chunked, `Content-Length`), JSON (duplicados, coerção, NaN);
  - Base64, path traversal e symlink;
  - divergências de documento, certificado, digest e assinatura;
  - idempotência (divergente, concorrente, reinício);
  - expiração, cancelamento, decision window e readiness degradado;
  - logs e erros sem segredos.
- **Mutações:** bateria `e9` em worktree isolado. Cobre autenticação, transporte, limites, schema, idempotência, decision window, erros, storage, decisão e capacidades. Reexecutar também os controles REV-07 afetados.

## 17. Critérios de aceite

As 12 rotas, sem extras:
- [x] fixtures P0 negativas → 422;
- [x] sem token → 401;
- [x] produção com http ou sem token recusa subir.

Funcionamento:
- [x] fluxo completo pelo HTTP;
- [x] `decision_window` estruturalmente obrigatório;
- [x] mutações E9 detectadas (37/40, 3 equivalentes analisadas).

Fechamento:
- [x] gate completo uma vez (Engine 1723, zero skips, OpenSSL e legacy obrigatórios; Protocol 279);
- [x] nota `docs/architecture/notes/P1-E9-engine-http-api.md`;
- [ ] Draft PR com seis checks.
