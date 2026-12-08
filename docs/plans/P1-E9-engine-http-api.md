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
- **[R]** E9-REV-02: sem exceção. Em produção, HTTPS vale para TODAS as rotas, health inclusive: `security: []` significa sem autenticação, não sem TLS (EXC-01). Os probes usam HTTPS. Qualquer alternativa (probe local de processo, listener separado) fica para a P8 ou para uma ADR própria.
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

- **[R]** Aceito nos três POSTs mutáveis. A mesma chave com corpo diferente dá 409 `IDEMPOTENCY_CONFLICT`. A repetição devolve o mesmo status e o recurso no estado atual.
- **[D]** E9-REV-03: reserva persistente ANTES de qualquer efeito, na tabela `idempotency_keys` da migração v4.
  - A linha tem MAC. O catálogo continua no formato 4. Um Engine anterior recusa o schema.
  - O par `(escopo, SHA-256 da chave)` fica vinculado ao SHA-256 do pedido canônico e a um id de recurso escolhido antes do efeito: UUIDv7 da preparação ou da validação, ou a própria preparação no caso da finalização.
  - A linha tem estado (`reserved` ou `bound`) e uma lease (`ENGINE_IDEMPOTENCY_LEASE_SECONDS`, padrão 300 s).
  - Cada passo é uma transação curta sob `engine.operation()`: lock de manutenção compartilhado e frescor do keyring. Nenhuma transação atravessa criptografia, rede ou parsing.
- **Pedido divergente**: 409 antes de qualquer efeito.
- **Primeiro uso concorrente**: uma reserva vence. A outra requisição nunca executa o efeito; recebe 409 se o corpo difere, ou 503 enquanto a lease vive se o corpo é igual.
- **Repetição após queda ou resposta perdida**: reconcilia o MESMO id.
  - Se o recurso existe, faz replay e marca `bound`.
  - Se não existe e a lease expirou, toma a reserva por CAS e executa de novo com o mesmo id. O repositório recusa um segundo recurso com esse id (`CONFLICT`, reconciliado), então nada se duplica.
- **Efeito que falha sem produzir recurso**: só o reservante ORIGINAL libera a reserva, para que a repetição execute de novo. E9-R2-02: depois de uma tomada (ou numa repetição concorrente da finalização), a falha MANTÉM a reserva, porque um dono anterior ainda pode produzir o recurso com o id reservado; a lease expira e a próxima repetição reconcilia o mesmo id.
- **Retenção (E9-R2-02)**: `ENGINE_IDEMPOTENCY_RETENTION_SECONDS` (padrão 24 h, mínimo 1 h) vale só para vínculos CONCLUÍDOS (`bound`), contada da criação.
  - Um vínculo concluído além da retenção é ignorado na leitura e retirado pelo `cleanup`; a mesma chave vira uma operação nova. Não há idempotência indefinida.
  - Uma reserva não resolvida (`reserved`) nunca é substituída nem apagada por idade. Com o mesmo pedido, a repetição reconcilia o mesmo id (replay se o recurso existe; 503 com a lease viva; tomada por CAS depois dela). Com pedido divergente, 409 antes de qualquer efeito.
  - Ela deixa de existir quando é reconciliada (vira `bound` e segue a retenção, contada da criação) ou liberada pelo reservante original.
  - Crescimento: só uma queda ou uma operação travada deixa reservas sem resolução (uma linha pequena por chave). Elas ficam até uma repetição com a mesma chave. A disponibilidade não muda: a chave fica presa só para pedidos diferentes, como já acontece dentro da retenção.
  - As linhas, nos dois estados, entram no uso de chaves e no `rewrap`, que preserva estado, lease e id.
- **Finalização**: idempotente pela própria E4 (`concurrent_safe`). A chave só acrescenta a detecção de divergência antes do efeito.
- **Schema v4**: o rascunho da primeira rodada (PR #43, nunca em `main`, sem `state` e `lease_until`) é recusado explicitamente na abertura; nunca é reinterpretado.
- **Mesmo id em uso** (dono anterior ainda rodando, ou órfão de uma queda entre o blob preparado e o registro): a repetição recebe 503 e a reserva é MANTIDA. Ela nunca inicia um segundo recurso. O mesmo id volta a ser produzível quando a limpeza de órfãos da E4 (`ENGINE_ORPHAN_GRACE_SECONDS`) remove o órfão.
- **Liberação**: só pelo dono exato (registro idêntico, lease incluída). Um dono antigo após a tomada nunca libera a reserva de outro.
- **Limites remanescentes**:
  - uma operação que dure mais que a lease pode ser tomada por uma repetição, mas o id único impede a duplicação (a segunda execução falha fechada);
  - uma linha apagada por quem tem acesso ao disco só faz a próxima repetição virar uma nova operação.

## 10. Storage

- **[R]** `storage_ref` e `artifact_ref` são chaves autorizadas, nunca URL ou caminho (ADR-0014). O original vem do storage privado gravado pelo Hub.
- **[D]** Raiz em `ENGINE_STORAGE_DIR`, disjunta do diretório de dados. Cada componente é aberto com `O_NOFOLLOW`. A leitura é limitada a `max_pdf_bytes`.
- Respostas:
  - ref inválida ou especial: 422 `STORAGE_REF_INVALID`;
  - tamanho acima do limite: 413;
  - permissão ou E/S: 503.
- **[D]** Entrega ao Hub (aprovada em princípio na E9-REV-01): a finalização exporta o PDF assinado, decifrado em memória, para o storage compartilhado exatamente em `artifact_ref`. Não há rota nova nem mudança no P0. A cópia cifrada do Engine continua autoritativa: a validação de artefatos do Engine lê essa cópia.
- **[D]** E9-REV-01, segurança contra queda:
  - o texto claro temporário fica em `.engine-staging/` (0700, do Engine; refs não podem começar com `.`), com nome `<host>.<pid>.<aleatório>.tmp`;
  - o temporário recebe fsync e `link` para o nome final; o diretório final recebe fsync;
  - E9-R2-01: cada diretório do caminho recebe fsync no pai a cada exportação, quem quer que o tenha criado (um exportador concorrente pode ainda não ter feito o fsync do seu `mkdir`). O replay idempotente (destino idêntico já presente) faz fsync do diretório final antes de confirmar a entrega, cobrindo uma queda entre o `link` e esse fsync. A remoção do temporário recebe fsync no staging;
  - E9-R2-01: a criação do temporário e a tomada do seu lock acontecem sob `flock(LOCK_SH)` no diretório de staging, que a recuperação toma em `LOCK_EX` durante a varredura. A recuperação nunca vê um arquivo criado e ainda sem lock; exportadores não se bloqueiam entre si, e o lock do diretório não cobre a escrita do PDF. Qualquer falha de lock falha fechada: 503 na exportação, recuperação pulada e registrada;
  - cada exportação mantém `flock(LOCK_EX)` no seu temporário até removê-lo. O kernel libera o lock quando o processo morre. `recover_staging`, na inicialização, remove exatamente os temporários cujo lock consegue tomar e nunca o de uma exportação viva; host, pid e identidade do contêiner não decidem (reinício como PID 1, reuso de PID, pod reagendado);
  - exige `flock` funcional, ou seja, sistema de arquivos local como o diretório de dados. Onde o lock falha, o arquivo é mantido e a falha registrada;
  - a posse do namespace é verificada em cada componente de `artifacts/` durante um único percurso;
  - `unlink` não é apagamento seguro.
- **[D]** E9-REV-01, namespace `artifacts/`:
  - pertence ao usuário do Engine e não pode ser gravável por grupo ou outros; caso contrário, 503;
  - os diretórios criados pelo Engine têm modo 0750 e o Hub só lê;
  - Engine e Hub devem rodar com usuários distintos;
  - um destino diferente, modificado ou plantado, é erro de integridade (500) e nunca é sobrescrito.
- **Ciclo de vida**:
  - concluído mas não exportado: a repetição da finalização (idempotente) exporta;
  - exportado mas com resposta perdida: a repetição faz um no-op e devolve o mesmo resultado;
  - as cópias entregues são geridas pelo Hub (o Engine não as apaga); a cópia cifrada segue `ENGINE_ARTIFACT_RETENTION_SECONDS`.
- **[R]** Nenhuma busca por URL.

## 11. Decision window (pendência E7B-REV-07)

- **[D]** `authorize_publication(decision_window=...)` passa a ser keyword obrigatória, sem padrão, no protocolo e na implementação.
- Estrutura inválida (ausente, `None`, sem dois elementos, sem datetimes, naive) é recusada antes de qualquer leitura.
- Janela vazia ou invertida é recusa temporal (`DecisionWindowElapsed`): o horizonte pode coincidir com o instante da decisão.
- O único chamador de produção (`service._complete`) já passava `(decided_at, horizon)`. Os helpers de teste passam janelas explícitas.

## 12. Limites e concorrência

- **[D]** E9-REV-04: as operações rodam num pool próprio do runtime, com `ENGINE_HTTP_MAX_CONCURRENCY` threads (padrão 4).
  - Esperam por vaga no máximo `ENGINE_HTTP_MAX_QUEUE` requisições (padrão 16), cada uma por até `ENGINE_HTTP_QUEUE_TIMEOUT_MS`. Além disso, 503 imediato. Não há fila ilimitada.
  - A vaga só é liberada quando o worker TERMINA. Qualquer cancelamento da requisição (desconexão, escopo AnyIO, `Task.cancel` nativo, desligamento) é absorvido enquanto o worker roda e reemitido depois. A operação termina e persiste, preservando as garantias de recuperação da E4. Não há tarefa solta.
  - A espera da vaga usa `anyio.CancelScope(shield=True)` com `asyncio.wait` (sem repetição ativa sob cancelamento AnyIO). Um `Task.cancel` nativo é registrado e sempre reemitido.
  - E9-R2-03, semântica exata do desligamento:
    - o uvicorn tem `timeout_graceful_shutdown=60`, que limita só a espera pelas requisições e conexões HTTP abertas;
    - esse timeout não interrompe threads Python. O fim do lifespan (`Runtime.close`, `shutdown(wait=True)`) e a saída do interpretador continuam esperando os workers em curso, sem prazo;
    - nenhuma vaga é liberada e nenhuma thread é abandonada no desligamento;
    - um prazo rígido de término exige supervisão externa com escalonamento (por exemplo SIGKILL depois do período de graça do orquestrador);
    - o término forçado conta com as garantias persistentes já existentes: leases da E4, reservas de idempotência e recuperação do staging;
    - prazos efetivos da operação inteira e isolamento em processo são obrigatórios na E10.
  - O uvicorn limita as conexões (`max(128, 16 × concorrência)`). Em produção, um proxy com timeouts de cabeçalho e de corpo é requisito.
- **[D]** E9-REV-05, páginas:
  - o `/Pages /Count` declarado não é confiável;
  - a árvore é percorrida com limites rígidos (`MAX_PAGE_TREE_NODES = 2 × 1000 + 64`, profundidade 64, ciclo ou subárvore compartilhada é malformação) e o percurso para assim que as folhas passam de `MAX_PDF_PAGES`;
  - contagem declarada diferente da real é malformação;
  - JSON, Base64 e validação de schema rodam fora das vagas, mas limitados pelo corpo (512 KiB);
  - números não finitos por overflow (`1e999`), surrogates solitários e `Content-Encoding` duplicado dão 422.
- **[R]** O timeout do `asyncio` não limita CPU. Limite efetivo de CPU e memória, deadline e isolamento de documentos patológicos continuam obrigatórios na E10.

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

  - E9-REV-06: `trust_bundle` cobre todos os artefatos de confiança fixados que o processo serve: o trust bundle e, quando provisionado (sempre em produção), o policy bundle (PA/LPA). Eles são recarregados e comparados por digest.
  - `state_store` verifica o catálogo autenticado, que inclui o checkpoint normativo, além da geração e da chave ativa.
  - Qualquer falha dá 503 `not_ready`.
  - A LPA aceita ausente ou expirada NÃO entra no readiness: validação, certificados e consultas continuam disponíveis; só a geração é recusada, por operação. O P0 não tem campo para isso, e o schema não é alterado.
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
- [x] mutações E9 detectadas (primeira rodada 37/40; após a revisão externa 76/80, com 4 equivalentes argumentados).

Fechamento:
- [x] gate completo uma vez (após a revisão externa: Engine 1768, zero skips, OpenSSL e legacy obrigatórios; Protocol 279);
- [x] nota `docs/architecture/notes/P1-E9-engine-http-api.md`;
- [ ] Draft PR com seis checks.
