# P1 E9 — API HTTP do Engine (nota de arquitetura)

Plano: `docs/plans/P1-E9-engine-http-api.md`. Decisões **[D]** e requisitos **[R]** estão detalhados no plano; esta nota registra o que foi implementado, as evidências e as limitações.

## 1. O que mudou

- **`signport_engine/api/`** — camada FastAPI fina sobre os serviços E2–E8. Contém:
  - `config` e `contract` (P0 lido de `packages/protocol`, sem rede);
  - `errors`, `storage`, `runtime`, `app` e o launcher `__main__` (uvicorn).
- **Persistência, migração v4** — tabela `idempotency_keys`, aditiva, com MAC por linha:
  - o catálogo continua no formato 4;
  - um Engine anterior recusa o schema;
  - as linhas entram no uso de chaves, no `rewrap` e no `cleanup` (retenção `ENGINE_IDEMPOTENCY_RETENTION_SECONDS`).
- **`authorize_publication(decision_window=...)`** — virou keyword obrigatória:
  - estrutura inválida dá `TypeError`/`ValueError` antes de qualquer leitura;
  - janela vazia ou invertida é recusa temporal (`DecisionWindowElapsed`), porque o horizonte pode coincidir com o instante da decisão.
- **Leitor estrutural** — `MAX_PDF_PAGES = 1000`, verificado pelo `/Pages /Count` declarado em preparação e validação e anunciado em Capabilities.
- **Dependências** — FastAPI e uvicorn em runtime; jsonschema e referencing passaram de dev para runtime. Detalhes no plano, §15.

## 2. Matriz das rotas

Ver o plano, §2. Um teste de contrato compara as rotas efetivas com o OpenAPI P0. `/docs`, `/redoc` e `/openapi.json` não existem. Rota ou método desconhecido dá 404 `NOT_FOUND`, com autenticação antes do roteamento em `/v1`.

## 3. Fronteira de confiança e transporte

- **Chamador e credencial:** um único chamador, o Hub, numa rede privada. Bearer `ENGINE_SERVICE_TOKEN` em todos os perfis, comparado em tempo constante entre os SHA-256.
- **Perfil:** `production` por padrão.
  - Exige transporte HTTPS reportado pelo servidor ASGI. Ele vem do TLS do uvicorn (mTLS opcional) ou do `X-Forwarded-Proto` vindo de um IP listado em `ENGINE_TRUSTED_PROXIES`. Fora disso, a resposta é 403 `FORBIDDEN`.
  - Recusa subir sem token, com `ENGINE_BASE_URL` http ou sem TLS próprio e sem proxy confiável.
- **Responsabilidades:**

| Componente | Responsabilidade |
|---|---|
| Engine | Recusar configuração e transporte inseguros |
| uvicorn | TLS e confiança em proxy |
| Proxy | Terminar TLS e sobrescrever os cabeçalhos encaminhados |

## 4. Entrega do artefato e storage

- **Entrega:** sem rota nova (contrato P0 inalterado). A finalização exporta o PDF assinado, decifrado em memória, para o storage privado compartilhado (`ENGINE_STORAGE_DIR`) em `artifact_ref`.
  - A escrita é atômica, nunca sobrescreve e é idempotente para os mesmos bytes.
  - A cópia cifrada do Engine segue autoritativa para validação.
- **Leitura de `storage_ref`:** sem symlink nem traversal (`O_NOFOLLOW` por componente) e limitada a `max_pdf_bytes`.

## 5. Idempotência

- **Vínculo:** a chave fica ligada ao escopo e ao pedido canônico, de forma persistente e autenticada.
- **Repetição:**
  - com o mesmo pedido, devolve o recurso existente;
  - com pedido divergente, dá 409 `IDEMPOTENCY_CONFLICT` antes de qualquer efeito.
- **Concorrência:** a primeira vinculação vence; uma preparação perdedora é cancelada.
- **Finalização:** continua idempotente pela própria E4, e a resposta perdida é reconciliada pela repetição.

## 6. Concorrência e limites

- **Execução:** as operações rodam em threads de trabalho, cada uma com seu loop. No máximo `ENGINE_HTTP_MAX_CONCURRENCY` ao mesmo tempo; quem espera além de `ENGINE_HTTP_QUEUE_TIMEOUT_MS` recebe 503. A desconexão do cliente não abandona a operação.
- **Locks:** o `MaintenanceLock` abre um descritor por aquisição, então o `flock` funciona entre threads, e a manutenção exclusiva (outro processo) continua excluindo as operações.
- **Corpo:** limite real de bytes, inclusive em chunked, e JSON estrito.
- **O que não é limite:** o timeout do `asyncio` não limita CPU. Os limites efetivos de CPU e memória e o isolamento ficam para a E10 (§9).

## 7. Testes, mutações, revisão e desempenho

- **Testes HTTP (`tests/http/`, 182 testes, cerca de 12 s).** Cliente ASGI próprio, sem dependência nova.

| Arquivo | O que cobre |
|---|---|
| `test_http_flow` | Fluxo completo |
| `test_http_contract` | Rotas iguais ao OpenAPI; fixtures P0 (negativas → 422); `HttpError` e respostas contra os schemas |
| `test_http_security` | Autenticação, perfis, transporte e proxy, corpo, JSON estrito, storage, erros de domínio, correlação, ausência de texto interno |
| `test_http_idempotency` | Replay, conflito antes de efeito, corridas, resposta perdida, reinício, linha adulterada |
| `test_http_runtime` | Incremental pelo HTTP; decisão `valid` com revogação online do laboratório E5c; readiness degradado; falhas de subida; políticas e capacidades; limite de páginas; limite de concorrência |
| `test_http_hardening` | Regressões da revisão de segurança |

- **Regressões fora do HTTP.**
  - `decision_window` obrigatório e janela vazia (`test_e7b2_rollback_publication`).
  - Migração v4 nos testes de migração.
  - Guarda de imports de rede: só o launcher importa `ssl`, para o TLS de entrada.
- **Mutações (worktrees isolados, imports conferidos, `src` restaurado).**

| Bateria | Resultado | Observação |
|---|---|---|
| E9 (`mutate_e9.py`) | 37/40 detectadas | 3 equivalentes: H15b (o trust store já é fixado por hash e falha ao carregar), H33 e H34 (NaN/Infinity e raiz não objeto também são recusados pelo schema) |
| E7B-REV-07 | 5/5 | T01 reancorada, T02, T03, T04 e T13 nova (janela opcional de novo) |

- **Revisão independente (security-reviewer).** Sem achado crítico ou alto. Cinco médios e cinco baixos, todos tratados com regressão:
  - `pattern` com semântica ECMA (`$` → `\Z`);
  - idempotência sob `engine.operation()`;
  - readiness com cache, guarda própria e frescor do keyring;
  - políticas só com bundle provisionado, e produção exige o bundle;
  - limite de conexões e requisito de proxy documentado;
  - temporário da exportação sempre removido;
  - alvo da exportação endurecido (FIFO, tamanho);
  - storage e dados disjuntos, mapeamento de errno;
  - `ClientDisconnect` silencioso;
  - retenção aplicada na leitura;
  - logs de terceiros em WARNING.
- **Desempenho.** Ver §7.1 (gate).

### 7.1 Gate (uma vez, árvore estabilizada, 08/12/2026)

- **Engine:** 1723 passed, 0 skipped, em 4 min 03 s (baseline 1534; +189). Rodou com `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`, `UV_PYTHON_PREFERENCE=only-managed` e `--durations=25`. `ruff check`, `ruff format --check` e `pyright` (strict) sem erros. Os testes mais lentos continuam sendo os multiprocesso da E4 (cerca de 6,5 s); o HTTP mais lento é o fluxo com revogação online (cerca de 1,3 s).
- **Protocol:** 279 passed, OpenAPI lint válido, contratos inalterados.
- **Bateria E9:** cerca de 6,5 min, dos quais H24 (limite de concorrência) leva cerca de 70 s.

## 8. Limitações

- **Limites estruturais:** em PDF que excede um limite estrutural (páginas, revisões), a preparação responde 422 `DOCUMENT_INVALID` e a validação 413 `PAYLOAD_TOO_LARGE`. É o mapeamento herdado da E6 (`validation/signatures.py:analyse_pdf`), não alterado na E9; a harmonização é candidata à E10.
- **Contagem de páginas:** o limite usa o `/Pages /Count` declarado. Uma contagem mentirosa não é limite rígido; o limite efetivo de recursos é da E10.
- **Health probes:** isentos da exigência de HTTPS, só nos caminhos exatos. Um proxy com timeouts de cabeçalho e de corpo é requisito de produção, porque o uvicorn não protege contra slowloris.
- **Método desconhecido:** um 405 é respondido como 404 por decisão (o contrato não tem erro por método).

- O readiness não inclui o contexto normativo. O contrato prevê só storage, trust_bundle e state_store; a geração recusa por operação quando a LPA não está aceita.
- A validação pela API é sempre no instante atual. Não há canal de evidências de revogação no P0: sem `ENGINE_REVOCATION_FETCH=on`, a revogação fica `indeterminate` (conservador).
- `/v1/policies` lista a capacidade implementada, não a disponibilidade normativa daquele instante.
- Uma linha de idempotência apagada do SQLite por quem tem acesso ao disco só faz um pedido repetido virar uma operação nova (as linhas existentes são autenticadas).
- A aceitação da LPA continua sendo manutenção do operador, fora da API.

## 9. Pendências obrigatórias da E10

- Limites efetivos de CPU e memória e deadline do processamento completo.
- Isolamento de PDFs não confiáveis em processo de trabalho (plano P1-E5-E6 §19, relação com P8).
- EKU genérico obrigatório antes da v0.1.0.
- Fuzz e Hypothesis no parser e no estado.
- Medição P95.
- Demais itens da E10 no ROADMAP.
