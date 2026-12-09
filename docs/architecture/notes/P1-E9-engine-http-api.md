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
- **Contagem de páginas:** a árvore de páginas é percorrida com limites rígidos (E9-REV-05). O custo total de um documento patológico continua sendo limitado apenas pela E10.
- **Health probes:** em produção exigem HTTPS como todas as rotas (E9-REV-02). Um proxy com timeouts de cabeçalho e de corpo é requisito de produção, porque o uvicorn não protege contra slowloris.
- **Método desconhecido:** um 405 é respondido como 404 por decisão (o contrato não tem erro por método).

- O readiness não inclui o contexto normativo. O contrato prevê só storage, trust_bundle e state_store; a geração recusa por operação quando a LPA não está aceita.
- A validação pela API é sempre no instante atual. Não há canal de evidências de revogação no P0: sem `ENGINE_REVOCATION_FETCH=on`, a revogação fica `indeterminate` (conservador).
- `/v1/policies` lista a capacidade implementada, não a disponibilidade normativa daquele instante.
- Uma linha de idempotência apagada do SQLite por quem tem acesso ao disco só faz um pedido repetido virar uma operação nova (as linhas existentes são autenticadas).
- A retenção de idempotência vale só para vínculos concluídos; reservas não resolvidas ficam até serem reconciliadas (E9-R2-02, §11).
- O desligamento não tem prazo rígido dentro do processo: um worker travado só é encerrado pela supervisão externa (E9-R2-03, §11).
- A aceitação da LPA continua sendo manutenção do operador, fora da API.

## 9. Pendências obrigatórias da E10

- Limites efetivos de CPU e memória e deadline do processamento completo.
- Isolamento de PDFs não confiáveis em processo de trabalho (plano P1-E5-E6 §19, relação com P8).
- EKU genérico obrigatório antes da v0.1.0.
- Fuzz e Hypothesis no parser e no estado.
- Medição P95.
- Demais itens da E10 no ROADMAP.

## 10. Revisão externa (E9-REV-01..06) — rodada consolidada

Head revisado: `961a04f`. Todas as correções vêm com regressão em `tests/http/test_http_review.py` (44 testes) e nos testes ajustados; nenhuma mudança de contrato P0.

| Item | Veredito | Causa raiz | Correção |
|---|---|---|---|
| REV-01 Exportação compartilhada | Confirmado | Temporário em texto claro no diretório final, removido só em `finally` (não sobrevive a SIGKILL); namespace sem verificação de posse | Staging privado `.engine-staging/` (0700) com `flock(LOCK_EX)` mantido durante toda a exportação; recuperação na inicialização remove só arquivos cujo lock consegue tomar (independe de host, PID e reinício). Posse e permissões verificadas em cada componente de `artifacts/` (dono = euid do Engine, sem escrita de grupo ou outros). Diretórios novos recebem fsync. Destino divergente nunca é sobrescrito |
| REV-02 Exceção HTTPS dos probes | Confirmado | Exceção indevida: `security: []` é ausência de autenticação, não de TLS | Removida. Em produção todas as rotas exigem HTTPS, health inclusive |
| REV-03 Idempotência persistente | Confirmado | Vínculo gravado depois do efeito; compensação após o efeito | Reserva antes do efeito, com id de recurso escolhido antes (UUIDv7) e lease. Conflito detectado antes de qualquer efeito; repetição reconcilia o mesmo id; tomada da reserva por CAS após a lease; ids únicos impedem duplicação; liberação só pelo dono exato; id em uso (inclusive órfão de queda) dá 503 e mantém a reserva |
| REV-04 Cancelamento e concorrência | Parcialmente confirmado | Sem dono explícito do worker; espera sujeita a corrida no `wait_for`; fila de espera sem limite de quantidade | Pool próprio; vaga liberada só ao fim do worker, com cancelamento absorvido sem espera ativa e sempre reemitido; `ENGINE_HTTP_MAX_QUEUE`; fechamento espera as operações; `timeout_graceful_shutdown=60` (só requisições HTTP; ver E9-R2-03 em §11) |
| REV-05 Limites de entrada | Confirmado | `/Pages /Count` confiável; overflow de expoente, surrogate solitário e `Content-Encoding` duplicado produziam 500 ou passavam | Percurso limitado da árvore (nós, profundidade, ciclo, contagem real igual à declarada); `parse_float` finito; surrogate recusado; cabeçalho duplicado recusado. Todos com 422 ou 413 contratuais |
| REV-06 Readiness normativo | Parcialmente confirmado | O policy bundle não era reverificado | `trust_bundle` reverifica o trust bundle e o policy bundle fixados; `state_store` cobre o catálogo e o checkpoint autenticados. A LPA aceita ausente ou expirada fica fora do readiness por decisão: só a geração é recusada, por operação; validação, certificados e consultas seguem disponíveis |

**Schema v4.** Foi redefinido antes do merge: colunas `state` e `lease_until`, e o rótulo do MAC passou a ser `idempotency-row\x00v2\x00`. O rascunho da primeira rodada nunca chegou a `main` e é recusado explicitamente na abertura (`_refuse_draft_v4`); nada é reinterpretado.

**Revisão de segurança dirigida (REV-01, REV-03, REV-04).** Sem achado crítico. F1 a F7 foram todos corrigidos com regressão:
- recuperação do staging baseada em lock;
- liberação só pelo registro idêntico;
- `register_intent` duplicado vira `CONFLICT`, e o mesmo id em uso dá 503 sem liberar a reserva;
- espera sem espera ativa;
- cancelamento nunca perdido;
- posse verificada por componente;
- log de falha na recuperação e prazo de desligamento.

**Contrato (§8 da revisão).**
- `Idempotency-Key` opcional.
- A repetição devolve o mesmo status e o recurso no estado atual.
- Método ou rota desconhecidos dão 404 (decisão documentada).
- O corpo de `Liveness` passa pela validação de contrato depois da inicialização.
- O mapeamento de erros segue o registro canônico.
- As referências de storage seguem o padrão P0.
- Capacidades refletem o que está implementado e provisionado.

**Limites remanescentes.**
- Uma operação que exceda a lease pode ser tomada por uma repetição, mas o id único faz a segunda execução falhar fechada (503).
- A recuperação do staging exige `flock` funcional (storage local).
- `unlink` não é apagamento seguro.
- A posse do namespace depende de Engine e Hub rodarem com usuários distintos.
- O custo total de um PDF patológico e os limites de CPU e memória continuam na E10.

**Evidência da rodada (08/12/2026).**
- **Gate.** Engine **1768 passed, 0 skipped** em 4 min 54 s (antes 1723), com `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`, `UV_PYTHON_PREFERENCE=only-managed` e `--durations=25`. `ruff`, `format` e `pyright` (strict) sem erros. Protocol: 279 passed, OpenAPI lint válido, contratos inalterados.
- **HTTP.** 227 testes, cerca de 12 s.
- **Bateria `e9`.** 80 mutantes (baseline verde verificada antes), **76 detectados** em cerca de 21 min. Os 4 restantes são equivalentes:
  - **H15b e R41**: o trust bundle e o policy bundle são fixados por SHA-256. Qualquer conteúdo diferente já falha no carregamento; a comparação posterior de digest é defesa em profundidade sem diferença observável.
  - **R03a**: o CAS de `idempotency_take_over` também recusa uma lease viva com o mesmo 503.
  - **R32**: todo campo de texto dos schemas de requisição tem `pattern` ou `enum` e `additionalProperties: false`, então um surrogate já é recusado pelo schema com 422.
- **REV-07 afetadas.** T01–T04 e T13: 5/5.

## 11. Revisão final focada (E9-R2-01..03)

Head revisado: `37e9f74`. Escopo restrito aos três achados residuais; o resto da E9 não foi reaberto. Regressões novas em `tests/http/test_http_review.py` (seções `E9-R2-*`, 11 testes); nenhuma mudança de contrato P0, dependência ou regra normativa.

| Item | Veredito | Evidência | Correção |
|---|---|---|---|
| R2-01 Corrida na criação do staging e durabilidade | Confirmado | Exportador suspenso entre `os.open` do temporário e o seu `flock`: a recuperação tomava o lock do arquivo ainda vazio e o removia (mutantes R50/R51 reproduzem). O replay com destino idêntico retornava sem fsync do diretório | Criação e primeiro lock sob `flock(LOCK_SH)` no diretório de staging; a recuperação toma `LOCK_EX` na varredura. Locks individuais mantidos durante a exportação; o lock do diretório não cobre a escrita do PDF. Falha de lock falha fechada (503 na exportação; recuperação pulada e registrada). Cada diretório do caminho recebe fsync no pai a cada exportação; o replay faz fsync do diretório final antes de confirmar; a remoção do temporário recebe fsync no staging. Sem decisão por PID ou host |
| R2-02 Retenção de reservas não resolvidas | Confirmado (alta) | Com a retenção mínima (1 h), uma reserva de 2 h com lease viva era substituída por um novo id (`idempotency_reserve`) ou apagada (`idempotency_purge_due`) só pela idade; a operação original ainda podia produzir o recurso com o id antigo. Achado adicional na mesma linha: a falha de uma repetição que tomou a reserva a liberava, abrindo a chave para um id novo | Retenção só para vínculos `bound`. Reserva `reserved` nunca é substituída nem purgada por idade: mesmo pedido reconcilia o mesmo id (503 com lease viva; tomada por CAS depois); pedido divergente dá 409 antes de qualquer efeito. Só o reservante original libera a reserva; depois de uma tomada a falha mantém a reserva. Sem novo estado de domínio, sem mudança de schema |
| R2-03 Garantia de desligamento | Confirmado (documentação) | `timeout_graceful_shutdown=60` limita só as requisições HTTP; `Runtime.close()` usa `shutdown(wait=True)` | Comentários e documentação corrigidos (semântica abaixo). Sem supervisor no processo; teste de ciclo de vida focado |

**Semântica exata do desligamento (R2-03).**
- O uvicorn espera no máximo 60 s pelas requisições e conexões HTTP abertas.
- Threads Python não são interrompidas por esse timeout. O fim do lifespan e a saída do interpretador esperam os workers em curso, sem prazo; nenhuma vaga é liberada antes do fim do worker.
- Prazo rígido de término exige supervisão externa com escalonamento (SIGKILL depois do período de graça do orquestrador).
- O término forçado conta com as garantias persistentes: leases da E4, reservas de idempotência, recuperação do staging (todas com testes de SIGKILL real).
- Prazos da operação inteira e isolamento em processo continuam obrigatórios na E10.

**Reserva × vínculo concluído (R2-02).**
- `bound`: retenção `ENGINE_IDEMPOTENCY_RETENTION_SECONDS` contada da criação; depois dela a chave é uma operação nova. Não há idempotência indefinida.
- `reserved`: sem retenção por idade. Some quando reconciliada (vira `bound`) ou liberada pelo reservante original.
- Crescimento de armazenamento: só quedas ou operações travadas deixam reservas sem resolução, uma linha pequena por chave, até uma repetição com a mesma chave. Disponibilidade: a chave fica presa só para pedidos diferentes.
- Rotação e `rewrap` preservam estado, lease e id (teste dedicado).

**Testes novos.**
- R2-01: recuperação entre criação e primeiro lock (espera e não remove o arquivo vivo); exportador morto por SIGKILL entre criação e lock é limpo; falha de lock falha fechada; exportação e replay idênticos com fsync de cada diretório do caminho e do staging; destino divergente nunca sobrescrito.
- R2-02: retenção vencida com o original suspenso (503 e 409, sem efeito, id preservado); repetição após a retenção toma a reserva com o id original; tomada que falha mantém reserva e id; `cleanup` mantém reservas não resolvidas e retira vínculos vencidos; vínculo vencido é operação nova; rotação de chave preserva a semântica. O dono antigo que não libera a reserva nova segue coberto por `test_rev03_a_stale_owner_never_releases_a_taken_over_reservation`.
- R2-03: `close()` não abandona um worker bloqueado nem libera a sua vaga.

**Mutações executadas nesta rodada (bateria `e9`, worktree isolado, baseline verde de 325 testes verificada antes, `src` restaurado idêntico).**
- Novas: R50–R55 (R2-01) e R60–R63 (R2-02): **10/10 detectadas**.
- Anteriores afetadas pelas mudanças (reancoradas R05 e R11): H07, H19, H19b, H23, R01, R02, R03a, R03b, R04, R05, R06, R07, R08, R16, R17, H20, R10, R11, R12, R12b, R12c, R14, R15, R22: **23/24 detectadas**; R03a segue equivalente (§10).
- Total executado agora: 34 mutantes, 33 detectados, 1 equivalente, em cerca de 6 min (23:06–23:13 UTC). REV-07 não foi repetida (janela de decisão inalterada).
- Acumulado sem dupla contagem: a bateria `e9` tem 90 mutantes; 56 mantêm o resultado da rodada anterior (código não alterado) e 34 foram reexecutados agora. Resultado consolidado: 86 detectados e 4 equivalentes (H15b, R41, R03a, R32).

**Gate (08/12/2026, uma vez, árvore estabilizada).** Engine **1779 passed, 0 skipped** em 3 min 36 s (antes 1768), com `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1` e `UV_PYTHON_PREFERENCE=only-managed`. `ruff`, `format` e `pyright` strict sem erros. Protocol 279 passed, OpenAPI lint válido, contratos e dependências inalterados. `git diff --check` limpo.

**Limites remanescentes.**
- Reservas não resolvidas de clientes que nunca repetem ficam armazenadas (pequenas, só após queda ou travamento).
- Desligamento sem prazo rígido no processo; depende de supervisão externa até a E10.
- A recuperação do staging continua exigindo `flock` funcional (storage local).

## 12. Fechamento

Mergeada pelo PR #43 como `040ca03` (squash, 08/12/2026; árvore idêntica ao head aprovado `7b415f7`). CI pós-merge 48186954381 verde (check, protocol, engine). Baseline: Engine 1779 passed, Protocol 279 passed, sem skips. As pendências obrigatórias da §9 (limites efetivos de CPU e memória, deadline do processamento completo, isolamento de PDFs não confiáveis, EKU genérico, fuzz/Hypothesis, P95) são tratadas na E10 (`docs/plans/P1-E10-security-hardening.md`).
