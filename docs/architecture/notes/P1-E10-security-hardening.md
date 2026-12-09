# P1 E10 — Endurecimento de segurança e gate de release (nota de arquitetura e evidência)

Plano: `docs/plans/P1-E10-security-hardening.md`. Branch `feat/engine-hardening` a partir de `main` em `040ca03` (E9 mergeada pelo PR #43; CI 48186954381). Issues: #22, #32, #34, #35, #41. Tudo sintético: PKI de laboratório, bundles sintéticos, PDFs gerados em código; nenhum certificado real, Keychain ou VALIDAR.

## 1. O que mudou

| Área | Arquivos | Resumo |
|---|---|---|
| EKU (E10.1, #32) | `eku.py`, `validation/policy.py`, `validation/certificate.py`, `pdf/adrb.py` | Regra do signatário de documento por papel; dimensão `key_usage` e preparação |
| Operações (E10.2) | `api/operations.py`, `api/app.py` | As rotas que interpretam entrada não confiável chamam `EngineRuntime.execute(op, payload)`; o código das operações saiu do `app.py` sem mudança de semântica |
| Isolamento (E10.2, #34) | `api/isolation.py`, `api/worker.py`, `api/runtime.py` | Um worker de uso único por operação, IPC JSON enquadrado |
| Limites (E10.3, #35) | `api/isolation.py`, `api/worker.py` | `RLIMIT_CPU`, `RLIMIT_AS` (Linux), watchdog de RSS, `RLIMIT_CORE` 0, temporizador `setitimer`, deadline absoluto desde a admissão |
| Desligamento e readiness | `api/runtime.py` | Recusa trabalho novo, graça, SIGKILL do grupo + reap do filho direto; falhas repetidas de inicialização → `state_store` failing |
| Defeitos achados (E10.4) | `validation/certificate.py`, `validation/service.py`, `validation/signatures.py`, `policies/icp_brasil/evaluator.py` | Quatro defeitos pré-existentes de mapeamento de erro (§8) |
| Testes | `tests/http/test_e10_isolation.py`, `test_e10_pathological.py`, `tests/integration/test_e10_eku.py`, `tests/unit/test_e10_properties.py`, `test_e10_issue41.py`, `test_e10_benchmark.py`; `tests/support/worker_boot.py`, `worker_ops.py`, `pathological.py` | Processos reais, Hypothesis, corpus adversarial |
| Ferramentas | `tools/engine-research/bench/p95.py`, `tools/engine-research/mutation/mutate_e10.py` | Benchmark testado; bateria de mutações |
| Dependências | `pyproject.toml`, `uv.lock` | `hypothesis==6.170.17` (dev) e transitiva `sortedcontainers==2.4.0` |

Sem mudança de rotas (continuam exatamente as 12 da ADR-0014), de JSON Schema, de schema de persistência ou de regra normativa. Única mudança P0, autorizada à parte: a declaração do 503 já existente em duas operações (§7b).

## 2. Arquitetura de processos

- **Dono:** o processo HTTP (`EngineRuntime`) possui cada worker, do spawn ao reap. Nenhum processo solto, nenhum pool implícito, nenhum `ProcessPoolExecutor` (cancelar um `Future` não interrompe o processo e o transporte é pickle).
- **Ciclo:** admissão (slot + fila) → deadline fixado → `Popen([python, -I, -m, signport_engine.api.worker])` em sessão nova, ambiente mínimo (só `PATH`), `close_fds`, cwd `/` → `init` → worker abre os serviços e aplica os limites → `ready` → `job` → `result` → `killpg(SIGKILL)` do grupo → `wait()` → vaga liberada.
- **Uso único:** cada operação começa num processo limpo; `RLIMIT_CPU` vale por operação; nenhum estado vaza entre operações.
- **Custo:** spawn + imports + abertura dos serviços ≈ 0,23–0,25 s no host de desenvolvimento (§10). Um pool pré-aquecido de workers de uso único é uma otimização possível, fora desta etapa.
- **Descendentes:** morrem com o grupo (teste com processo filho real). Um descendente que deixa o grupo deliberadamente (`setsid`) exige execução de código arbitrário: fora da contenção prometida; em produção, `KillMode=control-group`/cgroup da implantação cobre esse caso.

## 3. Fronteira de confiança

| Componente | Confiança | Acesso |
|---|---|---|
| Processo HTTP | confiável | token de serviço, TLS, configuração completa |
| Worker | executa parsers sobre entrada não confiável | configuração do Engine **sem** `ENGINE_SERVICE_TOKEN` e `ENGINE_TLS_*` (via stdin, nunca argv/environ); keyring e estado autenticado (necessários para persistir); storage compartilhado |
| Estado persistente | autenticado (MAC, envelopes) | mesmo modelo de E3–E9 |
| Bundles normativo e de confiança | fixados por hash | só leitura |
| IPC | estruturado e limitado | JSON estrito, 4 bytes de tamanho, resultado ≤ 1 MiB, códigos só do registro P0 |

**O que o isolamento protege:** esgotamento de CPU, esgotamento de memória, travamento do parser, crash do worker, falhas nativas e entrada malformada de uma operação não afetam o processo HTTP nem outras operações; a capacidade sempre volta. **O que não protege:** execução arbitrária num worker comprometido. O worker roda com o UID do Engine, abre o keyring e o estado e pode ler e escrever tudo o que o Engine pode; um parser comprometido é tão poderoso quanto o Engine. Não é sandbox (sem seccomp, namespaces ou UID separado). Mentir no resultado não dá ao worker nada além do que já tem.

## 4. Limites e aplicação

| Limite | Linux (produção) | macOS (desenvolvimento) | Prova |
|---|---|---|---|
| CPU por operação | `RLIMIT_CPU` soft = CPU da inicialização + orçamento (SIGXCPU), hard +1 s (SIGKILL) | idem | `test_cpu_limit_is_enforced_by_the_kernel` (morto antes do deadline) |
| Espaço de endereçamento | `RLIMIT_AS` (hard); `MemoryError` → limite | **não aplicado** (o kernel aceita e ignora ou recusa) | `test_address_space_limit_on_linux_or_production_refused_elsewhere` (Linux: alocação de 3 GiB recusada com 2 GiB; macOS: produção recusa iniciar) |
| Memória residente | watchdog do pai, 50 ms (`/proc/<pid>/statm`) | watchdog, 50 ms (`proc_pid_rusage`) | `test_resident_memory_watchdog_kills_the_worker`; amostrado: um pico menor que o período pode passar, o `RLIMIT_AS` é o limite rígido |
| Relógio | deadline do pai (SIGKILL do grupo) + `setitimer` do worker até o mesmo instante absoluto, armado antes de abrir os serviços (morre sozinho mesmo sem o pai; antes de receber o `init`, um órfão termina por EOF no stdin) | idem | `test_wall_clock_deadline_kills_a_hung_worker`, `test_an_orphaned_worker_dies_on_its_own_at_its_deadline` |
| Core dumps | `RLIMIT_CORE` 0, aplicado antes de ler o frame `init` (que carrega a chave de estado) | idem | `test_limits_are_applied_before_the_job` |
| Workers simultâneos | = `ENGINE_HTTP_MAX_CONCURRENCY` | idem | `test_saturation_never_starts_more_workers_than_slots` |

**Memória: o que cada número significa (L7).**
- `ENGINE_WORKER_MAX_ADDRESS_SPACE_MB` limita o **espaço de endereçamento virtual** de **um** worker (`RLIMIT_AS`, só Linux). Não é RAM: inclui mapeamentos de bibliotecas, arenas reservadas e páginas nunca tocadas. A soma dos limites de vários workers **não** é consumo real de memória.
- `ENGINE_WORKER_MAX_RSS_MB` compara a **memória residente** (páginas realmente em RAM) de um worker, amostrada pelo pai a cada 50 ms. É o número mais próximo do consumo real, mas é amostrado.
- **Consumo agregado do serviço** = processo HTTP + até `ENGINE_HTTP_MAX_CONCURRENCY` workers vivos, cada um com seu RSS real (≈ 75–100 MiB ociosos no host de desenvolvimento, mais o documento em processamento). O Engine não limita esse agregado.
- **Requisito externo:** o limite agregado (cgroup `memory.max`, systemd `MemoryMax`, limite do contêiner) é da implantação (P8) e deve comportar o processo HTTP mais os workers simultâneos; o Engine não o anuncia como implementado.
- **Linux × macOS:** no Linux valem `RLIMIT_AS` (rígido) e o watchdog; no macOS só o watchdog (o kernel não aplica `RLIMIT_AS`), por isso produção recusa macOS.

Os limites são aplicados depois de abrir os serviços e **antes** de receber o job; se algum não puder ser aplicado, o worker não fica `ready` e a operação é recusada (503); três falhas seguidas tornam o processo não pronto. Produção recusa `inline` e recusa plataformas sem `RLIMIT_AS`. Limites agregados (cgroups, `MemoryMax`) são da implantação e não estão implementados no Engine.

## 5. Deadline

Começa em `EngineRuntime.execute` (depois do recebimento, do parse e da validação de schema do corpo, que são limitados pelo tamanho do corpo; clientes lentos são problema do proxy reverso). Inclui espera na fila, spawn, inicialização, processamento, criptografia, rede de revogação (os orçamentos E5c continuam valendo dentro dele), persistência, exportação e IPC. Termina na chegada do resultado. Nunca é reiniciado (`test_the_deadline_is_fixed_at_admission_and_never_reset`). Configuração coerente obrigatória: deadline > timeout de validação (uma validação registra `failed` dentro do worker) e deadline + 10 s ≤ lease de idempotência (quando a lease de uma reserva expira, o worker que a criou certamente morreu, com margem para spawn, arredondamento e kill/reap). Uma reivindicação de finalização (lease E4, padrão 60 s) pode expirar antes do deadline (120 s): nesse caso vale o fencing E4 (token de lease + versão de estado), já coberto por testes de SIGSTOP/takeover desde a E4.

## 6. Persistência e término

Matar um worker é um crash como os já cobertos por E4/E7b/E9. Testado com SIGKILL real pelo deadline em fronteiras persistentes:

| Fronteira | Resultado da operação morta | Recuperação |
|---|---|---|
| `after_prepared_blob` (preparação) | 503 | reserva mantida com a mesma identidade; repetição imediata 503 (lease viva), nunca uma segunda preparação; capacidade de volta |
| `after_claim` | 503 | após a lease E4 (5 s no teste), a repetição conclui; mesmo artefato exportado; replay idêntico |
| `before_publication_authorization` | 503 | idem |
| `after_publication_authorized` | 503 | idem (autorização durável respeitada, ADR-0016) |
| `after_artifact_write` | 503 | idem; nenhum temporário no staging |

Nenhuma transação SQLite atravessa PDF, criptografia ou rede; nenhuma reserva é apagada porque um worker morreu; nenhuma identidade é liberada enquanto outro dono pode produzir efeito; nenhum sucesso é confirmado antes da persistência e da exportação. Sem migração.

## 7. Falhas, readiness e desligamento

- Mapeamento (registro P0, nenhum código novo): CPU/memória → `DOCUMENT_INVALID` (preparação e validação de PDF) ou `CERTIFICATE_INVALID` (certificado), e `SERVICE_UNAVAILABLE` na finalização (pode já ter efeitos duráveis: reivindicação, autorização de publicação; a resposta precisa continuar retentável); deadline, crash, inicialização, desligamento → `SERVICE_UNAVAILABLE`; IPC malformado → `INTERNAL_ERROR`; erro de domínio → o próprio código. Nunca sucesso, nunca veredito criptográfico. Respostas sem detalhes internos.
- Readiness: o schema P0 continua com três checks. Falhas consecutivas de **inicialização** de worker (≥ 3) tornam `state_store` `failing`; falhas causadas por um job (CPU, memória, crash de parser) não. A semântica normativa aprovada na E9 não muda.
- Desligamento: recusa imediata de trabalho novo; graça `ENGINE_SHUTDOWN_GRACE_SECONDS`; depois SIGKILL do grupo de cada worker vivo e reap do filho direto pela thread dona; nenhuma vaga liberada antes. Testado com worker real travado: `close()` em ≈ 1 s de graça + kill + reap, em vez do deadline de 60 s. Responsabilidade remanescente do supervisor externo: um processo HTTP que não termina por outro motivo (I/O de kernel, bug do servidor).

## 7b. Correção de contrato autorizada (L6)

Autorização específica (08/12/2026): declarar a resposta 503 `SERVICE_UNAVAILABLE` já existente em `POST /v1/pdf/preparations/{preparation_id}/complete` e `POST /v1/certificates/inspect` (`packages/protocol/openapi/engine.v1.yaml`), com `$ref: '#/components/responses/Unavailable'` (corpo `HttpError` do registro canônico), como nas demais operações.

- Sem rota nova, sem código novo, sem mudança de JSON Schema, sem mudança das respostas de sucesso, sem mudança de autenticação ou TLS.
- Compatibilidade e versionamento (README do Protocol, §Versioning): mudança **aditiva** na descrição de respostas de `/v1` (um status de erro já registrado e já usado por outras operações); nenhum campo removido ou alterado, portanto não exige `/v2`. O contrato continua em rascunho (`info.version` `1.0.0-draft.1`, pacote `0.1.0-draft.1`), sem versão publicada a incrementar. Consumidores que já tratam 503 nas outras operações não mudam.
- Regressões: Protocol `declares SERVICE_UNAVAILABLE on every operation the Engine runs in an isolated worker (E10, L6)` (falha sem a correção); Engine `test_every_status_a_worker_failure_can_produce_is_declared_per_route` e `test_complete_and_inspect_answer_a_contractual_503_when_no_worker_can_start`.

**Outras discrepâncias encontradas (relatadas, não corrigidas; anteriores à E10, vêm da E9):**

| Resposta emitida | Onde | Causa | Declarada? |
|---|---|---|---|
| 500 `INTERNAL_ERROR` | todas as rotas | falha inesperada (registro canônico); na E10 também IPC malformado do worker | não (genérica) |
| 403 `FORBIDDEN` | todas as rotas, inclusive `/health/*` | produção sem HTTPS (E9-REV-02, EXC-01) | não |
| 413 `PAYLOAD_TOO_LARGE` | `complete`, `certificates/inspect`, `certificates/validate` | corpo acima de `ENGINE_HTTP_MAX_BODY_BYTES` (E9) | não nessas três |
| 422 `VALIDATION_FAILED` | `GET`/`DELETE` com id no path | id fora do padrão UUID (E9) | não nos GET/DELETE |
| 503 `SERVICE_UNAVAILABLE` | `GET` preparação/validação, `DELETE`, `policies`, `capabilities` | fila cheia, desligamento, runtime ausente (E9/E10) | não |

A E10 não introduziu nenhuma outra resposta não declarada além das duas corrigidas. As demais exigem decisão de contrato própria (proposta P0).

## 8. Fuzzing e defeitos encontrados

Hypothesis 6.170.17, perfil `ci` reprodutível (60 exemplos; 25 nas propriedades lentas; derandomizado; sem banco de exemplos), perfil `long` para campanhas locais. Propriedades: JSON estrito (objetos válidos, bytes arbitrários, membros duplicados, surrogates escapados, expoentes, profundidade), hash canônico, base64, referências de storage (nunca saem da raiz), PDFs mutados, ByteRange/Contents alterados nunca `valid`, DER arbitrário, certificado com byte alterado, envelopes AES-GCM (qualquer byte alterado ou outro contexto falha), frames IPC, e uma máquina de estados das reservas de idempotência contra o repositório SQLite real.

Defeitos encontrados (todos pré-existentes, desde a E5; nenhum aprovava assinatura inválida, todos eram mapeamento de erro):

| # | Entrada | Antes | Depois | Regressão |
|---|---|---|---|---|
| D1 | certificado na rota `/v1/certificates/validate` que o `cryptography` lê de forma preguiçosa mas o asn1crypto não decodifica | 503 `SERVICE_UNAVAILABLE` (retentável) | 422 `CERTIFICATE_INVALID` | `@example(pos=76, mask=128)` etc. |
| D2 | material de certificado embutido no CMS indecodificável pelo asn1crypto | exceção crua (`ValueError`/`UnicodeDecodeError`) → HTTP 500 | 422 `DOCUMENT_INVALID`; só a etapa de decodificação (`build_validation_context`) é protegida, com log do tipo; falhas do próprio Engine continuam 500 | propriedade ByteRange/Contents; `test_only_certificate_decoding_is_mapped_our_own_failures_stay_internal` |
| D3 | OID do algoritmo de digest corrompido no CMS | `AttributeError` interno do pyHanko → HTTP 500 | validação que não pôde rodar (relatório `failed`), nunca veredito | `test_regression_corrupted_cms_never_escapes_as_an_unexpected_exception[94-…]` |
| D4 | versão X.509 inválida (`cryptography.x509.InvalidVersion`, que não é `ValueError`) | exceção crua → HTTP 500 | 422 `CERTIFICATE_INVALID` (rota e PDF) ou regra normativa sem signatário | `…[145-…]` |

Varredura exaustiva complementar (fora do CI): cada dígito hexadecimal dos primeiros 3000 do `/Contents` trocado por `0` ou `f` (5595 variantes) — nenhuma exceção inesperada após as correções.

## 9. PDFs patológicos

Corpus sintético (`tests/support/pathological.py`) executado pela API em modo processo, preparação e validação, com deadline de 20 s, CPU 10 s e RSS 384 MiB:

| Caso | Custo medido sem contenção | Resultado |
|---|---|---|
| aninhamento profundo (100.000 níveis) | < 0,01 s, 57 MiB | 422 |
| árvore de páginas cíclica | < 0,01 s | 422 |
| `/Count` inconsistente | < 0,01 s | 422 |
| grafo grande (60.000 páginas) | 0,19 s, 111 MiB | 413/422 |
| xref quebrado | < 0,01 s | 422 |
| 70 revisões | < 0,01 s | 413 |
| object stream malformado | < 0,01 s | 422 |
| bomba de descompressão (ObjStm de 1 MiB → 1 GiB) | 0,02 s, 189 MiB (pyHanko limita a expansão: `PdfDecodeLimitError`) | 422 |
| 10.050 campos | 0,10 s, 81 MiB | 422 |
| 25 assinaturas | < 0,01 s | 422 |
| truncado | < 0,01 s | 422 |
| criptografado | < 0,01 s | 422 |
| ByteRange alterado | — | preparação 422; validação nunca `valid` |
| **grafo de 800.000 objetos (78 MiB)** | **2,7 s de CPU e ~817 MiB residentes só para carregar o xref**, antes de qualquer limite estrutural | worker morto pelo limite de memória, 422 `DOCUMENT_INVALID`, próximo pedido atendido |

Os metadados declarados (`/Count`, tamanhos) nunca são tomados como custo real; o último caso mostra a contenção efetiva de um documento cujo parse excede o orçamento.

## 10. P95 de preparação e finalização (E10.5)

Observação registrada, não promessa nem SLA; o plano P1 não define limiar e o CI não depende de latência. Dados brutos: `docs/architecture/notes/evidence/P1-E10-p95.json`.

**Ambiente:** 09/12/2026 02:11 UTC; commit `cbce29a` (árvore limpa); macOS 26.6.2, Apple M4 (10 núcleos); Python 3.13.18 (uv); pyHanko 0.38.2, cryptography 50.0.2, FastAPI 0.165.0. PDF sintético determinístico de **2.092.565 bytes** (uma página com XObject pseudoaleatório semeado). PKI e bundles sintéticos; SignHash RSA 2048 PKCS#1 v1.5 externo, medido à parte. Estado e artefatos no sistema de arquivos local (diretório temporário). Revogação desligada (sem rede). Modo HTTP: aplicação ASGI real em processo (sem TCP), um worker por operação (spawn incluído), JSON estrito, validação P0, exportação do artefato. **Metodologia:** 3 iterações de aquecimento, 40 amostras; quantis por interpolação linear (`statistics.quantiles(n=100, method="inclusive")`).

| Modo | Medida | n | mín. | mediana | **P95** | máx. | falhas |
|---|---|---|---|---|---|---|---|
| núcleo (serviços em processo) | preparação | 40 | 21,8 ms | 24,0 ms | **26,4 ms** | 30,1 ms | 0 |
| núcleo | finalização | 40 | 23,9 ms | 27,7 ms | **35,2 ms** | 47,7 ms | 0 |
| núcleo | assinatura externa (fora da finalização) | 40 | 0,3 ms | 0,4 ms | 0,5 ms | 1,1 ms | 0 |
| HTTP com isolamento | preparação | 40 | 234,3 ms | 238,5 ms | **245,9 ms** | 262,2 ms | 0 |
| HTTP com isolamento | finalização | 40 | 239,9 ms | 246,7 ms | **264,1 ms** | 295,5 ms | 0 |

Partida a frio da aplicação (serviços + sonda do worker): 246,5 ms. A diferença núcleo × HTTP (~215 ms) é compatível com o custo de iniciar um worker medido à parte (spawn + imports + abertura dos serviços ≈ 0,23–0,25 s, §2; partida a frio 246,5 ms), mas não foi decomposta por requisição: inclui também o transporte ASGI, a validação P0 e a exportação. Um pool pré-aquecido de workers de uso único é a otimização natural, fora desta etapa. Medição única num host de desenvolvimento; números de produção (Linux, armazenamento e concorrência reais) precisam ser medidos na implantação.

## 11. Issue #41 (falha intermitente)

Evidência recuperada:

1. **CI run 47733056753** (evento `pull_request`, 07/12/2026, branch da E7b; o push do mesmo head passou): `test_concurrent_acceptances_are_serialized_and_monotonic` falhou numa thread com `ConfigurationError: trust bundle manifest does not match the configured hash`.
2. **Commit intermediário `eb4eec5` da E7c:** um teste falhou numa rodada direcionada local; o nome não foi registrado (a rodada não usava `-rf`). Origem do registro "falha intermitente não identificada" das notas E7c e E8.

Investigação e resultado:

- Causa do item 1 **confirmada e reproduzida**: no harness de testes, `write_bundle` regravava `manifest.json` com `write_bytes` (trunca e depois escreve) enquanto outra thread do mesmo teste carregava o bundle. Stress com 3 threads × 300 regravações+cargas: **192/900 falhas**, com exatamente as mensagens do CI. Na E7b aquele teste passou a construir o trust store uma vez (`a533a6c`), mas o helper continuou não atômico.
- Correção na E10: escrita atômica no helper (arquivo temporário fora do diretório do bundle + `os.replace`). Mesmo stress: **0/900**. Regressão determinística: uma carga durante uma regravação (escritor parado depois de truncar) sempre vê o bundle completo; falha com o helper antigo e passa com o novo (`tests/unit/test_e10_issue41.py`).
- Item 2 **não confirmado**: sem nome nem log, a causa não pode ser afirmada. Escopo da busca: as suítes E7b/E7c/normativas (`test_e7c_normative_validation`, `test_e7c_evaluator`, `test_e7c_holder`, `test_e7b1_policy_foundation`, `test_e7b2_adrb`, `test_e7b2_rollback_publication`), 5 execuções completas com OpenSSL e legado obrigatórios: **5 × 697 passed**, nenhuma falha. É plausível (não provado) que tenha sido a mesma corrida do harness, que outras suítes também usavam.
- Decisão: não bloqueia o release. A única causa observada está corrigida na raiz; os gates seguem com `-rf` para registrar o node id de qualquer falha futura. Nenhuma asserção foi enfraquecida e nenhum retry foi adicionado.

## 12. Revisão, testes e mutações

### 12.1 Revisão independente (security-reviewer, sobre o diff consolidado)

Sem achado crítico ou alto.

| Achado | Severidade | Correção | Regressão |
|---|---|---|---|
| M1: finalização morta por CPU/memória respondia 422 final, embora pudesse ter efeitos duráveis | média | limite da finalização → 503 `SERVICE_UNAVAILABLE` (retentável) | `test_a_completion_killed_by_a_limit_answers_503_and_the_retry_reconciles_it` (5 fronteiras, worker real morto por limite, repetição reconcilia o mesmo resultado); `test_a_completion_killed_by_a_limit_is_never_a_final_answer` |
| M2: proteção contra exceções na avaliação de assinaturas larga demais (escondia falhas do próprio Engine como 422, sem log) | média | proteção restrita à decodificação dos certificados embutidos (`build_validation_context`), com log do tipo | `test_only_certificate_decoding_is_mapped_our_own_failures_stay_internal` |
| L1: invariante lease ≥ deadline sem margem; `alarm` com +2 s | baixa | deadline + 10 s ≤ lease; `alarm` no tempo restante | testes de configuração |
| L2: `select()` falha com descritores ≥ 1024 | baixa | `poll()` | `test_descriptors_above_1024_do_not_break_the_supervisor` |
| L3: `kill_all` podia sinalizar pid já colhido | baixa | dono remove do conjunto sob o lock antes de colher; `kill_all` mata sob o lock | coberto pelos testes de desligamento |
| L4: `RLIMIT_CORE` só depois de abrir os serviços; logs de terceiros no stderr do worker | baixa | `RLIMIT_CORE` 0 antes de ler o `init`; registros de terceiros suprimidos; exceção não tratada relatada só pelo tipo | `test_worker_logs_never_carry_third_party_records` |
| L5: o worker não é fronteira de segurança (mesmo UID, `/proc/<ppid>`, `setsid`) | baixa | documentado (§3): contenção de recursos, não sandbox | — |
| L6: 503 não declarado em `complete` e `certificates/inspect` | baixa | correção P0 autorizada (§7b) | Protocol + Engine |
| L7: piso de `RLIMIT_AS` baixo demais; sonda sem folga | baixa | piso 1024 MiB; sonda exige 64 MiB de folga e os imports pesados sob o limite | configuração; documentação de memória (§4) |

### 12.2 Testes novos (128)

| Arquivo | Testes | Cobertura |
|---|---|---|
| `tests/http/test_e10_isolation.py` | 34 | ciclo de vida com workers reais (sucesso, exceção, crash, segfault, IPC malformado, código fora do registro, deadline, CPU, RSS, `RLIMIT_AS`/recusa de plataforma, `alarm` órfão, descendentes, deadline não reiniciado, saturação, cancelamento, desligamento, falha de inicialização e readiness, token ausente, configuração, mortes em 5 fronteiras persistentes, finalização morta por limite em 5 pontos, descritores ≥ 1024, logs de terceiros, 503 declarado e respondido, `close` inline) |
| `tests/http/test_e10_pathological.py` | 15 | corpus adversarial pela API em modo processo; contenção real do grafo de 800.000 objetos |
| `tests/integration/test_e10_eku.py` | 47 | EKU por papel, crítico, misto, malformado, LPA/AC, preparação e validação genérica via HTTP |
| `tests/unit/test_e10_properties.py` | 27 | propriedades Hypothesis e regressões minimizadas D1–D4 |
| `tests/unit/test_e10_issue41.py` | 2 | corrida do harness (#41), determinística e stress |
| `tests/unit/test_e10_benchmark.py` | 3 | fixture de 2 MB, quantis, execução mínima dos dois modos |

Ajustados: `test_e7c_normative_validation.py` (EKU agora também na dimensão `key_usage`), `tests/support/http.py` (modo inline padrão nos testes E9, comando de worker de teste), `tests/support/revocation.py` (#41). Protocol: +1 teste (L6), 280 no total.

### 12.3 Mutações executadas nesta etapa (worktrees isolados; baseline verde verificada antes de cada bateria; `src` restaurado idêntico)

**Bateria `e10` (nova, 38 mutantes):** 36 detectados, 2 não detectados, ambos analisados:
- **L02** (`RLIMIT_AS` omitido): só detectável no Linux. No macOS o teste correspondente verifica a recusa de produção (o kernel não aplica o limite); no CI Linux, o mesmo teste aloca 3 GiB com limite de 2 GiB e falharia sem o limite. Não contado como detectado.
- **S02** (checagem `_closing` antes da fila removida): **equivalente**. A segunda checagem depois de obter a vaga e a recusa do supervisor (`WorkerFailure("closing")`) produzem o mesmo 503; a primeira só evita uma espera na fila.
- **L06** (deadline ignorado pelo pai) foi detectado porque a suíte **travou** (o descendente do teste mantém o pipe aberto e nada mais encerra a espera); o runner mata o grupo após 600 s e registra o travamento como detecção. Na primeira execução a bateria abortou nesse ponto e foi retomada só com os mutantes restantes.
- K09 e I08 sobreviveram na primeira passada (lacunas reais) e foram detectados depois das regressões novas (offset 139 do `/Contents`; operação de teste com código fora do registro).
- L09 detectado por erro de configuração no fixture causado pelo próprio código mutado (o orçamento de CPU ignorado excede o deadline do teste) — comportamento do produto, não infraestrutura.
- Duração: 00:49:45–01:28:26 (primeira passada, até o aborto em L06) e 01:28:26–02:03:35 (restantes) UTC.

**Históricas diretamente afetadas:**
- `e9` (código movido de `api/app.py` para `api/operations.py` e `run()`/`close()` alterados): 26 executados, **24 detectados**; R03a continua equivalente (E9); **R22** (`close()` sem esperar) sobreviveu: lacuna real no modo inline (depois da graça, `close()` não pode abandonar uma thread). Corrigida com `test_inline_close_never_abandons_a_thread_after_the_grace_period`; a mesma mutação, S06 na bateria `e10`, é detectada. 00:31:21–00:42:19 UTC.
- `e6b` G07 (âncora dentro de um trecho alterado de `signatures.py`): **1/1 detectado**. Nenhuma outra âncora de `e5a`, `e5c`, `e6b` ou `e7c` cai em trecho alterado, e todas continuam aplicáveis (verificação sem execução).
- REV-07 e as demais baterias históricas não foram reexecutadas (código e invariantes não afetados).

**Acumulado sem dupla contagem:** E9 continua com 90 mutantes (86 detectados, 4 equivalentes; os 26 reexecutados agora mantêm o resultado, e R22 passa a ter teste dedicado). E10: 38 mutantes, 36 detectados, 1 equivalente (S02), 1 dependente de plataforma (L02).

### 12.4 Gate final (uma vez, árvore estável, 09/12/2026)

- `uv sync --locked`, `UV_PYTHON_PREFERENCE=only-managed`, `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`.
- `ruff check`, `ruff format --check` (136 arquivos), `pyright` strict: limpos (6 s).
- Engine: **1907 passed, 0 skipped** em 332,7 s (02:04:06–02:09:39 UTC), `--durations=25` (os mais lentos são os testes de fronteira persistente com workers reais, 10–12 s cada, por causa da espera real da lease E4).
- Protocol: **280 passed**; OpenAPI lint válido.
- `git diff --check` e `git diff --cached --check` limpos.

**Dependências e licenças:** única adição `hypothesis==6.170.17` (MPL-2.0, só desenvolvimento) com a transitiva `sortedcontainers==2.4.0` (Apache-2.0), dentro do `exclude-newer` de 26/11/2026. Tabela completa do ambiente travado: nenhuma licença GPL/AGPL de terceiros; MPL-2.0 só em `certifi` (transitiva, nunca usada como confiança) e `hypothesis` (desenvolvimento); demais MIT, BSD, Apache-2.0, PSF-2.0, MIT-0. `opentelemetry-api` (Apache-2.0, transitiva do pyHanko) é só API, sem exportador: nenhuma telemetria.

## 13. Matriz de aceite P1 (§8 do plano canônico)

| Critério (§8) | Implementação | Evidência | Estado | PR |
|---|---|---|---|---|
| E0–E10 verdes no GitHub Actions (job `engine` com setup-uv fixado por SHA, `uv sync --locked`, ruff, pyright, pytest; permissões mínimas; sem segredos) | `.github/workflows` | CI pós-merge de cada PR (E0–E9: PRs #2–#8, #43; 48186954381); E10: CI pós-merge em `2c0ed13` 48273770106 (check, protocol, engine) e L02 Linux 48273770046 (§18) | cumprido | #2–#8, #43, #44 |
| Preparação e finalização em processos distintos (ENG-03) | `service.py`, persistência E3/E4 | `test_multiprocess.py`; E10: preparação e finalização em workers distintos (`test_full_flow_over_http_with_isolated_workers`) | cumprido | #3, #44 |
| Assinatura externa verificada antes da montagem; hash duplo rejeitado (ENG-04) | `cms/raw_signature.py`, `cms/bindings.py` | `test_raw_signature.py`, `test_external_signing.py` | cumprido | #2, #3 |
| Três digests distintos expostos conforme o OpenAPI P0 (ENG-01/02) | `pdf/external_signing.py`, `to_p0` | testes de contrato P0 e HTTP (`test_http_contract.py`) | cumprido | #2, #43 |
| Validação com dimensões separadas; revogação indisponível → `indeterminate` (ENG-05) | `validation/` | `test_validation_offline.py`, `test_http_flow.py` (offline nunca `passed`) | cumprido | #4 |
| Assinatura incremental preservando a anterior; modificação pós-assinatura detectada | `pdf/prior_signatures.py`, E6 | `test_incremental_signatures.py`, `test_multi_signature_validation.py`; E10: ByteRange/Contents alterados nunca `valid` | cumprido (diff analysis do pyHanko é heurística, residual aceito) | #5 |
| Verificação independente (OpenSSL) no CI | job `engine`, `SIGNPORT_REQUIRE_OPENSSL=1` | passo "Pytest (includes OpenSSL independent verification)" | cumprido | #2 |
| AD-RB: OID e hash da política conferidos contra a fonte oficial | registro de políticas (ADR-0015) | E7a/E7b, manifesto de fontes | cumprido | #6 |
| PDF com A1 real aceito no VALIDAR (evidência registrada) | E8 | `P1-E8-interoperability.md` (amostras E8-R01/R02; evidência de amostra, **não** homologação institucional) | cumprido como amostra | #8 |
| API HTTP aderente aos schemas P0 e às rotas da ADR-0014; autenticação de serviço; EXC-01 | `api/`, `packages/protocol/openapi/engine.v1.yaml` | `test_http_contract.py` (rotas exatas), `test_http_security.py`, `test_e10_contract_audit.py` e o teste Protocol de respostas exatas por rota (E10-REV-07: toda resposta emitida está declarada); E10 sem rota nova | cumprido | #43, #44 |
| Sem chaves, PFX, PDFs reais ou dados pessoais no Git | — | varredura E10: nenhum `.pfx/.p12/.key/.p8/.jks`, nenhum bloco `PRIVATE KEY` versionado; evidência E8 sanitizada | cumprido | todos |
| Licenças das dependências verificadas | `uv.lock` | tabela da §12 (nenhuma GPL/AGPL de terceiros; MPL-2.0 só em `certifi`, transitiva e nunca usada como confiança, e `hypothesis`, só desenvolvimento) | cumprido | #44 |
| Gates pendentes registrados: RT/ACT, LTV, A3, múltiplas ACs ICP-Brasil reais, trust bundle redistribuível (L08) | — | §15 | registrados, **não concluídos** | — |
| Plano P1 §5 E10: Hypothesis/fuzz, PDFs patológicos com timeout, P95 de 2 MB, documentação, ROADMAP/CHANGELOG | E10 | §§8–10, ROADMAP, CHANGELOG | cumprido | #44 |

## 14. Riscos residuais

| Risco | Origem | Classificação | Nota |
|---|---|---|---|
| Esgotamento de CPU/memória e travamento de parser | E6-REV-05, E9 §9 | **Fechado na E10** | workers com limites do kernel e deadline |
| Desligamento sem prazo no processo | E9-R2-03 | **Fechado na E10** (modo processo) | graça + kill + reap; supervisor externo cobre o processo HTTP |
| Threads de DNS do sistema sobrevivem ao cancelamento | E5 | **Fechado na E10** para a API | morrem com o worker |
| EKU genérico | E7c | **Fechado na E10** | §1 e plano §12 |
| Falha intermitente | E7c, E8 | **Parcial** | causa observada corrigida; uma ocorrência sem nome não confirmada (§11) |
| Execução arbitrária num worker comprometido | E10 | Limitação aceita | não é sandbox; UID e keyring do Engine |
| Watchdog de RSS amostrado; macOS sem `RLIMIT_AS` | E10 | Limitação aceita | produção só em Linux |
| Descendente que sai do grupo (`setsid`) | E10 | Limitação aceita / implantação | exige código arbitrário; cgroup da implantação (P8) |
| Limites agregados do serviço (cgroups, `MemoryMax`) | E10 | Adiado para P8 | não implementados no Engine |
| Timeouts de cabeçalho/corpo (slowloris) no proxy reverso | E9 | Requisito de implantação | fora do Engine |
| Rollback coordenado do diretório de dados e da configuração | E3/E7b | Limitação aceita | não detectável localmente |
| Ancoragem externa e reconciliação | E7b | Adiado para P1.5 | — |
| Relógio confiável do host | E3/E7b | Limitação aceita | — |
| Janela de recuperação E4 / autorização de publicação | E4, ADR-0016 | Limitação aceita | recuperação dentro da janela de graça |
| Acúmulo de reservas de idempotência não resolvidas | E9-R2-02 | Limitação aceita | só após queda/travamento; o deadline E10 impede travamento indefinido |
| `flock` funcional exigido no storage compartilhado | E9 | Requisito de implantação | storage local |
| Engine e Hub com usuários distintos; posse do texto claro exportado | E9 | Requisito de implantação | — |
| `unlink` não é apagamento seguro; remanência (WAL, backups) | E3, E9 | Limitação aceita | — |
| Atualização e expiração da LPA (ciclo de 90 dias; LPA atual vence em 01/01/2027) | E7b, E8 | Operacional | aceitação explícita do operador |
| Ed448 e confirmações institucionais do ITI (signatário da LPA, raízes) | E7c, E8 | Pesquisa pendente | — |
| Identificação do titular após 2028 (CPF alfanumérico) | E7c | Adiado (revisão antes da data) | — |
| Q-02/Q-03 e Adobe Reader | E7b, E8 | Pesquisa pendente | — |
| D-13 e P-01..P-05 | E7c | Backlog / propostas P0 | exigem aprovação de contrato |
| Redistribuição de artefatos de confiança (L08) | E7 | Gate adiado | — |
| Diff analysis heurística do pyHanko | E6 | Limitação aceita | fail-closed |
| Sem confiança temporal (TSA/RT/ACT) | E5/E6 | Gate adiado | — |

Nenhum residual novo foi promovido a bloqueador de release; os bloqueadores estão na §15.

## 15. Pré-requisitos de implantação, bloqueadores e gates adiados

**Pré-requisitos de implantação (produção):** Linux; `ENGINE_ISOLATION=process` (padrão); proxy reverso com TLS e timeouts de cabeçalho/corpo (ou TLS nativo); Engine e Hub com usuários distintos; storage local com `flock`; limites agregados do serviço e `KillMode=control-group` (ou equivalente) no supervisor; supervisor que escala para SIGKILL se o processo HTTP não terminar; aceitação periódica da LPA pelo operador.

**Bloqueadores de release (v0.1.0):** os bloqueadores técnicos da E10 estão resolvidos (revisão externa encerrada, merge e CI pós-merge verdes com o L02 no Linux; §18). A publicação (tag, release no GitHub, notas finais) exige autorização separada e os gates documentais de publicação em `docs/release-gates.md`.

**Gates adiados (não concluídos nesta etapa nem na P1):** RT/ACT e carimbo de tempo confiável; LTV; A3 (P2); múltiplas ACs ICP-Brasil reais; trust bundle redistribuível (L08); confirmações institucionais do ITI; Adobe Reader; Q-02/Q-03; D-13; P-01..P-05. A evidência E8 é de amostra no VALIDAR, não homologação institucional, e nada aqui declara prontidão de produção do produto SignPort inteiro.

## 16. Revisão externa — rodada 1 (E10-REV-01..07)

Head revisado: `e71c5c8`. Correções no mesmo branch e PR (#44, Draft).

| Item | Disposição | Causa / evidência | Correção | Regressões |
|---|---|---|---|---|
| REV-01 deadline absoluto e inicialização órfã | **Confirmado** | O worker abria os serviços antes de `apply_limits`, onde ficava o `alarm`; o pai mandava uma duração arredondada para cima, aplicada só depois da inicialização. Um worker cujo pai morresse durante a inicialização podia não ter alarme, e a inicialização estendia o prazo | O pai envia o **instante absoluto** da admissão (`deadline_monotonic`; `time.monotonic` lê o mesmo relógio monotônico do sistema em todos os processos do host, Linux e macOS). Logo após o `init` e **antes** de abrir os serviços o worker arma `setitimer(ITIMER_REAL)` com o tempo restante exato (sem arredondar) e um limite provisório de CPU; o `RLIMIT_CORE` 0 continua antes de ler o `init`. Prazo já vencido: o worker recusa (e o pai classifica como deadline, não como ambiente quebrado). Como o temporizador do worker e o do pai vencem no mesmo instante, um worker morto pelo próprio SIGALRM é classificado como `deadline` (não como crash); a corrida apareceu na baseline da bateria desta rodada (`test_completion_killed_at_a_persistent_boundary_is_recovered[before_publication_authorization]`: `crash` ≠ `deadline`, mesma resposta 503) e foi corrigida antes das mutações. Limitação inevitável: antes de receber o `init` o worker não conhece o prazo; um órfão nessa fase termina por EOF no stdin (o pai morto fecha o pipe), e o pai vivo o mata pelo próprio deadline/`STARTUP_SECONDS` | `test_slow_initialization_consumes_the_admission_deadline`, `test_a_worker_hung_in_initialization_dies_at_its_deadline_without_a_supervisor`, `test_a_worker_whose_supervisor_disappears_during_initialization_still_dies_at_the_deadline` (supervisor real morto por SIGKILL), `test_limits_are_applied_before_the_job` (temporizador ≤ deadline) |
| REV-02 deadline ao aceitar o resultado | **Confirmado** | `_Channel.receive` devolvia um frame completo já no buffer antes de checar o deadline | O deadline é checado imediatamente antes de aceitar qualquer frame completo; um resultado tardio é 503 (nunca sucesso HTTP). Nada é desfeito: o que o worker persistiu (inclusive uma publicação durável) é reconciliado pela repetição idempotente | `test_a_late_result_is_never_accepted`; as repetições das §6 e M1 |
| REV-03 esgotamento na inicialização | **Confirmado** | CPU/memória antes do `ready` caíam no código de limite de entrada (422) | Antes do `ready` (nenhuma entrada não confiável vista), crash, CPU e memória são falha de inicialização: 503 retentável, contada para readiness; o limite de entrada continua distinto; a regra especial da finalização é preservada | `test_resource_exhaustion_during_initialization_is_a_retryable_startup_failure[memory|cpu]` (workers reais; 3 falhas → não pronto; recupera após um início bem-sucedido) |
| REV-04 limpeza do timeout de mutação | **Confirmado** | O L06 deixou **1 processo órfão** (PPID 1, PGID do worker morto, 51 min, comando dentro do worktree): o descendente do teste, fora do grupo do pytest porque o worker roda em sessão própria. Encerrado manualmente após o registro | Após a baseline e após cada mutante o runner procura processos cujo comando contém o caminho do worktree (o interpretador do worktree, que todo worker e descendente executa) e os mata; nada fora do worktree casa. Sobrevivente após a limpeza aborta a bateria como falha de infraestrutura. Um travamento só conta como detecção com a baseline verde da mesma execução | bateria `e10` desta rodada (§16.2) |
| REV-05 documentação | **Confirmado** | Comentário do teste de deadline com "+2 s"; "ambiente vazio"; sinal ao grupo × reap do filho; contenção por worker × agregado × sandbox; atribuição do overhead HTTP | Corrigidos no plano, nesta nota, no README, no AGENTS.md e nos comentários do código | — |
| REV-06 L02 no Linux | **Executado** | Ver §16.3 | Script `tools/engine-research/mutation/linux_l02.py` e workflow estreito `Engine Linux mutation L02` (só em push que toque os limites do worker, seu teste ou o próprio check, ou manual) | — |
| REV-07 consistência do OpenAPI | **Corrigido (autorização limitada)** | Auditoria das 12 rotas (tabela abaixo) | Declarados só os status que cada rota realmente produz, com componentes de resposta novos `Forbidden` e `InternalError` (corpo `HttpError` existente; códigos do registro); sem rota, código ou JSON Schema novos; `/v1` e versão de rascunho mantidos; contrato do Hub intacto | Protocol `declares exactly the responses each route can produce (E10-REV-07 audit)` (falha sem a correção); Engine `tests/http/test_e10_contract_audit.py` (7 testes: 413, 422 de path, 503/500 em consulta e exclusão, 500 em metadados, 403 em todas as rotas) |

**Auditoria de respostas (REV-07).** 403 (produção sem HTTPS, EXC-01) e 500 (falha inesperada) em **todas** as 12 rotas, inclusive `/health/*`; 413 em todas as operações com corpo (`complete`, `certificates/inspect` e `certificates/validate` passaram a declarar); 422 de identificador de path malformado em `GET`/`DELETE` de preparação e `GET` de validação; 503 em `GET`/`DELETE` de preparação e `GET` de validação (fila cheia, falha de armazenamento/lock). Não declarado por não ser alcançável: 503 em `policies`/`capabilities` (só sem runtime, o que o uvicorn não serve: o lifespan termina depois do tráfego), 422 em rotas sem corpo nem path, 401 em `/health/*`. `/health/ready` mantém seu 503 com corpo `Readiness`. Compatibilidade: mudança **aditiva** na descrição de respostas de `/v1` (status e códigos já existentes no registro e já emitidos pelo Engine desde a E9); não exige `/v2` nem alteração da versão de rascunho (`1.0.0-draft.1`). Consumidores que tratam `HttpError` genericamente não mudam.

**Benchmark.** As correções mudam a inicialização do worker só por um `setitimer` e um `getrlimit`/`setrlimit` a mais (microssegundos) e a aceitação do resultado por uma leitura de relógio; spawn, imports, abertura dos serviços e processamento são os mesmos. As medidas da §10 continuam representativas; não foram refeitas.

### 16.1 R22 × S06

R22 (bateria `e9`) e S06 (bateria `e10`) são **a mesma mutação** (`shutdown(wait=True)` → `wait=False` em `close()`). R22 sobreviveu às suítes da bateria `e9` (que não incluem o teste novo); o teste `test_inline_close_never_abandons_a_thread_after_the_grace_period` fecha a lacuna e S06 é detectado. Na contagem acumulada ela conta **uma vez** (como S06 detectado); R22 fica registrado como a lacuna histórica que motivou o teste.

### 16.2 Mutações desta rodada (bateria `e10`, worktree isolado, protocolo sincronizado)

- Primeira tentativa: **baseline vermelha** (a corrida SIGALRM × deadline do pai, §16 REV-01); nenhum mutante julgado. Corrigida a classificação, baseline verde (156 passed).
- Executados: os 16 mutantes cujas âncoras estão nos arquivos alterados (`worker.py`, `isolation.py`: I04–I07, L01, L03, L04 reancorado em `setitimer`, L05, L06, L08, L10–L14, S04) e os 5 novos (V01 temporizador armado só depois de abrir os serviços; V02 prazo estendido por arredondamento e folga; V03 limite provisório de CPU omitido; V04 resultado tardio aceito; V05 esgotamento na inicialização respondido como limite de entrada): **21/21 detectados**, 02:39:01–03:17:26 UTC.
- L06 continua detectado por **travamento** da suíte (baseline verde na mesma execução; o descendente do teste mantém o pipe aberto e só o deadline do pai encerra a espera).
- Limpeza (REV-04): 3 processos remanescentes do próprio worktree foram mortos após I07, V01 e L06 (sempre descendentes de testes que matam o pai); **0** processos do worktree depois da bateria.
- Mantidos sem reexecução (código e testes que os detectam inalterados): K01–K10, I01–I03, I08, L07, L09, L15, S01–S03, S06.

**Total da bateria `e10`:** 43 mutantes; 41 detectados localmente, L02 detectado no Linux (§16.3), S02 equivalente (§12.3): **42/43 detectados, 1 equivalente**.

### 16.4 Gate final da rodada (09/12/2026, uma vez, árvore estável)

`uv sync --locked`, `UV_PYTHON_PREFERENCE=only-managed`, OpenSSL e legado obrigatórios: `ruff check`, `ruff format --check` (137 arquivos) e `pyright` strict limpos; Engine **1920 passed, 0 skipped** em 356,1 s (03:17:53–03:23:50 UTC; +13 testes: 6 de REV-01..03 em `test_e10_isolation.py`, 7 em `test_e10_contract_audit.py`); Protocol **281 passed**; OpenAPI lint válido; `git diff --check` limpo.

### 16.3 L02 no Linux (REV-06)

Executado pelo workflow `Engine Linux mutation L02` (run [48220607088](https://github.com/lucasmazevedo/signport/actions/runs/48220607088)) sobre o commit `3da5ff1` (código idêntico ao do head final; o commit seguinte só altera documentação).

| Campo | Valor |
|---|---|
| Plataforma | Linux-7.0.0-1020-azure-x86_64 (glibc 2.43), runner `ubuntu-latest` |
| Python | 3.13.18 (uv, `only-managed`, `uv sync --locked`) |
| Fonte | `apps/engine/src/signport_engine/api/worker.py`, SHA-256 `7a4c1e8a…dc416d5` |
| Comando | `python -m pytest -q -rf -p no:cacheprovider tests/http/test_e10_isolation.py::test_address_space_limit_on_linux_or_production_refused_elsewhere` (OpenSSL e legado obrigatórios) |
| Baseline | exit 0, `1 passed in 3.00s` |
| Mutação | só a linha `resource.setrlimit(resource.RLIMIT_AS, (size, size))` removida (âncora única) |
| Resultado mutado | exit 1, `1 failed in 3.08s`: `Failed: DID NOT RAISE ApiError` (a alocação de 3 GiB, recusada com o limite de 2 GiB, passa sem ele) |
| Restauração | SHA-256 idêntico ao original |
| Veredito | **DETECTADO** |

Com isso a bateria `e10` fica **42/43 detectados** e 1 equivalente (S02); nenhum mutante sem veredito.

## 17. Revisão externa — rodada 2 (E10-R2-01..03)

Head revisado: `037e678` (L02 no Linux e 42/43 acumulado aceitos).

| Item | Disposição | Correção | Regressões |
|---|---|---|---|
| R2-01 classificação da inicialização | **Confirmado** | A reclassificação "antes do `ready`" cobria só a espera do `ready`, não o envio do `init` (que também roda o watchdog e detecta pipe quebrado). Agora toda a fase pré-`ready` (envio do `init` + espera) converte crash, pipe quebrado, CPU e memória em falha de inicialização (503, retentável, contada para readiness); deadline continua deadline (não contado); o comportamento pós-`ready` não muda | `test_failures_while_sending_the_init_frame_are_startup_failures[crash|memory]`: worker que nunca lê o stdin e `init` de 1 MiB (maior que o buffer do pipe), por saída imediata ou por crescimento de memória. Ambos falham sem a correção |
| R2-02 runner de mutação | **Confirmado** | `tools/engine-research/mutation/runner_support.py`: a suíte escreve em **arquivo** (um descendente em outra sessão que herdou a saída não bloqueia o runner); timeout mata o grupo e espera no máximo 30 s; limpeza mata só processos com o marcador do worktree **iniciados depois do começo da execução** (pid reciclado ou execução anterior não casa) e aborta se algum sobrevive; restauração da fonte em `finally` (timeout, falha de limpeza ou erro) com verificação de árvore idêntica; trava por worktree contra execuções concorrentes; travamento só conta como detecção se **reproduzir** numa segunda execução, com baseline verde; saída 2–5 do pytest é infraestrutura, nunca detecção | `tests/unit/test_e10_mutation_runner.py` (5 testes com processos reais: suíte travada com neto em outra sessão segurando a saída → runner limitado e neto limpo; processo do mesmo marcador iniciado antes e processo sem marcador preservados; fonte restaurada com exceção e falha se não idêntica; exclusividade; parsing de `etime`) |
| R2-03 correlation id | **Confirmado (autorização limitada)** | O Guard recusa um `X-Correlation-Id` malformado com 422 antes de qualquer rota; faltava declarar em `policies`, `capabilities`, `/health/live` e `/health/ready`. Declarado com o `Unprocessable` existente; semântica do correlation id inalterada; `/v1` e versão de rascunho mantidos; Hub intacto | Protocol (tabela exata por rota atualizada); Engine `test_422_on_every_route_for_a_malformed_correlation_id` (12 rotas) |
| Observação: import antes do deadline | **Aplicado** | O temporizador e o limite provisório de CPU são armados antes de importar `api.operations` (os imports pesados); falha ao armar responde `failed`/503. Antes do `init` o worker só lê o frame (imports leves do próprio módulo e do protocolo); um órfão nessa fase termina por EOF no stdin | coberto pelos testes de inicialização lenta/travada (§16) |

Benchmark: não refeito; só a ordem de um import e a classificação de falhas mudaram (mesmo caminho medido).

**Mutações (bateria `e10`, com o runner novo; worktree isolado e protocolo sincronizado):** só as diretamente afetadas. V01 reancorado (o bloco do temporizador mudou), V05 (classificação pré-`ready`), S04 (contagem de falhas de inicialização): **3/3 detectados**, baseline verde (158 passed, 0 processo remanescente), 1 remanescente do próprio worktree limpo após V01, fonte restaurada idêntica, 0 processos do worktree ao final (03:57 UTC). Os demais 40 resultados permanecem (código e testes que os detectam inalterados); acumulado E10 **42/43 detectados, 1 equivalente (S02)**. Não há mutante dedicado à cobertura do envio do `init` nem à ordem do import: a primeira é demonstrada pelas regressões que falham contra o código anterior (mesmo mecanismo do V05); a segunda não tem efeito observável determinístico (só antecipa o temporizador em ~0,2 s) e é registrada como melhoria sem mutante. O L02 é revalidado no Linux pelo workflow dedicado no push (o `worker.py` mudou).

**Gate final (09/12/2026, uma vez):** `uv sync --locked`, `only-managed`, OpenSSL e legado obrigatórios; `ruff check`, `ruff format --check` (138 arquivos), `pyright` strict limpos; Engine **1928 passed, 0 skipped** em 357,8 s (03:57:50–04:03:49 UTC; +8: 2 de R2-01, 1 de R2-03, 5 do runner); Protocol **281 passed**; OpenAPI lint válido; `git diff --check` limpo.

## 18. Fechamento da E10 e da P1 (merge e evidência pós-merge)

**Revisão externa:** encerrada; rodadas 1 (E10-REV-01..07, §16) e 2 (E10-R2-01..03, §17) aceitas como resolvidas, sem achado bloqueante pendente. As limitações de identificação de processos do runner de mutação (só desenvolvimento) foram aceitas como não bloqueantes; o runner fica restrito a worktrees dedicados de mutação.

**Merge:** PR #44 (`feat/engine-hardening` → `main`), squash em 09/12/2026, commit `2c0ed13ddc82d621a71af25df75bca390bbee311`. Pai único `040ca03bb580a5a879a130dde3e42a8faf72ef30` (base esperada). Head aprovado `fcb8bff80db02df5cd5cd6aa598a80d7008b6a00`; árvore do merge `1c21bea41ce00cc4f9e4828d2242f33756595283`, **idêntica** à árvore do head aprovado. Autor Lucas Azevedo com `Signed-off-by`; nenhum trailer de coautoria; sem palavras-chave de fechamento (`Refs #22, #32, #34, #35, #41`). Proteção do `main` pelo ruleset "Protect main" (deletion, non_fast_forward, pull_request), sem bypass.

**CI pós-merge em `2c0ed13`:**

| Run | Workflow | Jobs | Resultado |
|---|---|---|---|
| 48273770106 | Scaffold checks (push) | check, protocol, engine | sucesso; Engine **1928 passed** (0 skipped), Protocol **281 passed** |
| 48273770046 | Engine Linux mutation L02 (push) | l02 | sucesso; baseline 1 passed; mutado 1 failed (`DID NOT RAISE ApiError`); `restored_identical` true; worker SHA-256 `1cb3a1c5…`; **DETECTED** |

**Mutações E10 (acumulado):** 42/43 detectados, 1 equivalente (S02); L02 verificado de forma independente no Linux (antes do merge em `fcb8bff`, run 48225621847, e depois em `2c0ed13`).

**Issues:** #22, #32, #34, #35 e #41 fechadas como concluídas pelo mantenedor em 09/12/2026, referenciadas pelo commit `2c0ed13` e pelo PR #44.

**Estado da P1:** implementação concluída e verificada; critérios da §8 do plano canônico cumpridos (matriz §13). Fronteiras mantidas:

| Categoria | Conteúdo |
|---|---|
| Implementação verificada | E0–E10, testes e CI acima; OpenSSL independente no CI |
| Interoperabilidade de amostra | E8: PDFs sintéticos assinados com A1 real aprovados pelo VALIDAR; amostra, **não** homologação institucional |
| Pré-requisitos de implantação | §15 (Linux, isolamento `process`, proxy com timeouts, usuários distintos, `flock`, limites agregados e supervisão externa) |
| Gates adiados | RT/ACT e tempo confiável, LTV, A3 real, múltiplas ACs ICP-Brasil reais, trust bundle redistribuível (L08), confirmações institucionais do ITI, Adobe Reader, Q-02/Q-03, D-13, P-01..P-05 |

Riscos residuais: §14 (inalterados). Medição Linux de concorrência e memória agregada em staging: **pendente** (recomendada antes de implantação; não realizada). Release v0.1.0: preparação em `chore/prepare-v0.1.0`; **não publicada** (sem tag, release ou pacote).
