# P1 E10 — Endurecimento de segurança e gate de release do Engine

Estado: em implementação na `feat/engine-hardening` (autorizada em 08/12/2026, a partir de `main` em `040ca03`). Issues: #22 (E10), #32 (EKU), #34 (isolamento), #35 (CPU e memória), #41 (falha intermitente). Nota de arquitetura e evidência: `docs/architecture/notes/P1-E10-security-hardening.md`.

Legenda: **[R]** requisito já aprovado (plano P1 §5 E10 e §8, carry-overs E6-REV-05, E7c, E9); **[D]** decisão nova desta etapa, tomada dentro do escopo autorizado.

## 1. Requisitos canônicos

- **[R]** Plano P1 §5 E10: Hypothesis/fuzz no parser de entrada e no estado; PDFs patológicos com timeout; P95 medido de preparação e finalização para PDF de 2 MB (registrado, não prometido); documentação; ROADMAP e CHANGELOG com a evidência. Aceite: checklist da §8.
- **[R]** E7c (nota, §pendências): EKU na assinatura genérica obrigatório antes da v0.1.0, separando os perfis de signatário de documento, ICP-Brasil, LPA, TSA e AC.
- **[R]** E6-REV-05 e E9 §9: limites efetivos de CPU e memória, deadline do processamento completo e isolamento de PDFs não confiáveis em processo de trabalho (plano P1-E5-E6 §19, relação com P8).
- **[R]** E9-R2-03: o desligamento não tinha prazo rígido dentro do processo; reavaliar com dono explícito dos workers.
- **[R]** Invariantes de E3–E9 preservados (catálogo e checkpoint autenticados, envelopes, nonces, keyring, locks, rewrap, fencing, leases, recuperação, autorização durável de publicação, janela de decisão, reserva de idempotência, exportação atômica). Nenhuma rota nova. Única mudança P0, autorizada à parte (L6): declarar o 503 `SERVICE_UNAVAILABLE` já existente em `complete` e `certificates/inspect`.

## 2. Garantias existentes (antes da E10)

- Limites estruturais: 1000 páginas (percurso limitado da árvore), 64 revisões, 20 assinaturas, 10.000 campos, profundidade 32, `ENGINE_MAX_PDF_BYTES` (20 MiB), corpo HTTP limitado, JSON estrito.
- pyHanko limita a expansão de streams comprimidos (`PdfDecodeLimitError`).
- Concorrência por slots e fila limitada (E9-REV-04); sem tarefas soltas.
- Recuperação persistente após SIGKILL real (E4, E7b, E9): leases, fencing, reservas de idempotência, staging.
- O que faltava: nada limitava CPU, memória nem tempo total de um documento dentro dos limites estruturais (o parse do xref de um PDF grande acontece antes deles), e tudo rodava em threads do processo HTTP.

## 3. Modelo de ameaça

| Ameaça | Antes | Depois (E10) |
|---|---|---|
| Esgotamento de CPU por documento | thread presa até terminar | `RLIMIT_CPU` por worker (SIGXCPU, depois SIGKILL) |
| Esgotamento de memória | processo HTTP inteiro | `RLIMIT_AS` (Linux) + watchdog de RSS do pai |
| Parser travado | thread presa indefinidamente | deadline de relógio: SIGKILL do grupo de processos do worker |
| Crash nativo (segfault) | derruba o Engine | só o worker; 503 e capacidade devolvida |
| Entrada malformada | 4xx (exceto casos achados, §8) | idem, inclusive o defeito achado por Hypothesis |
| Execução arbitrária num worker comprometido | — | **não contida**: o worker tem o UID e o keyring do Engine |

Entradas não confiáveis: corpo HTTP, PDFs do storage compartilhado (escritos pelo Hub), certificados e cadeias, CMS e assinaturas em PDFs, respostas OCSP/CRL (E5c). Confiáveis: configuração do operador, bundles fixados por hash, estado autenticado.

## 4. Arquitetura de processos [D]

- **Escolha:** um worker **de uso único por operação**, de propriedade do processo HTTP, iniciado como `python -I -m signport_engine.api.worker` numa **nova sessão** (grupo de processos próprio), ambiente mínimo (só `PATH`), só fds 0–2, cwd `/`.
- **Alternativas avaliadas:**
  - pool reciclável de processos: evita ~0,3 s de spawn, mas `RLIMIT_CPU` é cumulativo por processo e um worker reaproveitado carrega estado de outra operação; descartado nesta etapa;
  - `ProcessPoolExecutor`: cancelar o `Future` não interrompe o processo, e usa pickle; descartado.
- **Custo medido:** spawn + imports + abertura dos serviços ≈ 0,25 s (P95 na §14).
- **Plataformas:** Linux é o alvo de produção (todos os limites aplicados pelo kernel). macOS é suportado para desenvolvimento: `RLIMIT_CPU` funciona, `RLIMIT_AS` não é aplicado, e o watchdog de RSS (amostrado) é o único limite de memória. Produção recusa iniciar fora do Linux.
- **Modo `inline`** (threads, sem limites): só perfis `test`/`development`, para os testes E9 que injetam relógio ou trocam serviços em processo. Produção recusa (`ENGINE_ISOLATION=process` obrigatório).

## 5. Operações isoladas e por quê

| Rota | Operação | Isolada | Motivo |
|---|---|---|---|
| POST preparations | `create-preparation` | sim | lê PDF do Hub, analisa assinaturas anteriores, certificado e cadeia |
| POST complete | `complete-preparation` | sim | verifica assinatura, monta CMS, regrava e valida o PDF, exporta |
| POST validations | `create-validation` | sim | análise completa do PDF, CMS, PKIX, rede (E5c) |
| POST certificates/inspect | `inspect-certificate` | sim | parse de DER não confiável |
| POST certificates/validate | `validate-certificate` | sim | PKIX, revogação |
| GET preparation, GET validation, DELETE | — | não | leem/alteram só estado autenticado do próprio Engine; nenhum parse de entrada não confiável |
| policies, capabilities, health | — | não | metadados |

Não há outro caminho HTTP para esses serviços: as rotas só chamam `EngineRuntime.execute`, que em produção sempre usa o worker.

## 6. IPC [D]

- stdin/stdout do worker; frames com 4 bytes de tamanho (big-endian) + JSON UTF-8 estrito (membros duplicados e NaN recusados); nunca pickle.
- Pai → worker: `init` (configuração `ENGINE_*`/`SIGNING_*` **sem** `ENGINE_SERVICE_TOKEN` nem `ENGINE_TLS_*`; nunca por argv ou environ), depois exatamente um `job` (corpo já validado contra o schema P0 + chave de idempotência + id de recurso escolhido pelo pai).
- Worker → pai: `ready`, depois exatamente um `result` (corpo JSON, ou código P0 + detalhes limitados, ou `limit: memory`). Resultado limitado a 1 MiB; estrutura validada; código fora do registro canônico vira 500.
- fd 1 do worker é redirecionado para stderr antes de qualquer import que possa imprimir.

## 7. Limites e aplicação [D]

| Limite | Variável (padrão) | Mecanismo |
|---|---|---|
| Deadline de relógio | `ENGINE_OPERATION_DEADLINE_SECONDS` (120; 5–900) | pai: SIGKILL do grupo; worker: `setitimer` até o instante absoluto da admissão, armado antes de abrir os serviços (E10-REV-01) |
| CPU | `ENGINE_WORKER_CPU_SECONDS` (60; ≤ deadline) | `RLIMIT_CPU` soft (CPU da inicialização + orçamento) → SIGXCPU; hard +1 s → SIGKILL |
| Espaço de endereçamento | `ENGINE_WORKER_MAX_ADDRESS_SPACE_MB` (4096; mínimo 1024) | `RLIMIT_AS` (Linux); `MemoryError` vira limite; a sonda de inicialização exige 64 MiB de folga e os imports pesados sob o limite |
| Memória residente | `ENGINE_WORKER_MAX_RSS_MB` (1024) | watchdog do pai a cada 50 ms (`/proc/<pid>/statm`; `proc_pid_rusage` no macOS) |
| Workers | `ENGINE_HTTP_MAX_CONCURRENCY` (4) | um worker por slot |
| Fila | `ENGINE_HTTP_MAX_QUEUE` (16), `ENGINE_HTTP_QUEUE_TIMEOUT_MS` | E9; a espera conta no deadline |
| IPC | 1 MiB (resultado), 64 MiB (job) | framing |
| Core dumps | — | `RLIMIT_CORE` 0 |
| Graça no desligamento | `ENGINE_SHUTDOWN_GRACE_SECONDS` (30) | depois, SIGKILL do grupo e reap do filho direto |

Os limites são aplicados no worker **antes** de qualquer entrada não confiável; falha ao aplicar = worker não fica `ready` = operação recusada (503). Coerência validada na configuração: deadline > `ENGINE_VALIDATION_TIMEOUT_SECONDS`; deadline + 10 s ≤ `ENGINE_IDEMPOTENCY_LEASE_SECONDS` (a lease de uma reserva sobrevive, com margem para spawn, arredondamento do relógio e kill/reap, ao worker que a detém); CPU ≤ deadline. Limites agregados do serviço (cgroups, systemd `MemoryMax`, `KillMode=control-group`) são da implantação (P8) e não são anunciados como implementados.

## 8. Deadline [D]

- **Começa** na admissão (`EngineRuntime.execute`), depois do recebimento, do parse e da validação de schema do corpo (limitados pelo tamanho do corpo; clientes lentos são responsabilidade do proxy reverso).
- **Inclui** espera na fila, spawn e inicialização do worker, processamento do PDF, criptografia, rede de revogação (orçamentos E5c preservados dentro dele), persistência, exportação do artefato e IPC.
- **Termina** quando o resultado é recebido; a preparação da resposta (validação de contrato) fica fora e é limitada.
- Nunca é reiniciado entre etapas (teste dedicado).

## 9. Persistência e término de worker

Um worker morto é um crash como os já cobertos (E4/E7b/E9): nenhuma transação SQLite atravessa PDF, criptografia ou rede; a reserva de idempotência fica (lease ≥ deadline), a identidade do recurso é preservada, a preparação reivindicada é retomada após a lease (fencing), a autorização durável de publicação e a janela de decisão são as da E7b, o staging é limpo pela recuperação. Testes matam workers reais em `after_prepared_blob`, `after_claim`, `before_publication_authorization`, `after_publication_authorized` e `after_artifact_write`. Nenhuma migração.

## 10. Falhas → registro P0 [D]

| Falha do worker | Código |
|---|---|
| CPU ou memória excedidos | limite declarado da operação: `DOCUMENT_INVALID` (preparação e validação de PDF) ou `CERTIFICATE_INVALID` (certificado) — o registro define "limits exceeded"; **finalização: `SERVICE_UNAVAILABLE`** (pode já ter efeitos duráveis; a repetição idempotente reconcilia) |
| Deadline, crash, sinal inesperado, falha de inicialização, desligamento | `SERVICE_UNAVAILABLE` (operacional, retentável) |
| IPC malformado ou acima do limite | `INTERNAL_ERROR` |
| Erro de domínio no worker | o código original (ex.: `DOCUMENT_HASH_MISMATCH`) |

Nunca sucesso, nunca veredito criptográfico. Readiness: três falhas consecutivas de **inicialização** de worker tornam `state_store` `failing` (o schema P0 só tem três checks; é a dependência mais próxima). Falhas causadas por um job não afetam readiness.

## 11. Desligamento [D]

Recusa trabalho novo imediatamente (503); operações em curso têm `ENGINE_SHUTDOWN_GRACE_SECONDS`; depois o grupo de processos de cada worker vivo recebe SIGKILL e o filho direto é colhido pela thread dona (descendentes órfãos são colhidos pelo init); nenhuma vaga é liberada antes. Em modo processo o desligamento é limitado por graça + kill + reap. O supervisor externo continua responsável por um processo HTTP que não sai (por exemplo, travado em I/O do kernel).

## 12. EKU (E10.1) [D]

| Papel | Regra |
|---|---|
| Signatário de documento (perfil genérico E5 e titular ICP-Brasil) | EKU ausente: sem restrição. Presente: precisa listar clientAuth, emailProtection, documentSigning (RFC 9336) ou anyExtendedKeyUsage. Crítico ou não. Malformado: nunca compatível |
| Signatário da LPA | regra própria e mais estrita (E7b1, inalterada) |
| AC | não passa por essa regra (só a folha) |
| TSA, respondedor OCSP | regras próprias do certvalidator/E5, inalteradas |

Aplicada na dimensão `key_usage` (`EXTENDED_KEY_USAGE_INVALID`) e antes de qualquer preparação (`CERTIFICATE_INVALID`). O conjunto é o mesmo já aprovado no avaliador normativo (E7C-REV-01). Não promove resultado PKIX inválido ou indeterminado.

## 13. Fuzzing (E10.4) [D]

Hypothesis 6.170.17 (MPL-2.0, só desenvolvimento, `exclude-newer` respeitado; dependência transitiva nova: `sortedcontainers` 2.4.0, Apache-2.0). Perfil `ci`: 60 exemplos por propriedade (25 nas lentas), derandomizado, sem banco de exemplos, sem deadline; perfil `long` (2000 exemplos, sementes aleatórias) para campanhas locais. Exemplos minimizados de defeitos achados ficam como `@example`. Sem serviço externo de fuzzing.

## 14. Benchmark (E10.5) [D]

`tools/engine-research/bench/p95.py` (ferramenta de desenvolvimento, testada; nunca no gate). PDF sintético determinístico de ~2 MB (XObject pseudoaleatório semeado); PKI sintética; SignHash RSA externo medido à parte; modos `core` (serviços em processo) e `http` (aplicação real, worker por operação, exportação); 3 de aquecimento, 40 amostras; quantis por interpolação linear. Sem limiar de latência no CI.

## 15. Critérios de aceite da E10

- EKU por papel, com testes unitários, de preparação e via HTTP.
- Worker real morto por deadline, CPU e memória; crash, IPC malformado, saturação, cancelamento, desligamento e falha de inicialização cobertos; capacidade recuperada; descendentes mortos com o grupo.
- Mortes em fronteiras persistentes recuperadas sem duplicação nem falso sucesso.
- Propriedades Hypothesis e corpus patológico verdes; contenção real de um PDF cujo parse excede o orçamento.
- Issue #41: evidência registrada, causa confirmada ou declarada não confirmada.
- P95 medido e registrado.
- Checklist P1 §8 rastreável; registro de riscos residuais; gate completo verde, sem skips.

## 16. Bloqueadores de release e gates adiados

Bloqueadores obrigatórios (fora do código desta etapa): revisão externa independente da E10; confirmação do CI Linux dos limites de memória (`RLIMIT_AS`). Gates adiados (não concluídos aqui): RT/ACT e carimbo de tempo confiável, LTV, A3 (P2), múltiplas ACs ICP-Brasil reais, trust bundle redistribuível (L08), confirmações institucionais do ITI, Adobe Reader, Q-02/Q-03, D-13, P-01..P-05.
