# P1 E7b — revisão complementar

Branch `feat/engine-icp-brasil`. Baseline anterior às correções: `ad1fd124e05e8680a68ede2ff54d05879a3ec2ff`. R01–R06 resolvidas. A E7b foi publicada em Draft PR para revisão externa e **não está aprovada**.

A revisão da fundação está registrada por item na [nota E7b.1](P1-E7b1-review.md). Lá, R01 a R08 cobrem:
- ordenação;
- catálogo;
- exclusão de versões anteriores;
- identidade institucional;
- autenticação atual;
- OIDs desconhecidos;
- estados legados;
- vínculo v2.

A E7b.2 usa a entrada AD-RB 1.3 do registro e compara o atributo com o hash interno da política.

| Item | Evidência e resultado |
|---|---|
| R01 | Lacuna confirmada e corrigida em `accept_policy_bundle`: uma atualização intermediária podia esquecer revogações de OIDs omitidos. Agora o catálogo acumula as revogações aceitas. `test_revocation_survives_an_intermediate_snapshot_omitting_the_oid` falhou antes da correção e passou depois. `classify_update` preserva a regra de ambiguidade para conteúdos diferentes com o mesmo `nextUpdate`. O `signingTime` é uma declaração assinada do emissor. |
| R02 | **Resolvida** com o checkpoint de aceitação normativa (emenda à ADR-0015, catálogo formato 4). A restauração isolada de um catálogo autenticado anterior, com chaves e contadores compatíveis, restaurava uma sequência anterior da LPA. Agora ela falha fechada. `test_earlier_authenticated_catalog_never_yields_an_older_usable_lpa` falhou no código anterior ("DID NOT RAISE StateIntegrityError") e passa no atual. Detalhes abaixo. |
| R03 | Lacuna temporal confirmada e corrigida em `PreparationService._complete`: a autorização inicial antecedia a espera pela lease e a montagem do CMS. Agora o Engine repete a autenticação no instante amostrado imediatamente antes da autorização de publicação, sob o mesmo lock compartilhado. `test_lpa_expiring_during_assembly_blocks_artifact_write` falhou antes e passou depois. `test_revoking_update_cannot_interleave_with_publication` chama a manutenção em outro processo antes e depois da escrita, exige recusa nos dois casos e aceita a atualização após o commit. |
| R04 | **Resolvida** com a autorização durável de publicação ([ADR-0016](../ADR-0016-durable-publication-authorization.md), schema v3). Antes, uma LPA expirada entre a escrita durável e o commit impedia a adoção, e o artefato legítimo era descartado no deadline E4. `test_durable_artifact_survives_lpa_expiry_before_recovery` falhou no código anterior (`[] == [pid]`) e passa no atual. Detalhes abaixo. |
| R05 | Os testes usam PKI sintética, relógio injetado e PDFs genéricos gerados separadamente pelo pyHanko. O cenário de revogação usa o instante de referência da PKI. A cobertura de N08 e N10 depende da verificação de vínculo na recuperação e da comparação dos atributos DER; as duas também foram detectadas em execuções individuais com as regressões correspondentes. |
| R06 | `expectation_for`, `check_cms_encoding` e `verify_signed_artifact` comparam o CMS com o registro e a preparação. A verificação independente usa `openssl cms -verify` sobre o ByteRange e `asn1parse`, com cadeia sintética. A bateria de geração e verificação passou localmente. |

## R02 — checkpoint de aceitação normativa

**Modelo de ameaça.** Um atacante com escrita no diretório de dados, mas sem as chaves:
- detectado: edita, remove ou restaura isoladamente a linha do catálogo, a do checkpoint ou ambas de forma inconsistente; copia o estado de outra instalação;
- não detectado: restaura um backup coordenado de catálogo **e** checkpoint, ou do banco inteiro, com ou sem a configuração. A mitigação é a ancoragem externa, avaliada em P1.5 e **não** implementada aqui.

**Estrutura.** `engine_meta['normative_checkpoint']` = `{doc, mac}`.
- Membros do `doc`:
  - `v`: formato 1;
  - `i`: instalação;
  - `k`: chave MAC do catálogo;
  - `g`: geração do catálogo;
  - `c`: SHA-256 do documento canônico do catálogo;
  - `n`: sequência LPA aceita (0 sem LPA);
  - `l`: hash LPA aceito.
- O MAC é HMAC-SHA256 com a subchave de metadados da chave ativa e o rótulo `normative-checkpoint\0v1\0`.

**Escrita e leitura.**
- `_write_catalog` grava o catálogo e o checkpoint na mesma transação `BEGIN IMMEDIATE`. Isso vale para toda escrita: inicialização, sincronização do keyring, rotação, rewrap, aposentadoria, aceitação de LPA e migração.
- `_verify_catalog` verifica o catálogo e então exige um checkpoint presente, autenticado e idêntico ao esperado. O checkpoint nunca é recriado: uma instalação nova sem catálogo nem checkpoint é a única forma de criar um.
- Os formatos 1–3 só são lidos dentro da transação de migração (`upgrading=True`), que os regrava como formato 4. Fora dela, a leitura falha com "predates the database schema". Na presença de checkpoint, falha com "older than its normative checkpoint".

**Testes de rollback** (`test_e7b2_rollback_publication.py`):
- escrita e vínculo; instalação nova;
- restauração isolada de checkpoint anterior; checkpoint editado; checkpoint autenticado mas inconsistente;
- checkpoint forjado sem a chave para um catálogo restaurado; checkpoint malformado; checkpoint removido; catálogo removido;
- estado copiado de outra instalação;
- crash entre e durante as escritas; aceitações concorrentes;
- rotação, rewrap, aposentadoria e reinício; processo iniciado antes da aceitação;
- upgrade de diretório E7b.1 formato 3 preservando o histórico normativo;
- formato 3 fora da migração; catálogo pré-upgrade restaurado ao lado do checkpoint.

A regressão R02 está em `test_e7b1_policy_foundation.py`. O teste de rollback coordenado em `test_e7b2_adrb.py` documenta o limite: com catálogo e checkpoint restaurados juntos, a restauração não é detectada. A restauração só do catálogo é recusada.

## R04 — autorização durável de publicação

**Decisões separadas.**
- Nova assinatura (preparação e finalização): exige contexto normativo utilizável *agora*.
- Publicação do artefato exato: decidida uma vez, registrada de forma durável.
- Reconciliação após crash: sem nova decisão normativa e sem nova assinatura.
- Consulta de concluída: inalterada.

**Estrutura.** Tabela `publication_authorizations`: `preparation_id` (PK, FK com `ON DELETE CASCADE`), `state_version`, `document`, `mac_key_id` e `mac`.
- O documento canônico contém:
  - preparação, tentativa, binding, dono da lease e versão do estado;
  - referência, SHA-256 e tamanho do artefato;
  - SHA-256 da assinatura externa e digest dos atributos assinados;
  - identificador interno da política, perfil de geração e hash do registro;
  - SHA-256, sequência e `nextUpdate` da LPA;
  - `decided_at`.
- O MAC (`publication-authorization\0v1\0`) cobre a instalação e o documento.
- A linha precisa ser a registrada pelo **último** evento `publication_authorized` da cadeia autenticada.

**Ponto de linearização.** É o commit da transação cercada que registra a transição `completing → completing` (`publication_authorized`, versão + 1) e a linha. A transação ocorre:
- sob o lock compartilhado mantido desde o claim;
- depois da verificação independente do CMS e da reautenticação normativa (R03);
- antes da escrita durável do artefato.

A aceitação de LPA exige o lock exclusivo, portanto o estado normativo não muda até o commit `completed`. `mark_completed` só aceita o artefato nomeado pela autorização da mesma tentativa.

**Matriz de crash e recuperação** (todos os casos testados):

| Caso | Resultado |
|---|---|
| A. pendente sem artefato | nova finalização exige contexto atual; LPA expirada antes da autorização não registra nada |
| B. artefato temporário incompleto | nunca adotado (E4, mantido) |
| C. autorização sem artefato | nada é reassinado; falha no deadline (parametrizado: LPA expirada e política revogada) |
| D. artefato sem autorização | nunca adotado; preservado até o deadline |
| E. artefato durável + autorização | reconciliado mesmo com LPA expirada ou evidência de revogação vencida |
| F. revogação após publicação durável | só a reconciliação daquele artefato; novas finalizações recusadas |
| G. revogação antes da publicação | retry recusado; nenhuma publicação pela decisão anterior |
| H. artefato adulterado / autorização danificada (×6) / campos divergentes (×8) | recusado, nada destruído antes do deadline |
| I/J. concluída e retry idempotente | retorna o artefato exato, sem bundle normativo |

Também testados: crash dentro da transação de autorização e durante a recuperação; recuperações concorrentes (reconcilia uma vez); limpeza concorrente; takeover que reautoriza com o contexto atual; recusa de rollback normativo atrás da autorização; vínculo à instalação; recusas no repositório (commit sem autorização, campos divergentes).

**Retenção e limpeza.** Não há janela adicional: o deadline E4 (`expires_at + grace`) continua sendo o único limite. Depois dele, a preparação falha, o artefato vira órfão descartável pela limpeza existente e a autorização é removida em cascata no purge. O rewrap reautentica a autorização com a chave ativa na mesma transação. A aposentadoria de chave conta a chave MAC da autorização como em uso.

**Compatibilidade legada.**
- A migração v3 preserva preparações, artefatos, relatórios, histórico de chaves, contadores e estado normativo.
- O Engine E6 recusa o schema v3 com "database schema is newer". O Engine E3–E4 recusa o rótulo do catálogo formato 4. O build local E7b.1 (formato 3) não reconhece o formato 4.
- Estados v1 continuam com `CONFLICT` sem transição.
- Uma preparação `completing` vinda de schema v2 não tem autorização, portanto seu artefato não é adotado (caso D). Esse estado só ocorre se um Engine anterior morrer no meio da publicação; antes do upgrade, recupere com o Engine que o criou.

**Não é carimbo do tempo.** `decided_at` é o relógio do Engine. A autorização não prova o instante da assinatura nem conformidade normativa.

## E7B-REV-07 — coerência temporal da autorização durável (revisão externa, 07/12/2026)

**Veredito: lacuna confirmada e corrigida.** O lock compartilhado fixa o *estado* normativo, mas não o *tempo*.

**Reprodução** (relógio injetado, sem `sleep`):
- `decided_at` = `nextUpdate` − 1 s: a reautenticação passa.
- Antes da transação de autorização, o relógio avança 2 s, simulando espera pelo lock SQLite, avaliação lenta ou processo suspenso.
- No código do head `d63c720`, a autorização foi commitada no instante lido sob o lock, 1 s **depois** do `nextUpdate`, e a preparação terminou `completed`.
- A lease e o deadline continuavam válidos: a recusa necessária vem do tempo normativo, não da lease.

**Proteções existentes avaliadas:**
- O lock compartilhado bloqueia a aceitação de LPA, mas não a passagem do tempo.
- O fencing, a lease e o deadline usam o instante lido sob o lock, mas nada comparava esse instante com o contexto normativo.
- A reautenticação (R03) avaliava `decided_at`, não o instante da autorização.
- O pyHanko não é chamado na transação.

**Correção:** horizonte de estabilidade mais verificação sob o lock de escrita (ADR-0016, ponto 3a).

1. `stability_horizon` (em `policies/icp_brasil/lpa.py`) é o menor instante ≥ `decided_at` em que algum predicado temporal da avaliação pode mudar de valor. As constantes consideradas:
   - LPA: `nextUpdate`, `signingTime`, ciclo de 90 dias;
   - entradas de política: início, fim e revogação;
   - todos os certificados que podem compor o caminho do signatário da LPA (bundle, assinatura da LPA, respostas OCSP, âncoras);
   - todas as datas de CRL e OCSP. Estas também recebem os deslocamentos de ±1 s da tolerância padrão do pyhanko-certvalidator, que o Engine não altera.

   Evidência ilegível falha fechada (janela vazia). Incluir constantes a mais só antecipa o horizonte. Uma recusa espúria exige que uma fronteira caia dentro do intervalo de milissegundos entre a avaliação e a transação, e um retry resolve.
2. `authorize_publication(..., decision_window=(decided_at, horizon))` exige, na mesma transação e com o mesmo instante lido sob o lock usado pelo fencing, que `decided_at ≤ instante < horizon`. Caso contrário, lança `DecisionWindowElapsed` e não grava nada: nenhum evento, nenhuma linha, mesma versão. Lease perdida tem precedência (`CONFLICT` → resultado existente).
3. O serviço então reavalia o contexto no instante atual e informa a recusa normativa precisa (`SERVICE_UNAVAILABLE` para contexto indisponível, `UNSUPPORTED_POLICY` para política revogada ou expirada). Se o contexto continuar disponível, devolve `SERVICE_UNAVAILABLE` para retry. A preparação não é destruída: com um contexto novo aceito, a mesma finalização é decidida de novo.
4. Nenhuma validação PKIX roda dentro da transação de escrita. Nenhuma migração, nenhuma mudança de contrato, nenhuma mudança na recuperação.

**Semântica temporal:**

| Tipo | Conteúdo |
|---|---|
| Comprovado | o contexto disponível em `decided_at` permanece disponível em todo `[decided_at, horizonte)`, porque o estado está fixo pelo lock e nenhuma constante comparada é cruzada; portanto vale no instante da autorização |
| Decisão operacional | o instante lido sob o lock de escrita é o instante de linearização da autorização; o commit seguinte apenas a torna durável (mesma convenção do fencing REV-19) |
| Limitações | sem garantia sobre o relógio de parede no instante do commit nem sobre a exatidão do relógio do Engine; relógio que retrocede é recusado; nada disso é carimbo do tempo confiável |

**Testes** (`test_e7b2_rollback_publication.py`, seção E7B-REV-07):
- expiração entre a reautenticação e a autorização: LPA, CRL do caminho do signatário, certificado do signatário, revogação programada da política. Todos recusados sem rastro, com lease e deadline válidos;
- atraso dentro do horizonte ainda autoriza;
- recusa seguida de nova LPA aceita completa normalmente;
- janela no repositório: −1 s, 0, 59 s, 60 s e 61 s;
- precedência da lease perdida;
- testes unitários do horizonte: primeira fronteira, a própria fronteira, tolerância igual ao padrão da biblioteca, evidência ilegível.

Na primeira versão da correção, a tolerância também era aplicada às datas da LPA, que só o Engine compara. Isso esvaziou a janela de `test_durable_artifact_survives_lpa_expiry_before_recovery` (`decided_at` = `nextUpdate` − 1 s). Corrigido: só as constantes que a biblioteca compara recebem a tolerância.

**Mutações afetadas** (worktrees isolados, restauração idêntica de `src`):
- **E7B2R:** 42 aplicadas, 40 detectadas.
  - A nova série T01–T12 foi detectada inteira: janela não verificada; janela não passada pelo serviço; sem limite inferior; limite superior inclusivo; horizonte sem evidência, sem certificados da assinatura da LPA, sem `nextUpdate` de CRL, sem datas das entradas, sem tolerância; evidência ilegível sem falha fechada; recusa sem reavaliação; horizonte reduzido ao `nextUpdate` da LPA.
  - A série A (R04) foi detectada, com A01 e A05 reancoradas.
  - A16 e A18 continuam equivalentes.
- **E7B2 (R03/R04):** 24/24.
- **Não reexecutadas:** E7B1, E3–E4, E5a/E5b e E6a/E6r.
  - As âncoras foram verificadas e continuam aplicáveis.
  - O código alterado (o caminho de `authorize_publication`, a nova função em `lpa.py` e `runtime.horizon`) não altera os controles cobertos por essas baterias.

## Evidência de execução

Ambiente: Python 3.13.18 gerenciado por uv, uv 0.13.10, pyHanko 0.38.2 e OpenSSL 4.0.3.

- Baseline reproduzida antes das correções: Engine 963 aprovados, 0 skips; Protocol 279; Ruff, formatação e Pyright strict limpos; `git diff --check` limpo.
- Após E7B-REV-07: Engine 1040 aprovados e 0 skips com as duas variáveis obrigatórias (detalhes na seção E7B-REV-07).
- Head `d63c720`: Engine 1025 aprovados e 0 skips em 133 s, com `SIGNPORT_REQUIRE_OPENSSL=1` e `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`. Protocol 279 aprovados, com o lint OpenAPI válido. Ruff, formatação e Pyright strict limpos. `git diff --check` e `git diff --cached --check` limpos.
- Os diffs de Protocol, OpenAPI, schemas, `uv.lock` e `pyproject.toml` estão vazios.
- **Histórico de commits.** O commit `feat` (geração AD-RB) já contém as regressões R02/R04, que só passam a partir do commit `fix`. Nele, 958 testes passam e 5 falham, de propósito (vermelho antes do verde):
  - `test_acceptance_state_is_part_of_the_authenticated_catalog`;
  - `test_earlier_authenticated_catalog_never_yields_an_older_usable_lpa`;
  - `test_revocation_after_durable_publication_allows_only_reconciliation`;
  - `test_durable_artifact_survives_lpa_expiry_before_recovery`;
  - `test_preparation_bound_to_an_lpa_newer_than_the_accepted_one_fails_closed`.

  O gate vale para o head do PR.
- **CI do Draft PR.** O primeiro head (`1790744`) passou no evento push. No evento pull_request, o job engine falhou uma vez em `test_concurrent_acceptances_are_serialized_and_monotonic` ("trust bundle manifest does not match the configured hash"). A causa era uma corrida **do teste**, sem efeito em produção: as três threads regravavam o mesmo diretório de trust bundle enquanto outras o liam. Agora o teste monta o trust bundle uma vez antes das threads.

## Mutações (worktrees isolados, restauração idêntica de `src` verificada)

| Bateria | Aplicadas | Detectadas | Equivalentes | Obsoletas (não aplicadas) |
|---|---|---|---|---|
| E7B2R (nova: C01–C12 checkpoint, A01–A18 autorização) | 30 | 28 | 2 (A16, A18) | — |
| E7B2 | 24 | 24 | — | M-B10 (recuperação sem contexto normativo: comportamento substituído pela ADR-0016; A10 reintroduz o defeito e é detectada) |
| E7B1 | 75 | 73 | 2 (P78, P79) | P48 (desde a revisão E7b.1) |
| E3–E4, subconjunto afetado | 14 | 14 | — | N04, N26–N28 (já obsoletas na baseline) |
| E5a | 32 | 32 | — | — |
| E5b | 29 | 29 | — | — |
| E6a | 39 | 39 | — | — |
| E6r | 12 | 12 | — | — |
| **Total** | **255** | **251** | **4** | — |

Não sobrou nenhuma mutação não equivalente sem detecção.

- **Lacunas de teste encontradas e fechadas.** Três mutações sobreviveram na primeira execução. Cada uma ganhou um teste e foi detectada na reexecução:
  - C04, checkpoint sem MAC: `test_checkpoint_forged_without_the_key_for_a_restored_catalog_is_refused`;
  - C10, upgrade aceito em toda leitura: `test_running_process_never_reads_an_earlier_catalog_format`;
  - N31, catálogo sem MAC, que no formato 4 ficou redundante com o checkpoint, mas é a única proteção durante a migração do formato 3: `test_upgrade_refuses_an_unauthenticated_format_3_catalog`.
- **Equivalentes.**
  - A16: a autorização usa a mesma chave do seu evento, na mesma transação, e o rewrap regrava ambos. Por isso, a chave dela já é contada pela cadeia de eventos.
  - A18: sem a verificação de existência, a leitura do artefato ausente levanta `StateIntegrityError("blob missing")`, que já é capturado, com o mesmo resultado.
  - P78 e P79: mesma análise da revisão E7b.1. P79 foi reancorada: o formato 4 sob o rótulo v3. O membro `v` é autenticado dentro do documento e nenhum Engine anterior conhece o formato 4.
- **Reancoradas:** B10 e B25 (E5b), P79 (E7B1). A condição de assinatura da recuperação foi separada; N08 continua aplicável.
- A15 levou 28 min até falhar, porque um teste ficou esperando o rewrap. Mesmo assim, foi detectada.
- Baterias executadas com `uv` 0.13.10 no PATH. Cada worktree registrou restauração idêntica de `src`.

## Riscos residuais

- Rollback coordenado do banco inteiro, ou de catálogo e checkpoint juntos, não é detectado (REV-02/REV-04). Mitigação: P1.5.
- A recuperação precisa rodar dentro da janela de graça E4.
- O lock invariante assume host único e filesystem local.
- A identidade do ITI ainda não foi confirmada, a interoperabilidade externa (E8/VALIDAR) não foi testada e a validação normativa (E7c) não foi implementada. Assinatura criptograficamente válida **não** é conformidade ICP-Brasil.

## Nota posterior (E8, B-01, 08/12/2026)

A remoção da condição `nextUpdate − signingTime ≤ 90 d` (decisão A) não altera o horizonte de estabilidade.

- Essa condição comparava duas constantes e nunca foi um limite temporal do horizonte.
- Os limites do horizonte continuam: `nextUpdate`, `nextUpdate − 90 d`, `signingTime`, entradas da LPA e evidências com tolerância.
- T01–T12 foram reexecutadas: 12/12 detectadas.
- Novas regressões cobrem uma LPA assinada antecipadamente: o horizonte termina no `nextUpdate`, a expiração antes da autorização é recusada e um atraso dentro do horizonte é autorizado.
