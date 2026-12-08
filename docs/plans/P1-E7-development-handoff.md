# P1 — E7: documento de continuidade do desenvolvimento

Data: 02/12/2026. Branch `feat/engine-icp-brasil`. Este documento permite retomar a E7 em outra máquina sem acesso à memória, aos arquivos temporários ou ao histórico de conversas da máquina original.

## Atualização — revisão E7b concluída (06/12/2026, quarta sessão)

- A E7b.2 foi implementada, e a revisão complementar (`docs/architecture/notes/P1-E7b-review.md`) resolveu R01–R06.
- **R02:** checkpoint de aceitação normativa, emenda à ADR-0015 (catálogo formato 4).
- **R04:** autorização durável de publicação, [ADR-0016](../architecture/ADR-0016-durable-publication-authorization.md); schema v3.
- Os commits da E7b.2 e da revisão final estão na branch, publicados em Draft PR contra `main` para revisão externa. O PR **não** está marcado como Ready e não há merge.
- Próximo passo: revisão externa do código publicado. E7c, E8, E9, E10 e P1.5 continuam não autorizadas.
- Comandos: `uv` 0.13.10 é obrigatório (`[tool.uv] required-version`). Se o `uv` do PATH for outro, use um binário 0.13.10 (por exemplo, `uv self update 0.13.10` ou um `uv` 0.13.10 no PATH) antes de `uv sync --locked`. As baterias de mutação usam o `uv` do PATH.
- As seções abaixo ficam como histórico.

## Atualização — revisão E7b.1 concluída (02/12/2026, segunda sessão)

- **E7B1-R01..R08 resolvidas** em commits locais sobre o checkpoint (sem push): veredictos, correções e evidências em `docs/architecture/notes/P1-E7b1-review.md`. P48 ficou obsoleta (estado da LPA movido para o catálogo autenticado, formato 3); N21 classificada como lacuna de cobertura (evidência no baseline `3b72bcb`).
- Mudanças de desenho a aprovar: estado da LPA dentro do catálogo de chaves (formato 3, que também exclui os Engines E3–E6); identidade/âncoras como constantes do build (`basis.py`); monotonicidade com coerência (revogações, `signingTime`) e limite de 90 dias [I].
- A E7b.2 segue local e **sem commit**, aguardando revisão. As seções abaixo descrevem o estado do checkpoint e ficam como histórico.

## 0. Situação em uma frase

**A E7b.1 está implementada e commitada como checkpoint de desenvolvimento, mas continua em revisão.**
- As verificações E7B1-R01 a R08 **não foram resolvidas**.
- A **E7b.2 não foi iniciada**.
- A **geração AD-RB continua desabilitada** (`generation_enabled=False` na entrada AD-RB 1.3 do registro).
- **Nada aqui é aprovação definitiva da E7b.1** nem declaração de conformidade ICP-Brasil.

## 1. Estado do projeto

| Item | Estado |
|---|---|
| `main` | `3b72bcb6eba42176d71ef35f0cbbbf798057c336` (E6, PR #5). P0 e P1 E0–E6 concluídas |
| E7a | Concluída e aprovada: decisões D-01..D-14, erratas E-1..E-8, ADR-0015 |
| E7b.1 | Implementada; checkpoint commitado; revisão pendente (§6) |
| E7b.2 | Não iniciada. Autorizada para implementação **local e sem commit** somente depois de resolver R01–R08 e passar o gate da E7b.1 (§10) |
| E7c, E8, E9, E10, P1.5 | Não autorizadas |
| PR | Nenhum aberto para a branch |

Commits da branch (sobre `3b72bcb`), que devem ser preservados:

| Commit | Mensagem |
|---|---|
| `ba5e342` | docs(engine): close P1 E6 and update implementation roadmap |
| `fd07297` | docs(engine): establish ICP-Brasil normative foundation |
| `ff28f73` | docs(engine): define AD-RB implementation and interoperability plan |
| `3c21626` | docs(engine): finalize ICP-Brasil normative decisions and policy architecture |
| checkpoint | feat(engine): establish ICP-Brasil policy foundation (P1 E7b.1) |
| checkpoint | test(engine): cover ICP-Brasil policy foundation and legacy states |
| checkpoint | docs(engine): document policy foundation and pending security review |
| checkpoint | docs(engine): record development handoff for P1 E7 (este documento e `tools/engine-research/`) |

Os SHAs dos commits de checkpoint estão em `git log`. Este documento não cita o próprio SHA.

## 2. Leitura obrigatória (fontes de verdade)

1. Regras gerais: `AGENTS.md`, `apps/engine/AGENTS.md`, `README.md`, `SPEC.md` (v2.3.1; §10 com S-1/S-2), `ROADMAP.md`.
2. ADR: `docs/architecture/ADR-0015-icp-brasil-policy-registry.md`.
3. Plano E7–E8: `docs/plans/P1-E7-E8-icp-brasil-policy-interoperability.md`. **A §21 prevalece** sobre o resto do plano.
4. Notas: `docs/architecture/notes/P1-E7a-icp-brasil-normative-foundation.md` (fatos normativos e spikes) e `docs/architecture/notes/P1-E7b1-policy-foundation.md` (implementação, testes e mutações).
5. Manifesto de fontes oficiais, com hashes: `docs/references/icp-brasil/sources.json`.
6. Planos e notas anteriores da P1, conforme necessário. Em especial:
   - `P1-E5-E6-validation-incremental-signatures.md`, para trust store, revogação estrita, E6 e o backlog da E10;
   - `P1-E5-review.md` e `P1-E6-review.md`, para equivalências de mutação.

## 3. Contexto da E7 e decisões aprovadas (resumo; texto integral no plano §20–§21)

- **D-01:** gerar somente PAdES AD-RB **1.3**:
  - OID `2.16.76.1.7.1.11.1.3`;
  - hash interno `23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60`;
  - hash do arquivo `23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd`.
  As versões 1.0 e 1.1 são apenas reconhecidas. A 1.2 foi revogada em 23/07/2025 (Nota Técnica ITI 16/2025: Filter/SubFilter com espaço final).
- **D-02:** `/Filter /PBAD_PAdES` e `/SubFilter /PBAD.PAdES`.
- **D-03:** preparação AD-RB via `PdfCMSEmbedder`, preservando os controles E2, E4 e E6. Implementação somente na E7b.2.
- **D-04 / ADR-0015:** registro imutável e versionado em código, sem downloads implícitos. O **hash interno** da PA vai no `sigPolicyHash`; o **hash do arquivo** autentica o arquivo provisionado e corresponde ao `policyDigest` da LPA.
- **D-05 / D-05b:** LPA provisionada pelo operador, autenticada e aceita de forma monotônica em estado autenticado. Rollback coordenado de todo o armazenamento não é detectado (limitação aceita).
- **D-06:** estado v1 incompatível resulta em `CONFLICT`.
- **D-07:** contratos P0 inalterados. As propostas P-01..P-05 estão no backlog.
- **D-08** (errata E-8), parâmetros de AlgorithmIdentifier:
  - SHA-2 **sem** parâmetros em `SignedData.digestAlgorithms`, `SignerInfo.digestAlgorithm` e `sigPolicyHash` (RFC 5754 §2);
  - NULL em `sha256WithRSAEncryption` (RFC 4055 §5) e no DigestInfo do PKCS#1 (RFC 8017 §9.2);
  - ESSCertIDv2 omite o SHA-256 padrão (RFC 5035).
- **D-09:** trust bundle ICP-Brasil do operador, com âncoras por política (AC Raiz v5 e v12 para a 1.3).
- **D-10:** referências temporais pelo DOC-ICP-15 **v4.0** §6.12:
  - Tdec é o `/M` declarado, fonte não confiável;
  - Tref é o instante da verificação;
  - `/M` nunca prova tempo;
  - não há afirmação de conformidade histórica sem evidência temporal.
- **D-11:** perfil de certificado ICP separado do sintético, sem enfraquecer PKIX, EKU, extensões críticas, cadeia ou revogação. `nonRepudiation` não é exigido.
- **D-12:** CPF apenas do otherName 2.16.76.1.3.1 de certificado PF.
- **D-13:** adiada (alerta de scripts, backlog da E7c).
- **D-14:** ADR-0015 criado.
- **Não implementar** confiança temporal de TSA nesta etapa.

## 4. Arquitetura da E7b.1

Pacote `apps/engine/src/signport_engine/policies/icp_brasil/`:

| Arquivo | Conteúdo |
|---|---|
| `registry.py` | Entradas imutáveis AD-RB PAdES 1.0–1.3, `check_registry`, `registry_sha256`, lookups, `generation_enabled`, `expected_policy_attribute` (DER do `sigPolicyId` a partir do registro) |
| `artifacts.py` | Parsing DER estrito de PA (RFC 3125) e LPA (`LPAv2.asn`); verificação PA × registro e LPA × registro |
| `bundle.py` | Provisionamento pelo operador (manifesto com SHA-256 fixado, arquivos exatos, limites) |
| `lpa.py` | Autenticação da LPA (sete condições do ADR-0015; CNPJ do ITI `04039532000193` no otherName 2.16.76.1.3.3) |
| `acceptance.py` | Registro `LpaAcceptance` |
| `state.py` | Status de política, classificação de atualização, aceite monotônico, contexto normativo e gates de geração e finalização |
| `binding.py` | Verificação do estado da preparação (v1/v2) na finalização e na recuperação |

Arquivos de produção modificados:
- `persistence/sqlite.py`: estado da LPA aceita em `engine_meta` (HMAC, CAS, monotonicidade, re-tag no rewrap, `key_ids_referenced`);
- `persistence/repository.py`: protocolo, com `retag_lpa_acceptance`;
- `service.py`: `check_state_policy` em `_load_prepared` e re-tag no `rewrap`;
- `state/model.py`: `preparation-state/v2`, `PolicyBinding`, `DecodedState`, `decode_state_document`.

Testes:
- `apps/engine/tests/integration/test_e7b1_policy_foundation.py` (96);
- `apps/engine/tests/integration/test_e7b1_legacy_states.py` (4; Engine anterior `3b72bcb` em subprocesso);
- `apps/engine/tests/support/icp_policy.py` (PA, LPA, signatário e bundle sintéticos).

Ferramental preservado: `tools/engine-research/` (§11).

## 5. Resultados registrados no checkpoint

| Verificação | Resultado |
|---|---|
| Ruff check / format | limpo |
| Pyright strict | 0 erros |
| Engine (`SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`) | **889 aprovados**, 0 ignorados (789 da E6 + 100 da E7b.1) |
| Protocol | **279 aprovados** |
| Dependências, `uv.lock`, `pyproject.toml`, contratos P0 | inalterados |
| Mutações E7B1 (P01–P58) | **57 detectadas**; P48 relatada como equivalente, **ainda sujeita à revisão** |
| Mutações E5a / E5b | 32/32 e 29/29 |
| Mutações E3–E4 afetadas (N08–N11, N14, N15, N18, N21, N29–N33, N35) | 14/14. N18 e N31 foram re-ancoradas; N21 é discutida na §7 |

## 6. Verificações de revisão pendentes (texto integral)

Nenhuma das verificações abaixo foi resolvida.

### E7B1-R01 — Monotonicidade da LPA

Revisar a estratégia que utiliza nextUpdate como referência de monotonicidade.

Confirmar quais campos oficiais da LPA permitem determinar sua ordem temporal.

Testar:

- Mesmo snapshot aceito novamente de maneira idempotente.
- Snapshot comprovadamente posterior.
- Snapshot comprovadamente anterior.
- Mesmo nextUpdate com conteúdo diferente.
- Datas futuras ou incoerentes.
- Atualizações concorrentes.
- Reprocessamento após crash.

Não considerar automaticamente que nextUpdate maior comprova, sozinho, a ordem oficial de publicação.

Em caso de ambiguidade, recusar substituição silenciosa.

Não inventar campos inexistentes no ASN.1 oficial.

### E7B1-R02 — Catálogo autenticado

Verificar se a existência, identidade e geração do estado normativo estão vinculadas ao catálogo autenticado principal.

Um registro protegido individualmente por HMAC não é necessariamente suficiente para detectar a substituição por outro registro anteriormente autenticado.

Testar:

- Remoção isolada da entrada da LPA.
- Substituição por registro anteriormente autenticado.
- Substituição entre instalações.
- MAC inválido.
- Catálogo ausente ou inconsistente.
- Rewrap.
- Aposentadoria de chave.
- Reinicialização após rotação.
- Crash durante atualização ou rotação.

Não reinicializar silenciosamente o histórico da LPA após perda ou inconsistência do registro.

Preservar a limitação documentada de rollback coordenado de todo o armazenamento.

### E7B1-R03 — Compatibilidade com Engine antigo

Utilizar o Engine anterior real em subprocesso, com PKI sintética.

Verificar:

- Leitura de estado v2 pelo Engine antigo.
- Engine antigo inicializado antes da ativação normativa.
- Engine antigo tentando criar novas preparações.
- Engine antigo tentando finalizar preparações legadas.
- Engine antigo tentando operar sobre catálogo atualizado.

Garantir que a futura ativação normativa não possa ser contornada por um processo antigo.

Se for necessária alteração do formato autenticado do catálogo, preservar as garantias de atualização atômica e rejeição de processos desatualizados.

Não introduzir migração estrutural SQLite sem justificativa.

### E7B1-R04 — Identidade institucional do ITI

O CNPJ institucional identificado está aprovado como referência inicial, com rastreabilidade documental.

Confirmar se o valor descrito como "por padrão" pode ser alterado por configuração.

A identidade institucional esperada em produção não deve ser arbitrariamente substituível para autenticar outro titular como ITI.

Separar:

- Identidade normativa oficial.
- Identidades sintéticas de teste.
- Âncoras oficiais.
- Âncoras sintéticas.

Não expor mecanismos de teste como configurações permissivas de produção.

Quanto ao EKU:

- Ausência não deve provocar rejeição automática.
- Presença deve ser respeitada.
- EKU incompatível deve provocar recusa.
- EKU ambíguo não deve ser presumido compatível.
- Certificado de AC não deve ser aceito como signatário da LPA.

Documentar essa interpretação como política conservadora enquanto não existir confirmação normativa específica.

### E7B1-R05 — Atualidade da autenticação

Distinguir a LPA mais recente historicamente aceita da LPA atualmente utilizável.

Confirmar que a autenticação não permanece válida somente porque nextUpdate ainda não passou.

Considerar:

- Vigência da LPA.
- Vigência do certificado signatário.
- Atualidade das evidências de revogação.
- Alterações no trust bundle.
- Alterações de configuração.
- Revogação conhecida posteriormente.
- Mudanças de chave.
- Estado desatualizado de outros processos.

Propor ou implementar reutilização segura do resultado de autenticação, sem cache permissivo ou prazo arbitrário.

Não introduzir downloads implícitos.

Testar expiração da evidência de revogação antes de nextUpdate da LPA.

Garantir que a futura preparação e finalização consultem a disponibilidade normativa atual.

### E7B1-R06 — Políticas desconhecidas na LPA

Distinguir:

- Entrada desconhecida numa LPA autenticada.
- Política desconhecida solicitada pelo cliente.
- Entrada conhecida com hash incorreto.
- Entrada duplicada ou ambígua.
- Estrutura inválida.

Uma política futura não suportada não deve ser autorizada automaticamente.

Entretanto, uma entrada desconhecida, legítima e não relacionada à política utilizada não deve necessariamente invalidar toda a LPA.

Adicionar teste com uma política futura sintética que não interfere com a AD-RB suportada.

Preservar validação estrutural estrita.

### E7B1-R07 — Estados v1

O comportamento atual é transitório e não pode chegar à versão publicada.

Antes de habilitar E7b.2:

- AD-RB desabilitada deve recusar novas preparações com esse rótulo.
- AD-RB indisponível deve recusar explicitamente.
- Estados v1 incompatíveis devem retornar CONFLICT na finalização.
- Recuperação não pode publicar um artefato legado como AD-RB.
- Consulta e cancelamento devem continuar possíveis.
- Artefatos já concluídos devem permanecer imutáveis.
- Nenhum atributo congelado pode ser regenerado.

Não permitir downgrade silencioso para PAdES genérico.

### E7B1-R08 — Estado v2

Confirmar a consistência entre todos os campos normativos vinculados ao estado autenticado.

Testar combinações divergentes de:

- policy_id.
- Coluna policy.
- policy_internal_id.
- OID.
- Versão.
- Hash normativo.
- Hash do arquivo.
- Algoritmo.
- generation_profile.
- Contexto da LPA.

Verificar que a política esperada é reconstruída de fonte independente do CMS congelado.

Alterações em entradas não relacionadas do registro não devem invalidar preparações legítimas sem necessidade.

### Decisões normativas pendentes (orientação da revisão)

Preservar integralmente a seção 21.3 do plano (reproduzida na §8).

Separar:

- Requisitos normativos comprovados.
- Interpretações técnicas.
- Decisões internas do SignPort.

Para geração, verificar disponibilidade normativa na preparação e na finalização.

Para validação, não utilizar /M como prova temporal.

Não presumir invalidez retroativa de política revogada.

Não afirmar conformidade histórica sem evidência temporal apropriada.

Preservar a decisão de não implementar confiança temporal da TSA nesta etapa.

## 7. Pendências de mutação

### P48 (verificação de instalação do estado da LPA)

O que foi constatado:
- a mutação remove a comparação `doc["i"] != self._instance_id` em `_lpa_doc`;
- uma cópia do estado de aceitação vinda de outra instalação já é recusada pela verificação do MAC, porque as subchaves de metadados são vinculadas à instalação (REV-02);
- por isso, P48 foi relatada como equivalente.

**Pendente:** confirmar a equivalência em todos os caminhos relevantes:

- Leitura.
- Atualização.
- Rewrap.
- Recuperação após crash.
- Rotação e aposentadoria de chaves.
- Cópia entre instalações.
- Catálogo ausente ou corrompido.

### N21 (chaves ausentes do keyring)

O que foi constatado:
- N21 remove a recusa `if missing:` em `verify_key_registry`;
- ela sobreviveu na reexecução das mutações E3–E4 afetadas;
- confirmei que **também sobrevive no baseline E6 `3b72bcb`**, sem código da E7b.1. Portanto, não foi introduzida pela E7b.1;
- causa: no teste existente, a verificação do catálogo (REV-15, E5b) recusa antes com mensagem equivalente;
- a verificação de produção existia e funciona: é a única proteção no cenário de rotação sem rewrap, em que o catálogo autenticado pela chave nova verifica normalmente;
- adicionei `test_keys_still_sealing_data_must_stay_configured_after_rotation`, que detecta N21.

**Pendente:** esclarecer formalmente se N21 representava defeito de produção ou apenas lacuna de cobertura. A evidência atual indica lacuna de cobertura anterior à E7b.1. Preservar o teste de rotação sem rewrap.

## 8. Seção 21.3 do plano (texto integral)

> ### 21.3 Pendências submetidas à revisão (não aplicadas)
>
> - Regra detalhada do período de assinatura da PA na RB sem carimbo (Tdec e Tref contra o período; E7c).
> - Identidade do ITI na LPA: o CNPJ 04.039.532/0001-93 vem do otherName do certificado oficial observado e é corroborado pela página oficial do ITI (licitações e contratos → PNCP); confirmação formal com o ITI recomendada antes da E8.
> - EKU do certificado da LPA: recusar EKU presente que não inclua `clientAuth`, `emailProtection` ou `anyExtendedKeyUsage` (perfil de assinatura do DOC-ICP-04 7.1.2.4 f) [I].

## 9. Riscos residuais conhecidos

- **Rollback coordenado:** um rollback de todo o diretório de dados junto com a configuração provisionada não é detectado (ADR-0015; REV-02/REV-04). A ancoragem externa fica para a P1.5.
- **Comportamento transitório de v1:** estados v1 rotulados `icpbr-pades-rb` ainda finalizam como PAdES genérico (F-01), enquanto a geração AD-RB está desabilitada. Isso não pode chegar à versão publicada (R07).
- **LPA vinculada só ao próprio MAC:** o estado da LPA não está vinculado ao catálogo principal de chaves (R02).
- **Monotonicidade:** depende de `nextUpdate` (R01).
- **Autenticação reavaliada a cada uso:** não há reutilização segura definida (R05).
- **LPA inteira recusada por entrada divergente:** uma divergência numa entrada conhecida recusa a LPA inteira; entradas desconhecidas são ignoradas (R06).
- **Identidade, EKU e âncoras parametrizáveis na API Python:** `expected_cnpj` e `anchors` são parâmetros das funções, para os testes sintéticos. Não existe configuração de ambiente que os altere, mas isso precisa ser revisado (R04).
- **Configuração do Engine:** o provisionamento ainda não está integrado (E7b.2).
- **Atualização obrigatória da LPA:** o operador precisa atualizar a LPA a cada no máximo 90 dias.

## 10. Escopo futuro da E7b.2

Autorizado para implementação **local** somente depois de resolver R01–R08 e concluir o gate da E7b.1. Deve permanecer **sem commit até revisão**:

- Integração do provisionamento normativo com a configuração do Engine.
- Geração AD-RB 1.3 via PdfCMSEmbedder.
- Filter PBAD_PAdES e SubFilter PBAD.PAdES.
- Quatro atributos CMS assinados conforme política aprovada.
- Codificação ASN.1 conforme regras aprovadas.
- Persistência de preparation-state/v2.
- Verificação independente de OID e hash normativo.
- Atualidade normativa na preparação e finalização.
- Recuperação segura.
- Assinaturas incrementais e mistas.
- Preservação de E0–E6.
- Verificação independente com OpenSSL.
- Testes de concorrência, persistência e recuperação.
- Testes de mutação.

## 11. Material fora do código de produção

| Material | Onde está | Observação |
|---|---|---|
| Baterias de mutação E3–E4, E5a/b/c, E6a/b/r e E7b1 | `tools/engine-research/mutation/` | Portáveis (`MUT_ENGINE`, `MUT_BACKUP`, `MUT_ROOT`); runner `run_battery.sh` |
| Spikes S2–S6 | `tools/engine-research/spikes/` | Os que exigem artefatos oficiais leem `SIGNPORT_ICP_ARTIFACTS` |
| Artefatos oficiais (PA, LPA, `.p7s`, raízes, normas) | **não versionados** (L08) | Baixar com `tools/engine-research/fetch_official_artifacts.py <dir fora do repo>`; os hashes são conferidos contra `sources.json` |
| PDF gerado pelo spike S3, logs, worktrees, venvs, bancos locais | **não transferidos** | Regenerar executando os scripts |
| Sondas ad hoc da E6 (scripts `probe_*`, `scan`) | **não preservadas** | Descartáveis; os resultados estão nas notas da E6 |
| Memória e preferências da sessão | **não transferidas** | O contexto necessário está neste documento |

Nenhum segredo, certificado real, chave privada, PFX/P12 ou dado pessoal foi usado ou preservado.

## 12. Preparação do ambiente em outra máquina

Pré-requisitos:
- Git com histórico completo; os testes legados precisam dos commits `9dfa036` e `3b72bcb`;
- uv 0.13.10;
- OpenSSL CLI;
- rsync (mutações);
- Node.js + pnpm (Protocol).

```bash
git clone https://github.com/lucasmazevedo/signport.git
cd signport
git switch feat/engine-icp-brasil
git fetch origin main                     # garante 3b72bcb e 9dfa036 para os testes legados
cd apps/engine
uv python install                          # Python 3.13.18 (.python-version)
uv sync --locked
cd ../../packages/protocol && pnpm install --frozen-lockfile && cd ../..
```

## 13. Gate (baseline esperada: Engine 889, Protocol 279)

```bash
cd apps/engine
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pyright
SIGNPORT_REQUIRE_OPENSSL=1 SIGNPORT_REQUIRE_LEGACY_ENGINE=1 uv run --locked pytest -q -ra
cd ../../packages/protocol && pnpm test && cd ../..
git diff --check
```

Mutações, somente quando a lógica de produção mudar:

```bash
tools/engine-research/mutation/run_battery.sh e7b1
tools/engine-research/mutation/run_battery.sh e5a
tools/engine-research/mutation/run_battery.sh e5b
tools/engine-research/mutation/run_battery.sh e3e4 N08 N09 N10 N11 N14 N15 N18 N21 N29 N30 N31 N32 N33 N35
```

## 14. Como retomar

1. Confirmar a branch, o HEAD igual ao remoto e o working tree limpo; executar o gate da §13.
2. Ler as fontes da §2 e este documento.
3. Resolver E7B1-R01 a R08 e as pendências de P48 e N21, separando requisito normativo, interpretação e decisão interna.
4. Reexecutar as mutações afetadas e o gate. Commits locais das correções da E7b.1 estão autorizados.
5. Iniciar a E7b.2 localmente, **sem commit** até revisão.

Regras de Git:
- Conventional Commits, `git commit -s`, autoria exclusiva do mantenedor, somente `Signed-off-by`;
- nenhum `Co-Authored-By` ou atribuição a agentes ou ferramentas;
- não reescrever commits publicados, não fazer force push, não fazer push na `main`;
- não abrir PR e não fazer novo push sem autorização.

Restrições: não iniciar E7c, E8, E9, E10 ou P1.5. Não usar certificados reais, não executar o VALIDAR, não alterar contratos P0 e não atualizar dependências.

Revisão E7b, gate e riscos residuais: [P1 E7b review](../architecture/notes/P1-E7b-review.md).
