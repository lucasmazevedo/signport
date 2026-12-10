# P1/E7c — Validação normativa ICP-Brasil (nota final)

Plano executivo: `docs/plans/P1-E7c-normative-validation.md`, que contém a matriz normativa, a matriz temporal e os rótulos [N]/[I]/[D]. Esta nota registra o que foi implementado, as revisões, as evidências e os riscos. Nenhuma conformidade ou homologação ICP-Brasil é declarada.

## O que mudou

**Módulos novos** (`src/signport_engine/policies/icp_brasil/`):
- **`evaluator.py`:** avaliador normativo AD-RB 1.3. Usa um `PolicyInput` capturado da assinatura recebida, com 14 regras e 31 códigos, e devolve uma `PolicyEvidence` que guarda todas as regras e os diagnósticos.
- **`holder.py`:** CPF do titular PF (D-12).
  - Vem só do otherName 2.16.76.1.3.1 único, lido com parser ASN.1 estrito (um wrapper `[0]` explícito, um valor, sem dados extras).
  - H-01 (10/12/2026): o enquadramento DER (forma definida, comprimento mínimo, identificador canônico) é exigido no cabeçalho de `GeneralNames` e em cada otherName: o `[0]` do otherName, o type-id, o wrapper `[0]` e o valor. O type-id precisa ser o OID canônico (X.690 8.19.2). Falha de enquadramento resulta em AMBIGUOUS. O valor PF precisa ser OCTET STRING ou PrintableString UNIVERSAL primitivo (DOC-ICP-04 7.1.2.2 a); X.690 10.2); outra classe, forma construída ou outro tipo resulta em MALFORMED. Não é validação DER do certificado inteiro: o conteúdo de valores construídos de otherNames não relacionados, os demais GeneralNames (dNSName, directoryName etc.) e as camadas fora do SAN (extnValue, extensões e o resto do certificado) não são verificados aqui. Os bytes verificados são os do certificado: nunca `dump()` do asn1crypto, que recodifica valores cujo cabeçalho termina em 0x80.
  - Identificador PJ transforma o certificado em PJ. Só dígitos ASCII são aceitos, e o `repr` não mostra o CPF.
- **`trust_bundle.py`:** montagem do bundle `icp-brasil` pelo operador.
  - Sem rede; aceita só âncoras fixadas no build e exige o conjunto completo.
  - Manifesto determinístico, escrita com `fsync`, reserva exclusiva do destino e conferência pelo carregador do Engine.

**Alterações** (`src/signport_engine/validation/`):
- **`signatures.py`:**
  - captura do `PolicyInput` na análise única E6; o dicionário só é lido se a estrutura passou;
  - perfil `icp-brasil` por assinatura que declara política do registro (D-11);
  - âncora do caminho validado.
- **`certificate.py`:** `anchor_sha256` vem do último certificado do caminho validado pelo pyhanko-certvalidator.
- **`policy.py`:** `ICP_BRASIL_PROFILE` exige digitalSignature, proíbe keyCertSign e cRLSign, aceita qualquer EKU e exige RSA ≥ 2048.
- **`service.py`:**
  - `expected_policy` só para alvos esperados;
  - contexto normativo avaliado uma vez por relatório, somente leitura, sob o lock compartilhado, com Tref = `checked_at`;
  - `inspect` emite `icp_brasil_holder_cpf` (campo P0 existente).
- **`report.py`:** formato 2 com `policy_evidence` e `normative`; formato 1 decodificado como legado, sem evidência; decodificação estrita por formato.

**Registro e contratos:**
- `registry.py`: a 1.3 passa a declarar `Support.VALIDATION`, o que muda o hash do registro.
- Contratos P0, `pyproject.toml` e `uv.lock` inalterados.

## Revisões de subagentes

**`normative-analyst` (onda 1).** Matrizes A–E e questões abertas.
- Ficaram pendentes por não terem sido obtidos os textos oficiais:
  - DOC-ICP-04 §7.1.2 e DOC-ICP-15 §6.12 (vale a nota E7a);
  - tamanhos exatos dos campos otherName;
  - tolerância de relógio para `/M`;
  - `/M` anterior ao `revocationDate`.
- URLs das raízes v5 e v12 não foram catalogadas e não foram inventadas.

**`security-reviewer` (onda 3).** Nenhum achado crítico ou alto. Achados tratados:

| Id | Achado | Correção |
|---|---|---|
| M1 | EdDSA não tinha digest do CMS restrito: SHA-1 e MD5 passavam na regra `algorithm` | tabela `_ALGORITHMS` (família da chave e digests permitidos por OID); fora dela falha |
| L1 | `/Filter (/Adobe.PPKLite)` como string passava por nome | `/Filter` e `/SubFilter` só aceitos como `NameObject` |
| L2 | sigPolicyId em BER era aceito | recusa quando `dump(force=True) != valor` |
| L3 | OID de algoritmo não era comparado com a família da chave | família comparada |
| L4 | bundle sem `fsync`; diretório vazio criado entre a checagem e o `rename` era substituído | `mkdir` exclusivo como reserva, `fsync` de arquivos e diretórios, limpeza da reserva em falha |

Observações aceitas, sem defeito:
- Com `EXPECTED_CERTIFICATE_MISMATCH`, a evidência guardada é a do avaliador. A dimensão mostra a falha de identidade, e `SignatureResult` valida essa exceção.
- Falha do lock ou do keyring no contexto normativo aborta a validação com `SERVICE_UNAVAILABLE`, fail-closed, em vez de gerar política `indeterminate`.
- O CPF de `inspect` é estrutural e não prova a cadeia (D-12).

**`test-engineer`.** Achou dois defeitos de produção, ambos corrigidos:
- o otherName era lido sem o cabeçalho interno, então todo CPF saía como AMBIGUOUS;
- `str.isdigit()` aceitava dígitos não ASCII.

Também apontou que `Expectation(None)` casava as entradas 1.0–1.2. O `contract_id` agora é obrigatório, e entradas sem contrato nunca satisfazem a expectativa.

## Revisão externa direcionada (PR #7, head revisado `6dd9a3e`)

Fontes reverificadas pelo `normative-analyst` numa delegação única:
- DOC-ICP-04 v8.3 (Res. CG 179 consolidada; Anexo I pela Res. 211/2024);
- DOC-ICP-01.01 v6.0 (IN 35/2026);
- DOC-ICP-15 v4.0 (Res. 182/2021, pp. 25–27);
- RFC 8419.

Citadas sem nova leitura: RFC 5280, RFC 9336 e RFC 8410. Não reextraídos: DOC-ICP-15.01 2.2.3.11, DOC-ICP-15.02/15.03 e o texto da PA 1.3.

A nota E7a citava "DOC-ICP-04 v8.3 7.1.2.4 f" para o perfil. Em v8.3 o perfil está no Anexo I §1 (EKU no item 8.7, otherName no item 8.5), e as regras de otherName no 7.1.2.2 a)–h).

| Id | Veredito | Fonte | Evidência e correção |
|---|---|---|---|
| E7C-REV-01 EKU | **defeito confirmado** | [N] RFC 5280 §4.2.1.12; [N] Anexo I §1 item 8.7 (clientAuth O, emailProtection P, não crítica) | Nem o perfil `icp-brasil` (`extended_key_usage` vazio) nem o pyHanko/certvalidator (`extd_key_usage=None`, `validate_usage` sem EKU exigido) checavam EKU. Um titular só com serverAuth podia chegar a `valid`. Correção em `_certificate_profile`: EKU presente sem finalidade compatível (clientAuth, emailProtection, documentSigning, any) dá `failed`; ausente passa com diagnóstico `eku-absent`; crítico compatível passa com `eku-critical`. A regra do signatário da LPA não é estendida |
| E7C-REV-02 otherName | **defeito confirmado** | [N] DOC-ICP-04 v8.3 7.1.2.2 a)–h); Anexo I item 8.5 | O código aceitava 19–55 caracteres. Pelas regras b), c), e) e f), o layout tem 45–55. Correção: 45–55, NIS só com dígitos, órgão proibido com RG zerado. Mantidos: sem fallback para CN/Subject, sem CPF de responsável PJ, dígitos ASCII, DV e CPF fora de logs |
| E7C-REV-03 OID desconhecido | **ajustado à decisão autorizada** | [D] | OID declarado e desconhecido dá `indeterminate` em qualquer arco; antes, fora do arco dava `not_applicable`. Integridade e cadeia seguem independentes |
| E7C-REV-04 temporal | **controles suficientes; documentação corrigida** | [N] DOC-ICP-15 v4.0 §6.12.3–6.12.4, Tabelas 2–3 | Tdec = `/M`, não confiável; Tref sem carimbo = `checked_at` é [D] (D-10), não [N]. As relações de 15.01 2.2.3.11 seguem com ressalva de não reextração. `/M` × `revocationDate` coberto pela dimensão `revocation` em Tref ≥ Tdec. Só testes de fronteira foram acrescentados |
| E7C-REV-05 EdDSA | **defeito confirmado** | [N] RFC 8419 §2.3/§3.1; [N] DOC-ICP-01.01 v6.0 item 2 | A tabela aceitava Ed448 com SHA-512 ou id-shake256. Correção: Ed25519 só com id-sha512 sem parâmetros; Ed448 só com id-shake256-len (INTEGER 512); parâmetros da assinatura ausentes; variantes ph permitidas pela política dão `indeterminate` (`POLICY_ALGORITHM_UNSUPPORTED`), sem definição CMS [I]; parâmetros não capturados também dão `indeterminate` |

Revisão do `security-reviewer` sobre o diff das correções:
- nenhum fail-open;
- o baixo (parâmetros EdDSA `None` tratados como ausentes) foi corrigido;
- o médio é residual de escopo: uma assinatura **genérica** (sem sigPolicyId) de titular só com EKU serverAuth continua `valid`. O perfil genérico (E5) não verifica EKU, e a E7c não alterou a semântica E5 aprovada. Os carimbos usam certificados com EKU timeStamping, o que exige decisão própria. Fica como pendência de decisão.

Limitações:
- o par EdDSA (Ed448 com id-shake256-len) não é produzido pelo pyHanko 0.38.2, que gera id-shake256; uma assinatura Ed448 gerada pelo pyHanko é recusada pela política, conforme a RFC 8419;
- Ed448 está registrado como 456 bits no registro e como 448 bits no DOC-ICP-01.01 (discrepância a confirmar, sem efeito prático no tamanho mínimo);
- o otherName 3.1 é obrigatório só até 31/12/2028, e o CPF no `serialNumber` do Subject não é lido (D-12).

Testes e mutações da revisão:
- 27 testes ajustados à nova semântica;
- regressões novas:
  - EKU: matriz unitária e três testes ponta a ponta (serverAuth dá `invalid`; clientAuth dá `valid`; ausente dá diagnóstico);
  - layout 45–55;
  - pares e parâmetros EdDSA, variantes ph e parâmetros não capturados;
  - fronteiras temporais de ±1 s.
- Mutações R01..R09 novas e as afetadas C03, C12, C13, C14, C15, N08, N09, N11, N13, N14: **19/19 detectadas**, 76 s, `src` restaurado idêntico.
  - Testes detectores: R01 `test_eku_without_a_signing_purpose_fails_the_certificate_profile`; R02 `test_th06_too_short_value_is_malformed`; R03 `test_rev02_rg_zeros_with_an_issuer_is_malformed`; R04 `test_rev02_a_letter_in_the_nis_is_malformed`; R05 `test_declared_foreign_oid_is_indeterminate_never_not_applicable`; R06/R07 `test_edwards_algorithms_are_paired_with_their_cms_digest_and_parameters`; R08 `test_edwards_prehash_algorithms_allowed_by_the_policy_are_not_evaluable`; R09 `test_edwards_parameters_not_captured_are_not_evaluable_never_absent`.
  - Nenhuma histórica reexecutada: as correções só tocam módulos E7c (`evaluator.py`, `holder.py`; `policy.py` apenas em comentário).
- Gate final, executado uma vez:
  - Engine: **1509 passed** em 179,5 s; ruff, format e pyright strict limpos;
  - Protocol: 279 passed, OpenAPI válido; `git diff --check` limpo;
  - a falha intermitente anterior não reapareceu (logs com `-rf` preservados em todas as execuções);
  - nos 25 mais lentos, só dois testes E7c (0,94 s e 0,70 s).

## Semântica adotada (resumo)

- **`policy = passed`:** conformidade das regras avaliadas no instante da validação. Sem carimbo não há conformidade histórica.
- **`/M`:**
  - ausente: `indeterminate`;
  - posterior a Tref ou fora da validade do certificado: `failed`.
- **OID declarado e desconhecido:** `indeterminate` em qualquer arco (E7C-REV-03); o resultado criptográfico permanece na sua dimensão.
- **`expected_policy` em assinatura sem sigPolicyId:** `failed` (`POLICY_EXPECTED_ABSENT`). Substitui o `POLICY_NOT_EVALUATED` da E5.
- **Política de outro contrato:** `POLICY_UNEXPECTED`.

## Testes

| Arquivo | Testes | Cobertura |
|---|---|---|
| `tests/unit/test_e7c_evaluator.py` | 281 | matriz completa; os 31 códigos têm cenário próprio (asserção `CODES`) |
| `tests/unit/test_e7c_holder.py` | 132 | T-H01..T-H12, PJ, ambiguidade, DER malformado, `repr` |
| `tests/unit/test_e7c_trust_bundle.py` | 29 | âncoras fixadas, determinismo, recusas, limpeza, CLI, ausência de rede |
| `tests/integration/test_e7c_normative_validation.py` | 27 | ponta a ponta, múltiplas assinaturas, LPA ausente ou vencida, âncora fora da política, formatos 1 e 2, CPF fora de relatórios e logs |

Ajustados à semântica nova:
- `test_validation_reports.py`: `expected_policy` sem política; OID desconhecido;
- `test_validation_report.py`: formato desconhecido passa a ser 3;
- `test_e7b1_policy_foundation.py`: suporte do registro.

## Mutações (worktrees isolados, `src` restaurado idêntico em todas)

| Bateria | Detectadas | Duração |
|---|---|---|
| E7c (M-C01..M-C18, N01..N16) | 34/34 | 107 s |
| E5b afetadas (B14 B15 B16 B18 B29) | 5/5 | ~45 s + 40 s |
| E5c afetada (C44) | 1/1 | 36 s |
| E6b afetadas (G08 G17) | 2/2 | 17 s |

- **N02** sobreviveu na primeira rodada. Faltava teste combinando estrutura rejeitada com política declarada; o teste foi adicionado e o mutante passou a ser detectado.
- **B14** é um ramo fail-closed inalcançável pela API pública. Foi coberto por um teste direto de `_signature_result`, e a bateria e5b passou a incluir o arquivo E7c.
- **Históricas não reexecutadas:**
  - nenhuma outra tem âncora em trechos alterados pela E7c (análise por AST dos scripts, sem executá-los);
  - as 267 históricas não foram reexecutadas, conforme instrução.

## Desempenho

- O contexto normativo (reautenticação da LPA) é avaliado uma vez por relatório, e só quando alguma assinatura declara política do registro. Validações genéricas não pagam esse custo.
- O avaliador não reanalisa o PDF nem revalida o CMS: usa a análise E6 e a cadeia E5.
- Bateria E7c em cerca de 2 min; testes E7c (382) em cerca de 15 s.
- Gate completo do Engine em 176,6 s; detalhes na seção "Evidência".

## Evidência

Gate completo local, executado uma vez em 08/12/2026 com o código estável:

- **Engine:**
  - `ruff check`: sem erros; `ruff format --check`: 105 arquivos;
  - `pyright` strict: 0 erros;
  - `pytest` com `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1` e `UV_PYTHON_PREFERENCE=only-managed`: **1422 passed** em 176,6 s. A base da E7b era 1040; a E7c acrescenta 382.
  - Os testes mais lentos continuam os multiprocesso e de recuperação: SIGKILL 6,6 s, SIGSTOP 6,2 s, snapshot 4,8 s.
  - Nenhum teste E7c aparece entre os 25 mais lentos.
- **Protocol:** `pnpm run check` com Redocly válido e **279 passed**. Contratos inalterados.
- `git diff --check` limpo.

O CI do PR é registrado no relatório de entrega.

## Riscos residuais

- Sem confiança temporal: `passed` não prova o instante real da assinatura.
- O CPF de `inspect` não prova a cadeia.
- O texto oficial do DOC-ICP-04 §7.1.2 e do DOC-ICP-15 §6.12 não foi reverificado nesta rodada.
- O pareamento EdDSA × digest é interpretação da RFC 8419 [I].
- Ed448 depende do suporte do pyHanko para a integridade.
- A recuperação E4/E7b não foi alterada.
- Pendências mantidas:
  - rollback coordenado;
  - ancoragem externa (P1.5);
  - janela de recuperação E4;
  - relógio do host;
  - identidade do ITI antes da E8;
  - D-13;
  - P-01..P-05;
  - `decision_window` na E9/E10.

## Fechamento (merge) e pendências transferidas

E7c mergeada pelo PR #7 como `0bdc895` (squash, 08/12/2026). A árvore é idêntica ao head aprovado `153d7a3`. CI pós-merge: run 48083538337, verde. Baseline: Engine 1509, Protocol 279, total 1788, sem skips.

Pendências registradas na descrição do PR #7, agora versionadas aqui. Nenhuma foi implementada na E8, porque nenhuma bloqueia a E8 diretamente.

| Pendência | Destino | Observação |
|---|---|---|
| EKU na assinatura **genérica** (sem sigPolicyId) | E10, obrigatória antes da v0.1.0 | Distinguir os perfis de signatário de documento, de signatário ICP-Brasil, de signatário da LPA, de TSA e de AC. Hoje um titular só com EKU serverAuth continua `valid` no perfil genérico E5. |
| `decision_window` | Obrigatória no caminho de produção E9/E10 | — |
| Ed448: tamanho nominal 448 bits × representação de 456 bits | Confirmação com o ITI | Consistente se o tamanho for medido na chave codificada de 57 octetos (RFC 8032/8410) [I]. A integridade Ed448 depende do pyHanko (id-shake256). |
| CPF após 31/12/2028 | Revisão antes da data | Formato alfanumérico do cadastro; `holder.py` aceita hoje só dígitos ASCII. |
| D-13 | Backlog | Alerta para scripts no PDF (DOC-ICP-15.01 2.2.1.4). |
| P-01..P-05 | Propostas P0 | Exigem aprovação de contrato. |
| Rollback coordenado, ancoragem externa (P1.5), janela de recuperação E4, relógio do host | Mantidas | Sem mudança na E7c. |
| Falha intermitente não identificada | Monitorar | Uma falha numa execução de commit intermediário da E7c, não reproduzida em 4+ execuções. Manter logs `-rf` nos gates. |
