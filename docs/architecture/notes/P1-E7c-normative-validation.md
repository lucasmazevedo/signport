# P1/E7c — Validação normativa ICP-Brasil (nota final)

Plano executivo: `docs/plans/P1-E7c-normative-validation.md`, que contém a matriz normativa, a matriz temporal e os rótulos [N]/[I]/[D]. Esta nota registra o que foi implementado, as revisões, as evidências e os riscos. Nenhuma conformidade ou homologação ICP-Brasil é declarada.

## O que mudou

**Módulos novos** (`src/signport_engine/policies/icp_brasil/`):
- **`evaluator.py`:** avaliador normativo AD-RB 1.3. Usa um `PolicyInput` capturado da assinatura recebida, com 14 regras e 30 códigos, e devolve uma `PolicyEvidence` que guarda todas as regras e os diagnósticos.
- **`holder.py`:** CPF do titular PF (D-12).
  - Vem só do otherName 2.16.76.1.3.1 único, lido com parser ASN.1 estrito (um wrapper `[0]` explícito, um valor DER, sem dados extras).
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

## Semântica adotada (resumo)

- **`policy = passed`:** conformidade das regras avaliadas no instante da validação. Sem carimbo não há conformidade histórica.
- **`/M`:**
  - ausente: `indeterminate`;
  - posterior a Tref ou fora da validade do certificado: `failed`.
- **Arco do OID:**
  - OID desconhecido no arco ICP: `indeterminate`;
  - fora do arco: `not_applicable`, e o resultado criptográfico permanece.
- **`expected_policy` em assinatura sem sigPolicyId:** `failed` (`POLICY_EXPECTED_ABSENT`). Substitui o `POLICY_NOT_EVALUATED` da E5.
- **Política de outro contrato:** `POLICY_UNEXPECTED`.

## Testes

| Arquivo | Testes | Cobertura |
|---|---|---|
| `tests/unit/test_e7c_evaluator.py` | 240 | matriz completa; os 30 códigos têm cenário próprio (asserção `CODES`) |
| `tests/unit/test_e7c_holder.py` | 89 | T-H01..T-H12, PJ, ambiguidade, DER malformado, `repr` |
| `tests/unit/test_e7c_trust_bundle.py` | 29 | âncoras fixadas, determinismo, recusas, limpeza, CLI, ausência de rede |
| `tests/integration/test_e7c_normative_validation.py` | 24 | ponta a ponta, múltiplas assinaturas, LPA ausente ou vencida, âncora fora da política, formatos 1 e 2, CPF fora de relatórios e logs |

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
