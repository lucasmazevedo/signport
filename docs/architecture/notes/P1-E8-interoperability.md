# P1 E8 — Evidência de interoperabilidade ICP-Brasil (sanitizada)

Etapa: E8 (`docs/plans/P1-E8-real-certificate-interoperability.md`). Execução real em 08/12/2026, com autorização expressa do titular, e envio manual ao VALIDAR com uma segunda autorização. Esta nota contém só dados sem identificação do titular. Os PDFs assinados e os relatórios originais do VALIDAR foram revisados externamente, mas **não entram no Git** porque contêm dados do titular. Os relatórios ficam sob guarda privada do titular.

A aprovação vale **para as amostras verificadas**. Não é homologação institucional do SignPort nem declaração de conformidade integral ICP-Brasil (SPEC §§27–28).

## 1. Escopo e metodologia

Foram avaliadas cinco dimensões separadas:
1. integridade criptográfica;
2. PKIX;
3. avaliação normativa do SignPort (E7c);
4. aceitação pelo VALIDAR;
5. homologação institucional (fora de escopo).

| Caso | O que foi feito |
|---|---|
| **E8-R01** | Assinatura AD-RB 1.3 sobre um PDF sintético de texto fixo, sem finalidade contratual. |
| **E8-R02** | Segunda assinatura incremental sobre o PDF da R01: nova preparação, novo campo, nova confirmação e nova assinatura bruta. |

Fluxo de cada caso:
- processo A prepara;
- um processo signatário externo assina;
- processo B, um processo novo, finaliza;
- verificação independente (OpenSSL e checagens sem pyHanko);
- validação pelo Engine;
- envio manual ao VALIDAR.

## 2. Código e ferramentas

- **Engine** `0.1.0.dev0`, base `main` `0bdc895` mais o commit documental `0d566c4` e alterações locais ainda não commitadas na hora da execução: correção B-01, harness, backend Keychain e testes.
- **Identidade reproduzível do código usado nos experimentos reais** (árvores git calculadas do working tree no momento da execução; registro original, preservado):

| Árvore | Hash |
|---|---|
| `apps/engine/src` | `f0d7213e559b8ab3131f2cd3dea926f58d9d5951` |
| `tools/engine-research/interop` | `818f7671a619067d0f1185ba0a2e049a89ac1d17` |
| `apps/engine/tests` | `e961c5e5d139b78214a33b9c78f41a79484e0ee4` |

  O head `57eb2b4` (primeira publicação do PR #8) continha exatamente essas três árvores. A revisão posterior está registrada na §9.
- **Versões:** Python 3.13.18, pyHanko 0.38.2, pyhanko-certvalidator 0.33.0, cryptography 50.0.2, OpenSSL 4.0.3, macOS 26.6.2, Swift 6.3.2.
- **VALIDAR:** Verificador de Conformidade 2.33.2, Validador de Documentos 3.5.5. Fonte de verificação declarada no relatório: **Offline**.

## 3. Provisionamento oficial (sem bypass)

- Artefatos conferidos pelos SHA-256 pinados em `sources.json`:
  - `LPA_PAdES.der`: `ffb2404d…`
  - `PA_PAdES_AD_RB_v1_3.der`: `23da544a…`
  - AC Raiz v5 e v12: `5bd85f21…` e `ce6c66c7…` (arquivos PEM publicados)
- `LPA_PAdES.p7s` autenticada pelo Engine, verificando:
  - assinatura CMS;
  - identidade institucional (CNPJ do ITI);
  - papel do signatário;
  - cadeia AC Presidência da República v5 → AC Raiz v5 (âncora pinada);
  - LCRs baixadas imediatamente antes. A LCR da AC PR v5 tinha validade observada de cerca de 6 h.
- Aceitação monotônica persistida: sequência 1, `nextUpdate` 01/01/2027. Contexto normativo `available`.
- **B-01:** a LPA oficial foi assinada em 15/09/2026, para o ciclo de 03/10/2026 a 01/01/2027. Ela era recusada pela condição `nextUpdate − signingTime ≤ 90 d` da E7B1-R01. Pela decisão A, a condição foi removida (plano E8 §6; notas E7b.1 e E7b), com:
  - fundamento no DOC-ICP-15.03 v9.1, Anexo 3, §4.3 [N];
  - sem confirmação formal do ITI;
  - os demais controles preservados.

## 4. Assinatura externa e isolamento da chave

- **Certificado:** ICP-Brasil A1 de pessoa jurídica, RSA 2048, KU `digitalSignature` e `nonRepudiation`, EKU compatível. Diagnóstico de elegibilidade: tudo `passed` (cadeia, vigência, revogação online e key usage). Identificação do titular: `not_pf`. O CPF do responsável pela PJ não é tratado como CPF do titular.
- **Cadeia aprovada localmente e pelo ITI:** AC Raiz Brasileira v5 → AC Secretaria da Receita Federal do Brasil v4 → AC SAFEWEB RFB v5 → certificado empresarial A1.
- **Backend:** macOS Keychain, através do helper `keychain_signer.swift` (Security.framework).
  - A identidade é selecionada pelo CN exato e recusada se houver zero ou várias.
  - A assinatura usa `SecKeyCreateSignature` com `rsaSignatureDigestPKCS1v15SHA256` sobre o digest pré-calculado, ou seja, **sem segundo hash**.
  - **A chave privada não foi exportada:** nenhuma chamada de exportação existe no helper.
  - O processo do Engine nunca teve acesso à chave.
  - A autorização nativa do macOS foi concedida pelo mantenedor como "Permitir", sem alterar permanentemente as permissões do Keychain.
- **Binding antes de qualquer uso da chave.** O assinador recalcula a partir do documento, sem confiar no arquivo de preparação:
  - documento → PDF preparado, que é uma atualização incremental;
  - ByteRange com placeholder zerado → `messageDigest`;
  - os 4 atributos assinados → `signingCertificateV2` do certificado preparado;
  - OID e hash interno da PA provisionada;
  - SHA-256 desse conjunto deve ser igual a `signed_attributes_digest`.

  Em seguida exibe o resumo e exige a confirmação digitada `SIGN`, feita pelo mantenedor no Terminal para cada assinatura. Depois da assinatura há uma autoverificação com a chave pública.

## 5. Resultados

| | R01 | R02 |
|---|---|---|
| Arquivo | `main.signed.pdf` | `second.signed.pdf` |
| Tamanho (bytes) | 20959 | 40978 |
| SHA-256 (local = VALIDAR) | `46aef2ac87c8430edf5a949937278fa3d7b5f2d0da27e1e86eb5394a9165f391` | `8907f6c8bcb720fd12d47e8d1d9cff9a0b4b56f413bc60eb3c71e2b7bce71cd3` |
| PDF sintético de origem | `76e745c1b84a8b793d7bf8a78f1d515caf9cf454b95eee8af687386adfa5a15a` | o arquivo R01 |
| Assinaturas | 1 | 2 |

- A primeira revisão está preservada byte a byte como prefixo do PDF final.
- ByteRanges:
  - assinatura 1: `[0, 20959)`, exceto o `/Contents` dela;
  - assinatura 2: `[0, 40978)`, exceto o `/Contents` dela.

**Verificação independente**, com OpenSSL e checagens sem pyHanko, em cada assinatura (a assinatura 1 sobre a revisão preservada):
- `openssl cms -verify`: matemática da assinatura e cadeia até as raízes pinadas OK.
- ByteRange cobre o arquivo inteiro exceto `/Contents`. Padding zero. CMS destacado com um SignerInfo.
- Exatamente os atributos `contentType` (id-data), `messageDigest` (igual ao SHA-256 do ByteRange), `signingCertificateV2` (único, igual ao signatário) e `sigPolicyId` (2.16.76.1.7.1.11.1.3, com o hash **interno** da PA).
- Sem `signingTime`. DER canônico.
- digestAlgorithm SHA-256 com parâmetros ausentes. signatureAlgorithm `sha256WithRSAEncryption` com NULL.
- `/Filter /PBAD_PAdES` e `/SubFilter /PBAD.PAdES`. `/M` presente, com `:` escrito como escape octal (equivalente). `/Cert`, `/R` e `/Prop_AuthType` ausentes.

**SignPort Engine**, com revogação **online** pela política E5c. Validei o PDF final (2 assinaturas) e, separadamente, a revisão R01:
- decisão `valid` em cada assinatura;
- integridade, cobertura, cadeia, vigência, revogação, key usage, modificações e política: `passed`;
- carimbo de tempo: `not_applicable`;
- as 10 regras AD-RB 1.3 `passed` em cada assinatura (algorithm, attributes, certificate_profile, declared_time, dictionary, period, policy_hash, policy_list, signing_certificate, trust_anchor);
- sem diagnósticos.

**VALIDAR** (relatórios completos: R01 em 08/12/2026 12:53:56 BRT; R02 em 12:52:08 BRT, com 9 páginas e duas avaliações individuais):
- Assinaturas ancoradas: R01 1/1, R02 2/2.
- Em cada avaliação:
  - status Aprovado;
  - caminho de certificação Aprovado;
  - estrutura em conformidade;
  - cifra assimétrica Aprovada;
  - resumo criptográfico `true`;
  - atributos obrigatórios Aprovados;
  - nenhuma mensagem de alerta;
  - tipo Destacada;
  - política `PA_PAdES_AD_RB_v1_3.der`, ou seja, AD-RB 1.3 reconhecida explicitamente;
  - Expirado (LCR): `false`.
- **Itens com "Corretude: Valid": 15/15.** São 5 itens (`IdAaEtsSigPolicyId`, `IdContentType`, `IdAaSigningCertificateV2`, `IdMessageDigest` e `SignatureDictionary`) nas 3 ocorrências avaliadas. Os quatro primeiros são atributos CMS; `SignatureDictionary` é o dicionário PDF. A primeira assinatura aparece nos dois relatórios: são 3 avaliações, mas só **2 operações de assinatura**.
- A interface resumida classificou a R01 como assinatura eletrônica qualificada. Na R02, mostrou um aviso informativo de repetição do mesmo signatário, que não invalidou nenhuma assinatura.
- A fonte declarada pelo VALIDAR é **offline**. A verificação online de revogação foi feita pelo SignPort, localmente. Esta nota não atribui ao relatório oficial verificações que ele não apresenta explicitamente.

**Divergências:** nenhuma observada entre a verificação independente, o Engine e o VALIDAR.

## 6. Incidente no navegador (VALIDAR)

- **Sintoma.** No Chrome, o envio falhou com erro genérico. Um documento de controle apresentou o mesmo erro. A resposta veio em HTML em vez de JSON, com `ReferenceError: funcTema`. No Safari, funcionou.
- **Causa.** Não determinada. Não há evidência de defeito do Engine, e nenhuma alteração de produção foi feita.

## 7. Testes e mutações (B-01 e harness)

- **Regressões B-01** (relógio injetável, PKI sintética):
  - LPA assinada antes do ciclo é autenticada, aceita e fica com o contexto disponível;
  - os demais controles de data continuam recusando;
  - a expiração continua valendo;
  - horizonte de estabilidade, expiração antes da autorização e atraso dentro do horizonte (E7B-REV-07).
- **Harness:** 7 testes sintéticos portáveis na execução real; 16 depois da revisão da §9 (`test_e8_interop_harness.py`):
  - fluxo A → assinador → B;
  - recusas;
  - regras do diretório de trabalho;
  - assinatura incremental;
  - binding contra digest forjado, documento trocado e atributos alterados;
  - trava do modo sintético contra certificados ICP-Brasil;
  - backend Keychain com um *test double*.

  Nenhum certificado real entra nas suítes. O helper Swift real não roda na CI: só no procedimento manual da E8. Isso é cobertura sintética explícita, sem *skip*.
- **Mutações** (worktrees isolados, imports conferidos, `src` restaurado):

| Bateria | Mutações | Resultado |
|---|---|---|
| E7b.1 | P67, P68, **P69R** (reintroduz a condição removida), P70 | 4/4 |
| E7B-REV-07 | T01–T12 | 12/12 |

  A P69 original foi aposentada.

## 8. Limitações e pendências

- **Q-02** (`Adobe.PPKLite` + `ETSI.CAdES.detached`) e **Q-03** (NULL no digestAlgorithm) não executados; exigiriam implementação paralela.
- **Adobe Reader** não verificado.
- **Sem confirmação institucional formal sobre:**
  - a identidade e a rotação do signatário da LPA;
  - as impressões digitais das raízes;
  - Ed448 (456 × 448 bits).
- **Pendências técnicas:**
  - CPF após 2028;
  - confiança temporal (TSA);
  - EKU genérico obrigatório na E10;
  - `decision_window` na E9/E10;
  - D-13;
  - P-01..P-05.
- **Pendências operacionais:**
  - rollback coordenado;
  - ancoragem externa (P1.5);
  - janela de recuperação E4;
  - relógio do host;
  - falha intermitente ainda não identificada.
- **Alcance:**
  - uma amostra de um certificado e de uma AC não garante todos os documentos, certificados ou ACs;
  - a LPA atual vence em 01/01/2027;
  - a evidência do VALIDAR é de uma data e versões específicas.
- **Limpeza:** o diretório de trabalho foi removido com `cleanup` (unlink), sem garantia de apagamento físico. O certificado instalado no Keychain e as permissões não foram alterados.

## 9. Revisão externa posterior (E8-REV-01/02)

Feita depois dos experimentos. Não houve nova assinatura real, novo upload ao VALIDAR nem acesso ao certificado instalado.

- **E8-REV-01, consentimento no backend Keychain.**
  - **Defeito.** `--password-stdin` suprimia a confirmação `SIGN`, e a trava do modo sintético só existia no caminho do PKCS#12. Assim, a combinação `--keychain-cn` + `--password-stdin` permitia assinar sem a confirmação digitada.
  - **Por que não afetou os experimentos.** Nas execuções reais R01 e R02 essa combinação não foi usada: o mantenedor digitou `SIGN` no Terminal.
  - **Correção.** Antes de qualquer chamada ao helper ou acesso à chave:
    - `--password-stdin` é recusado com `--keychain-cn`, com ou sem `SIGNPORT_INTEROP_SYNTHETIC`, tanto em `sign` quanto em `export-public`;
    - a assinatura pelo Keychain exige stdin em terminal interativo.

    A confirmação `SIGN` e a autorização nativa do macOS continuam como estavam.
  - **Regressões**, com um duble portátil que registra cada chamada ao helper e um pseudo-terminal real:
    - as combinações acima são recusadas, sem nenhuma chamada ao helper;
    - assinar sem terminal é recusado;
    - qualquer resposta diferente de `SIGN` é recusada;
    - o fluxo interativo autorizado funciona;
    - uma PA estranha é recusada antes do helper.
  - **Mutações** em worktree isolado: R01a (aceitar `--password-stdin` com Keychain), R01b (dispensar o terminal) e R01c (pular a confirmação no Keychain). As 3 foram detectadas.
- **E8-REV-02, limites do binding.** O `bind()` passou a verificar também:
  - `contentType` igual a id-data;
  - atributos assinados em DER canônico;
  - algoritmo do hash da política: SHA-256 sem parâmetros;
  - `signingCertificateV2` com um único ESSCertIDv2 de SHA-256.

  OID e hash interno da PA, certificado, documento e ByteRange já eram verificados. As regressões adulteram os atributos e também o digest correspondente, o que simula um atacante que controla os arquivos de preparação. Cobrem: contentType, ordem não canônica, algoritmo da política, ESSCertIDv2, certificado estranho e ByteRange.
- **Limites declarados do harness.**
  - Ambiente local controlado.
  - **Não** é fronteira de segurança contra processos maliciosos com o mesmo UID.
  - Não implementa autorização remota autenticada.
  - Não substitui a P1.5 nem o Desktop P2.
  - Não é assinador de produção.
- **Árvores depois da revisão.** Registro separado; as da §2 continuam sendo as da execução real.

| Árvore | Hash |
|---|---|
| `apps/engine/src` | `f0d7213e559b8ab3131f2cd3dea926f58d9d5951` (inalterada: nenhuma mudança de produção) |
| `tools/engine-research/interop` | `1a4bfbb4ddbbddc15020c52f9869d9c18488a7ae` |
| `apps/engine/tests` | `3f0484428cc80bd3e508b9aba6ae7039cb9bf48d` |

  A revisão endurece controles do harness e acrescenta testes. Não invalida as evidências experimentais: o código do Engine que gerou e validou as assinaturas é o mesmo, e os controles reforçados atuam antes da chamada de assinatura.

## 10. Encerramento

E8 concluída e mergeada pelo PR #8 como `add3e83` (squash, 08/12/2026). A árvore é idêntica à do head aprovado `bf31f90`. CI pós-merge: run 48106529048, verde. Baseline: Engine 1534, Protocol 279, sem skips. Esta nota não altera retroativamente as árvores registradas nas §§2 e 9.
