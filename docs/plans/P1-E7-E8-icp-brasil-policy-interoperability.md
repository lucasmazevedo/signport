# P1 — E7–E8: política ICP-Brasil AD-RB e interoperabilidade (plano)

Estado:
- **Aprovado em 02/12/2026** (direção arquitetural, decisões D-01..D-14 com os refinamentos da §21, erratas E-1..E-8 aplicadas, ADR-0015). A §21 prevalece sobre o texto anterior onde houver divergência.
- E7a, E7b.1 e E7b.2 concluídas e mergeadas pelo PR #6 (`a533a6c`, 08/12/2026; head aprovado `e51a891`).
- E7c autorizada em 08/12/2026 e em desenvolvimento; plano executivo em `P1-E7c-normative-validation.md`, que especializa o §16 e resolve a pendência temporal da §21.3 pela interpretação conservadora autorizada. E8 aguarda autorização específica.

Base:
- `main` em `3b72bcb` (E6 mergeada pelo PR #5; 789 testes do Engine, 279 da P0, 186 mutações detectadas).
- SPEC v2.3.1 (§§4 ENG-02/ENG-05/ENG-07, 5, 10, 13, 23 L08/L15, 27, 28), ROADMAP, ADR-0003, ADR-0013 e ADR-0014.
- Planos `P1-engine-cryptographic-core.md` (§E7–E8), `P1-E3-E6-persistence-finalization-validation.md` e `P1-E5-E6-validation-incremental-signatures.md`.
- Nota normativa `docs/architecture/notes/P1-E7a-icp-brasil-normative-foundation.md` (fonte dos fatos citados aqui, com rótulos [N] normativo, [V] verificado e [I] interpretação).
- Manifesto `docs/references/icp-brasil/sources.json`.

Versões fixadas e confirmadas no ambiente: pyHanko 0.38.2, pyhanko-certvalidator 0.33.0, asn1crypto 1.5.1, cryptography 50.0.2 e Python 3.13.18. Nenhuma dependência nova é proposta.

## 1. Contexto

A P1 precisa sair com "relatório de política" (ROADMAP, SPEC §13) e com evidência ITI conforme a §28 (E8).

Até a E6:
- o Engine produz PAdES com `/SubFilter /ETSI.CAdES.detached`, três atributos assinados (contentType, messageDigest e signingCertificateV2) e nenhum identificador de política;
- a validação reporta `policy = not_applicable` ou `indeterminate/POLICY_NOT_EVALUATED` (D4);
- nada declara conformidade.

A pesquisa da E7a mostrou que a política vigente exige mais do que o atributo de política (nota, §§2–4):
- `/Filter /PBAD_PAdES` e `/SubFilter /PBAD.PAdES` no dicionário de assinatura;
- o hash **interno** da PA no `sigPolicyHash`;
- âncoras AC Raiz v5/v12;
- restrições de algoritmo.

## 2. Objetivos

1. Gerar, pelo fluxo interrompido existente, assinaturas PAdES AD-RB conforme a PA vigente selecionada, sem alterar a garantia criptográfica (E7b).
2. Avaliar localmente a política de assinaturas PAdES ICP-Brasil, separando integridade, confiança PKIX e conformidade normativa (E7c).
3. Manter um registro de políticas imutável e versionado, com artefatos verificáveis e sem download implícito.
4. Obter evidência externa controlada com certificado ICP-Brasil real e o VALIDAR (E8), sem expor segredos nem dados pessoais no Git.

## 3. Escopo

- **E7a:** documentação, manifesto de fontes e spikes S3–S5 (concluídos, nota §7).
- **E7b:** registro de políticas (só AD-RB PAdES), geração AD-RB 1.3, dicionário PBAD, vínculo à preparação, verificação independente, persistência e recuperação.
- **E7c:** perfil de certificado ICP-Brasil, trust bundle `icp-brasil`, avaliação de política na validação, extração do titular, relatório e diagnósticos.
- **E8:** procedimento de laboratório com A1 real, OpenSSL e VALIDAR. Promoção de `validation_status` só com evidência.

## 4. Não objetivos

- AD-RT, AD-RC e AD-RA; carimbo do tempo; DSS/LTV.
- CAdES e XAdES.
- ECDSA e EdDSA, embora a PA 1.3 permita: a P0 só tem `RSA_PKCS1_V1_5`.
- Certificar documentos (o Engine nunca usa DocMDP de certificação).
- API HTTP (E9) e endurecimento (E10).
- Alterar contratos P0, OpenAPI, schemas, `uv.lock` ou `pyproject.toml` nesta etapa.
- Declarar conformidade ICP-Brasil ou homologação institucional.

## 5. Fontes normativas

Inventário completo na nota (§1) e no manifesto. As que fundamentam este plano:
- DOC-ICP-15.03 v9.1 (IN 03/2021 com IN 33/2025 e IN 34/2025): Tabelas A.1, A.14, A.15 e A.18; Anexo 2, Título 11; extensões 2.1–2.5.
- DOC-ICP-15.01 v4.0: 2.2.1.3, 2.2.1.4, 2.2.2.2, 2.2.2.3, 2.2.2.6, 2.2.3.1–2.2.3.3, 2.2.3.8, 2.2.3.10, 2.2.3.11 e 2.2.3.12.
- DOC-ICP-15.02 v4.0: perfil PAdES (signingTime e signerLocation proibidos; `/M` e `/Location`).
- DOC-ICP-15 **v4.0** (Res. CG ICP-Brasil nº 182, 18/02/2021): §6.12 referências temporais (substitui a v3.0 de 2015 como referência normativa).
- DOC-ICP-01.01 **v6.0** (IN 22/2022 consolidada, IN 35/2026): item 2, algoritmos (obrigatória por DOC-ICP-15.01 2.2.3.1 f e 2.5.1).
- DOC-ICP-12 v2.1 (Res. 172/2020): somente para carimbo do tempo (fora da E7).
- Nota Técnica ITI nº 16/2025: motivo da revogação da AD-RB PAdES 1.2.
- RFC 3125 §3.1, ETSI TR 102 272 v1.1.1, ETSI TS 101 733 v1.7.4 §5.8.1 (hash da política); RFC 5035 (ESSCertIDv2); RFC 5652; RFC 5754 §2 e RFC 4055 §5 (parâmetros de AlgorithmIdentifier); RFC 8017 §9.2 (DigestInfo); ETSI TS 102 778-3 v1.2.1 (PAdES-EPES; a ICP-Brasil substitui o SubFilter `ETSI.CAdES.detached` por `PBAD.PAdES`).
- DOC-ICP-04 v8.3: 7.1.2.2–7.1.2.4 e 7.1.4.1.
- LPA_PAdES (ciclo até 01/01/2027) e as PAs PAdES AD-RB 1.0–1.3, com hashes conferidos com os publicados pelo ITI.

## 6. Política selecionada

### 6.1 Matriz das versões PAdES AD-RB

| Critério | 1.0 | 1.1 | 1.2 | 1.3 |
|---|---|---|---|---|
| OID | 2.16.76.1.7.1.11.1 | 2.16.76.1.7.1.11.1.1 | 2.16.76.1.7.1.11.1.2 | 2.16.76.1.7.1.11.1.3 |
| Situação na LPA | vigente | vigente | **revogada em 23/07/2025** | vigente |
| Período de assinatura | até 02/03/2029 | até 02/03/2029 | até 22/10/2037 | até 22/10/2037 |
| Âncoras | AC Raiz v2 (expirada em 2023) e v5 | v2 e v5 | v5 e v12 | v5 e v12 |
| Algoritmos | RSA SHA-256/512 | RSA SHA-256/512 | RSA, ECDSA, EdDSA | RSA, ECDSA, EdDSA |
| Políticas de certificado aceitáveis | A1–A4 | conjunto vazio (sem restrição) | vazio | vazio |
| Dicionário PDF (PBAD) | sim | sim | sim | sim |
| Suporte do Engine (RSA-2048/SHA-256) | possível | possível | não (revogada) | **possível** |

### 6.2 Recomendação

**Gerar apenas AD-RB PAdES 1.3** (OID 2.16.76.1.7.1.11.1.3). Motivos:
- é a versão vigente mais recente e não revogada;
- tem o maior período de assinatura (até 22/10/2037) e âncoras atuais (v5 e v12, enquanto a v2 de 1.0/1.1 já expirou);
- o VALIDAR recomenda RB ou RT para PAdES ICP-Brasil;
- RSA-2048 com SHA-256 está entre os algoritmos permitidos.

Na validação (E7c):
- a 1.3 é avaliada por completo;
- 1.0 e 1.1 são **reconhecidas, mas não implementadas** (`indeterminate`), até que se aprove avaliá-las;
- a 1.2 é reconhecida como revogada.

Decisão D-01.

### 6.3 Requisitos obrigatórios da 1.3 (resumo; detalhes e fontes na nota §§2–5)

1. **Atributos assinados:** exatamente contentType, messageDigest, signingCertificateV2 (só o signatário, `hashAlgorithm` omitido) e sigPolicyId. Proibidos: signingTime, signingCertificate v1, signerLocation e adbe-revocationInfoArchival.
2. **sigPolicyId:**
   - OID 2.16.76.1.7.1.11.1.3;
   - `sigPolicyHash` = SHA-256 interno da PA, `23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60`, com AlgorithmIdentifier SHA-256 sem `parameters` (recomendação);
   - opcionalmente, um único qualificador `spuri` com a URL da PA.
3. **Dicionário de assinatura:** `/Type /Sig`, `/Filter /PBAD_PAdES`, `/SubFilter /PBAD.PAdES`, `/Contents` e `/ByteRange`. Sem `/Cert`, `/R` ou `/Prop_AuthType`.
4. **`SignedData.certificates`** contém o certificado do signatário.
5. **Algoritmo** sha256WithRSAEncryption com chave de pelo menos 2048 bits.
6. **Cadeia** até AC Raiz v5 ou v12. Revogação por LCR ou OCSP para a entidade final e as ACs.
7. **Data de assinatura** dentro de 23/07/2025 a 22/10/2037.

### 6.4 Questões não resolvidas

As questões Q-01 a Q-09 estão na nota (§10). As que afetam decisões:
- **Q-02:** aceitação de `/Filter /PBAD_PAdES` pelo VALIDAR e por leitores PDF;
- **Q-04:** referência temporal sem carimbo;
- **Q-06:** LPA vencida.

## 7. Decisões arquiteturais propostas (resumo; aprovação na §20)

- **Registro de políticas em código, imutável e versionado (D-04).** Um módulo `policies/icp_brasil` com entradas congeladas: OID, versão, formato, período, hash interno, hash do arquivo, URL, regras e estado de suporte. Os valores são copiados dos artefatos oficiais e cobertos por testes que recalculam o hash interno a partir de um artefato fornecido pelo operador ou pelo laboratório, nunca baixado.
- **Preparação AD-RB via `PdfCMSEmbedder` (D-03).** É a API documentada do pyHanko para controlar o dicionário de assinatura (`/Filter`). O `PdfSigner` não permite trocar o `/Filter` na 0.38.2.
- **A política fica vinculada por estado autenticado explícito (errata E-1).** O estado da preparação v2 (`signport-engine/preparation-state/v2`, AEAD) registra a identidade normativa, o perfil de geração, o hash do registro e o contexto da LPA. A finalização recalcula o atributo de política esperado a partir do registro e compara byte a byte com os atributos congelados; os bytes congelados sozinhos não bastam (validação circular). Sem migração de banco.
- **Avaliação de política própria do Engine.** O pyHanko não entende políticas. A avaliação nunca promove falha criptográfica ou estrutural (regra E5: só mantém ou rebaixa).
- **Trust bundle `icp-brasil` separado do sintético.** Carregado de diretório do operador com hash fixado (E5), sem raízes do sistema. As âncoras aceitas por política são subconjunto do bundle (D-09).
- **Contratos P0 inalterados em E7b/E7c (D-07).** Diagnósticos novos usam `Check.code`, que é livre pelo padrão `^[A-Z][A-Z0-9_]*$`. Mudanças aditivas da P0 ficam como proposta (§13).

## 8. Matriz de aderência

Estados: Implementado, Parcial, Não implementado, Não aplicável, Dependente de confirmação normativa (DCN) e Dependente de E8.

| ID | Requisito normativo | Fonte | Estado atual | Lacuna | Alteração proposta | Teste previsto |
|---|---|---|---|---|---|---|
| R-01 | Conteúdo destacado (detached) | 15.03 T11 5.2.1.1.1 | Implementado | — | — | T-G01 |
| R-02 | contentType = id-data | A.14; 15.01 2.2.1.3 c | Implementado | — | — | T-G02 |
| R-03 | messageDigest = SHA-256 do ByteRange | A.14 | Implementado | — | — | T-G03, T-X01 |
| R-04 | signingCertificateV2 só do signatário, hashAlgorithm omitido | A.14; T11 5.2.1.1.4; A.1 n.4 | Implementado (gerado); validação não implementada | Verificar "signer only" e o hash | E7c | T-G04, T-V20 |
| R-05 | sigPolicyId com OID e hash interno da PA | A.14; T11 5.2.1.1.2; A.1 n.2 | **Não implementado** | Atributo ausente; conjunto fixo em 3 | E7b: provider; bindings por política | T-G05..T-G08 |
| R-06 | Hash da PA sem `parameters` | A.1 n.3 (recomendação) | Não implementado | asn1crypto codifica NULL por padrão | E7b: `parameters: None` no sigPolicyHash | T-G09 |
| R-07 | digestAlgorithms/digestAlgorithm sem `parameters` | RFC 5754 §2 (MUST gerar ausente); A.1 n.3 | **Não conforme** (NULL presente, via asn1crypto/pyHanko) | Campos não assinados | E7b.2: recodificar só esses dois campos antes de embutir o CMS, mantendo atributos e assinatura byte-idênticos (D-08 corrigida, errata E-8) | T-G14 |
| R-08 | Qualificador único `spuri` (se usado) | A.1 n.1 | Não implementado | — | E7b: um spuri com a URL da PA | T-G10 |
| R-09 | signingTime proibido | A.14; 15.02 | Implementado (não gera) | Validação não rejeita | E7c rejeita presença | T-V12 |
| R-10 | signingCertificate v1, signerLocation e adbe-revInfo proibidos | A.14 | Implementado (não gera) | Validação não rejeita | E7c | T-V13 |
| R-11 | Sem atributos não assinados obrigatórios | T11 5.2.1.1.3 | Implementado (recusa todos) | — | Validação aceita `signatureTimeStampToken` (P) como `not_applicable` na RB | T-V14 |
| R-12 | Certificado do signatário em SignedData.certificates | T11 5.2.1.1.5 | Implementado | — | E7c verifica | T-V15 |
| R-13 | `/Filter /PBAD_PAdES` | A.18; PA ext. 2.16.76.1.8.1 | **Não implementado** (`/Adobe.PPKLite`) | pyHanko fixa o Filter | E7b via PdfCMSEmbedder (D-02, D-03) | T-G11, T-E8-02 |
| R-14 | `/SubFilter /PBAD.PAdES` | A.18; PA ext. | **Não implementado** (`ETSI.CAdES.detached`) | `signature_field.py` fixa o valor | E7b | T-G12 |
| R-15 | `/Cert`, `/R` e `/Prop_AuthType` proibidos | A.18 | Implementado (não gera) | Validação não verifica | E7c | T-V16 |
| R-16 | Algoritmo e tamanho mínimo de chave | T11 5.2.3.1.1.1–2 | Implementado (RSA-2048+/SHA-256) | — | Restrição por política no registro | T-G13, T-V17 |
| R-17 | Âncoras AC Raiz v5/v12 | T11 5.2.2.1.1 | Não implementado (só bundle sintético) | Bundle e âncoras por política | E7c (D-09) | T-C01..T-C04 |
| R-18 | Revogação LCR ou OCSP (EE e ACs) | T11 5.2.2.2 | Implementado (estrito) | — | Manter | T-R03 |
| R-19 | Período de assinatura da PA | T11 5.1 | Não implementado | Sem tempo confiável na RB | E7c: regra pelo instante de validação (D-10) | T-V18 |
| R-20 | Política vigente (não revogada) na LPA | LPA; 15.01 2.2.3.1 e | Não implementado | Snapshot da LPA | E7b/E7c (D-05) | T-P05, T-V19 |
| R-21 | Validar cada assinatura em múltiplas assinaturas | 15.01 2.2.3.8 b | Implementado (E6b) | Avaliação de política por assinatura | E7c | T-V21 |
| R-22 | Resultado aprovado/reprovado/indeterminado e identificação dos signatários | 15.01 2.2.3.10 | Parcial (valid/invalid/indeterminate) | Mapeamento documentado | E7c | T-V22 |
| R-23 | Não validar sem os dados do 2.2.3.1 | 15.01 2.2.3.3 | Implementado (ausência → indeterminate) | — | Política ausente no registro → indeterminate | T-V05 |
| R-24 | Restrições temporais Tdec/Tref | 15.01 2.2.3.11; DOC-ICP-15 v4.0 §6.12 | Não implementado | — | E7c: Tref = instante da validação; `/M` (Tdec) só como checagem de consistência (D-10 revisada, errata E-2) | T-V18 |
| R-25 | Alerta sobre scripts no PDF | 15.01 2.2.1.4 | Não implementado | Sem campo na P0 | Diagnóstico futuro (D-13) | — |
| R-26 | KU com digitalSignature; nonRepudiation opcional | DOC-ICP-04 7.1.2.4 f | Parcial (perfil sintético exige nonRepudiation) | Perfil ICP | E7c perfil `icp-brasil` (D-11) | T-C05..T-C07 |
| R-27 | otherName 2.16.76.1.3.1 (PF) | DOC-ICP-04 7.1.2.2–7.1.2.3 | Não implementado (`icp_brasil_holder_cpf` nunca emitido) | Extração | E7c (D-12) | T-H01..T-H12 |
| R-28 | PJ: CNPJ e responsável (3.3, 3.4, 3.2) | DOC-ICP-04 7.1.2.3 b | Não implementado | P0 sem campos | Proposta P0 (§13) | T-H09 |
| R-29 | DSS e artefatos PBAD | 15.03 ext. 2.2/2.4; 15.01 2.2.3.12 | Não aplicável à RB (PA sem `br_ext_dss`) [I] | — | Ler se presente (E7c, opcional) | T-V23 |
| R-30 | Aceitação no VALIDAR | SPEC §28; guia VALIDAR | Não implementado | Evidência externa | E8 | T-E8-* |

## 9. Arquitetura proposta

### 9.1 Componentes

```
src/signport_engine/policies/icp_brasil/
  registry.py     # SignaturePolicy (frozen) + POLICIES (tupla imutável) + lookup por OID/id
  adrb_pades.py   # regras da AD-RB PAdES: atributos, dicionário, algoritmos, âncoras
  evaluator.py    # PolicyEvaluator: avalia uma assinatura analisada → PolicyEvidence
  holder.py       # extração dos otherName ICP-Brasil (PF/PJ), sem inferência do Subject
  lpa.py          # (D-05) verificação offline de um snapshot de LPA fornecido pelo operador
```

Uso de cada componente:
- **`SignaturePolicy`:** id interno (`icpbr-pades-rb-1.3`), id P0 (`icpbr-pades-rb`), nome oficial, OID, versão, formato (PAdES), período de assinatura, hash interno (SHA-256), hash do arquivo PA e URL, âncoras aceitas (SHA-256 dos certificados), algoritmos e tamanho mínimo, atributos obrigatórios, proibidos e permitidos, entradas PDF obrigatórias com valores, regra de revogação e estado de suporte (`generate`, `validate`, `recognized_only`, `revoked`).
- **`CertificateProfile`:** perfil `icp-brasil`. KU digitalSignature obrigatório; nonRepudiation e keyEncipherment opcionais; keyCertSign e cRLSign proibidos; EKU conforme D-11; RSA mínimo 2048.
- **`PolicyEvidence`:** resultado por regra (passed/failed/indeterminate/not_applicable, código e referência normativa). Persistido no relatório cifrado como contexto, sem dados pessoais.
- **`NormativeValidationResult`:** não é um tipo novo. O `Check` `policy` da P0 recebe o pior resultado das regras de política, e o detalhe fica na evidência interna do relatório.

Abstrações genéricas (plugins, carga dinâmica de políticas) foram evitadas: há uma política implementada, e as demais são entradas do registro em `recognized_only`.

### 9.2 Propriedades do registro

| Propriedade | Como |
|---|---|
| Imutável e versionado | Entradas `frozen`; mudar uma entrada exige versão nova do Engine e teste que fixa o conteúdo (hash do próprio registro) |
| Reprodutibilidade | O relatório grava id interno, OID, versão e hash do registro usado |
| Políticas antigas | Entradas nunca são removidas; passam a `recognized_only` ou `revoked` |
| Atualização auditável | Mudança por PR com fonte (manifesto) e testes; nada é baixado em execução |
| Integridade dos artefatos | Os hashes do arquivo PA e do hash interno são constantes. Se o operador fornecer o arquivo, o Engine recalcula ambos e recusa divergência |
| Sem download implícito | Nenhum acesso a `politicas.icpbrasil.gov.br` em execução. `ENGINE_REVOCATION_FETCH` não cobre políticas |
| Configuração × código | Regras normativas ficam no código. Bundle de confiança e snapshot da LPA ficam em diretórios do operador com hash fixado |
| Contexto nos relatórios | `policy_registry_sha256`, id/OID/versão e resultados por regra no relatório cifrado (E5b) |
| Preparações pendentes | O vínculo é pelos bytes congelados. Uma nova versão do registro não altera preparações existentes |
| Recuperação | A recuperação reaplica a verificação de política pelo OID congelado (§11.3) |
| Versões futuras do Engine | Políticas novas entram como entradas novas. O id P0 `icpbr-pades-rb` aponta para a versão de geração atual (D-07) |

## 10. Semântica da validação

### 10.1 Separação das dimensões

As dimensões da P0 permanecem e não se misturam:
- `integrity`, `coverage` e `modifications`: E5/E6;
- `chain`, `validity_period`, `revocation` e `key_usage`: PKIX com o perfil escolhido;
- `policy`: somente regras da política;
- `timestamp`: `not_applicable` na RB.

A decisão continua sendo o pior resultado. A aprovação de política nunca transforma `invalid`/`indeterminate` em `valid`.

### 10.2 Matriz de decisão (dimensão `policy`, código em `Check.code`)

| Situação | `policy` | Código proposto | Observação |
|---|---|---|---|
| Criptografia válida e política 1.3 com todas as regras aprovadas | passed | — | `valid` só se todas as outras dimensões passarem; não é homologação |
| Assinatura válida sem sigPolicyId e sem `expected_policy` | not_applicable | `POLICY_ABSENT` | Assinatura PAdES genérica; nenhuma conformidade |
| `expected_policy` informada e sigPolicyId ausente | failed | `POLICY_EXPECTED_ABSENT` | Substitui o `POLICY_NOT_EVALUATED` da E5 |
| OID desconhecido no registro | indeterminate | `POLICY_UNKNOWN` | failed se `expected_policy` exigir outra (linha abaixo) |
| OID reconhecido, mas não implementado (AD-RB 1.0/1.1, RT/RC/RA PAdES) | indeterminate | `POLICY_NOT_IMPLEMENTED` | Nunca passed |
| OID de política revogada (1.2) | indeterminate | `POLICY_REVOKED` | Não se prova o instante de assinatura (Q-04) |
| `expected_policy` aponta outra política | failed | `POLICY_UNEXPECTED` | — |
| OID correto e hash diferente do interno (inclusive hash do arquivo LPA) | failed | `POLICY_HASH_MISMATCH` | — |
| Algoritmo de hash da política diferente de SHA-256 | failed | `POLICY_HASH_ALGORITHM_INVALID` | `parameters` NULL só gera diagnóstico (recomendação) |
| Política de outro formato (CAdES/XAdES AD-RB num PDF) | failed | `POLICY_FORMAT_MISMATCH` | — |
| sigPolicyId duplicado, com vários valores ou ASN.1 malformado | failed | `POLICY_ATTRIBUTE_INVALID` | O pyHanko pode já ter rejeitado o CMS (`integrity`) |
| Atributo obrigatório ausente (p. ex. signingCertificateV2) | failed | `POLICY_ATTRIBUTE_MISSING` | — |
| Atributo proibido presente (signingTime etc.) | failed | `POLICY_ATTRIBUTE_FORBIDDEN` | — |
| Atributo assinado não previsto na A.14 | indeterminate | `POLICY_ATTRIBUTE_UNEXPECTED` | [I], Q-05 |
| `/Filter` ou `/SubFilter` diferente do mandado | failed | `POLICY_DICTIONARY_MISMATCH` | Sujeito a D-02 |
| `/Cert`, `/R` ou `/Prop_AuthType` presente | failed | `POLICY_DICTIONARY_FORBIDDEN` | — |
| Algoritmo de assinatura ou chave fora da política | failed | `POLICY_ALGORITHM_NOT_ALLOWED` | — |
| Certificado fora do perfil normativo (KU) | `key_usage` failed; `policy` indeterminate | `POLICY_CERTIFICATE_PROFILE` | Sem dupla contagem: falha em `key_usage` |
| Cadeia não termina em âncora aceita pela política (v5/v12) | failed | `POLICY_TRUST_ANCHOR_NOT_ALLOWED` | `chain` pode ser passed no bundle; a política é mais restrita |
| Trust bundle ICP indisponível | indeterminate (`chain` também) | `POLICY_TRUST_UNAVAILABLE` | Nunca passed |
| Revogação indeterminada | `revocation` indeterminate; `policy` sem efeito extra | — | A decisão já fica indeterminate |
| Instante de validação fora do período de assinatura da PA | indeterminate após o fim; failed antes do início | `POLICY_PERIOD` | Sem tempo confiável (D-10) |
| Snapshot da LPA ausente ou vencido | indeterminate | `POLICY_LIST_UNAVAILABLE`, `POLICY_LIST_STALE` | D-05 |
| Evidência normativa insuficiente (sem PA no registro, regra não implementada) | indeterminate | `POLICY_NOT_EVALUATED` | Código da E5 mantido |
| Várias assinaturas com políticas diferentes | por assinatura | — | `expected_policy` vale para o signatário esperado (`expected_targets`, E6b); as demais são reportadas, e a decisão do documento segue a regra E6b |

### 10.3 Tempo

Referência normativa revisada (errata E-2): DOC-ICP-15 **v4.0** §6.12 (Tabelas 2 e 3) e DOC-ICP-15.01 v4.0 2.2.3.11. Tdec é o instante **declarado** pelo signatário (no PAdES, entrada `/M`; Tabela 3: fonte não confiável). Tref é o instante de verificação do certificado (carimbo do tempo, se houver; Tabela 3: confiável). Ivu vai de Tivc até min(Trc, Ttvc). Devem valer Tdec ∈ Ivu, Tref ∈ Ivu e Tdec < Tref.

- **RB sem carimbo:** Tref = instante da validação; Tref ∈ Ivu já é verificado pelas dimensões `validity_period` e `revocation` (E5).
- **`/M` presente:** Tdec ∈ Ivu e Tdec < Tref são verificados apenas como consistência da declaração; violação → `failed` (declaração incompatível com o certificado); cumprimento não prova nada sobre o instante real.
- **`/M` ausente** (P na Tabela A.18): as restrições com Tdec não podem ser avaliadas → `indeterminate`.
- **Período de assinatura da PA:** a regra detalhada (uso de Tdec e Tref contra o período) é proposta nova e fica **submetida à revisão** (§21.3), não aplicada.
- **Sem tempo confiável na RB.** `/M` e signingTime (proibido) nunca provam o instante da assinatura.
- **Instante de validação.** A RB é avaliada no instante da validação (decisão E5: atual, com a mesma regra de revogação estrita). Validade da cadeia e período da política são medidos nesse instante.
- **Conformidade histórica** (assinado quando a política e o certificado eram válidos) exige evidência temporal (AD-RT/DocTimeStamp com confiança temporal, ainda não implementada). Sem ela, o resultado é `indeterminate`.

## 11. Integração com E0–E6

### 11.1 Garantias preservadas (testes de regressão obrigatórios)

- Digest do documento original, digest do ByteRange e digest dos atributos assinados continuam distintos.
- `SHA-256(signed_attrs.dump())` é o único valor assinado, sem double hashing; RSA PKCS#1 v1.5 com SHA-256.
- Atributos congelados na preparação e nunca regenerados; assinatura verificada antes de montar o CMS; verificação independente (OpenSSL) do artefato.
- Estado cifrado imutável, CAS, fencing, idempotência e recuperação; preparações e relatórios E3–E6 intactos.
- Garantias E6: campo novo por preparação; DocMDP, FieldMDP e `/Lock` cumulativos; análise histórica única; limites.

### 11.2 Persistência

- **Errata E-1:** o estado passa a ter a versão `signport-engine/preparation-state/v2` (membros exatos, parsing estrito, AEAD inalterado e AAD inalterada) com `policy_id`, `policy_internal_id`, OID, versão, algoritmo e hash interno, hash do arquivo, `generation_profile`, hash do registro e contexto da LPA. v1 continua decodificável como v1 e nunca é reinterpretado como v2.
- A coluna `policy` continua com o id P0 e precisa ser igual a `policy_id` do estado v2 (`row_mac`).
- O estado de aceitação da LPA fica em `engine_meta` autenticado (ADR-0015). Nenhuma migração de schema SQLite é necessária. A E7c grava evidência nova apenas dentro do relatório cifrado (formato interno versionado, decisão da E7c).

### 11.3 Recuperação e preparações pendentes

- **Completar e recuperar.** `complete` e `recover` revalidam:
  - que o sigPolicyId congelado corresponde a uma entrada `generate` do registro do Engine em execução (OID, hash interno e algoritmo);
  - que o dicionário do PDF preparado tem os valores mandados.
  Divergência resulta em `StateIntegrityError`, que falha fechado.
- **Preparações anteriores à E7b** (estado v1 rotulado `icpbr-pades-rb`, sem sigPolicyId): quando a geração AD-RB estiver habilitada (E7b.2), a completação é recusada com `CONFLICT`, sem transição de estado; o registro continua consultável e cancelável e expira pelo TTL; a recuperação não adota esses artefatos como AD-RB; nada é regerado (D-06, errata E-4). Enquanto a geração AD-RB estiver desabilitada, o comportamento E6 é mantido e documentado como rótulo sem conteúdo normativo (F-01).
- **Vigência na completação:** exige LPA autenticada e aceita, não vencida, e política não revogada; um hash de LPA diferente, mas autenticado e aceito, não invalida a preparação por si só (D-05, errata E-3).

### 11.4 Assinaturas incrementais

- As pré e pós-condições E6 não mudam. O `PdfCMSEmbedder` precisa reproduzir exatamente o que o `PdfSigner` fazia: campo novo, sem certificação, sem aparência e `/M`.
- Teste de equivalência: preparação via `PdfSigner` e via `PdfCMSEmbedder` produzem a mesma estrutura de campo, AcroForm e diffs permitidos, exceto `/Filter` e `/SubFilter`.
- Documentos com assinaturas anteriores de outra política ou sem política continuam aceitos. A validação de política é por assinatura.

### 11.5 Reserva do CMS

- O sigPolicyId com spuri acrescenta cerca de 150 bytes ao DER (≈ 300 caracteres hex).
- A E7b mede o CMS máximo com cadeia de cinco certificados e mantém o teste `CMS_RESERVATION_EXCEEDED`.

## 12. Segurança e privacidade

- **Sem rede para políticas.** Nada é baixado em execução. Artefatos e LPA vêm do operador e são verificados por hash e pela assinatura da LPA, offline. A rede (E5c) continua restrita a LCR/OCSP e desligada por padrão.
- **Trust bundle.** Nenhuma raiz do sistema. Certificados enviados pelo cliente nunca viram âncora. ACs intermediárias não são confiáveis por si.
- **Parsing estrito.** ASN.1 dos atributos com `strict=True`; atributos duplicados e multivalorados recusados; limites de tamanho mantidos (E5).
- **Dados pessoais.** O CPF extraído é dado pessoal sensível:
  - não vai para logs nem mensagens de erro;
  - aparece apenas no `CertificateInfo` (inspeção), conforme a P0;
  - no relatório de validação, só o hash do certificado;
  - testes usam números sintéticos de padrão fixo (nota §7, S5), não associados a ninguém.
- **E8.** Segredos e dados do titular nunca entram no Git (§16).

## 13. Impacto nos contratos P0 (nenhuma mudança nesta etapa)

O que já cabe na P0 sem alteração:
- id `icpbr-pades-rb` na preparação, na validação (`expected_policy`) e em capabilities;
- `Policy.policy_oid` (opcional, "ausente até confirmação": pode passar a `2.16.76.1.7.1.11.1.3` na E9 sem mudar o schema) e `validation_status = experimental`;
- `Check.code` livre para os códigos da §10.2;
- `icp_brasil_holder_cpf` para PF.

Lacunas e propostas para uma versão futura da P0 (todas aditivas e opcionais; exigem aprovação, versão do protocolo, revisão das SDKs e testes de contrato):

| Proposta | Justificativa normativa | Alteração sugerida | Compatibilidade | SDKs | Hub | Desktop / Extension | Testes |
|---|---|---|---|---|---|---|---|
| P-01: política efetivamente encontrada por assinatura | 15.01 2.2.3.10 (identificar resultado por assinatura) | `SignatureReport.policy_oid` e `policy_version` opcionais | Aditivo; `additionalProperties:false` exige minor do schema | Tipos gerados | Exibir/auditar | Nenhum | Contrato + E7c |
| P-02: versão da política na lista | LPA com várias versões vigentes | `Policy.version` e `signing_period` | Aditivo | Tipos | Seleção futura | Nenhum | Contrato |
| P-03: PJ | DOC-ICP-04 7.1.2.3 b | `icp_brasil_holder_cnpj` e `icp_brasil_responsible_cpf` (sensível) em `CertificateInfo` | Aditivo | Tipos e redaction | Vínculo de titular PJ | Nenhum | Contrato + T-H09 |
| P-04: contexto normativo do relatório | reprodutibilidade | `policy_registry_version` em `ValidationReport` | Aditivo | Tipos | Auditoria | Nenhum | Contrato |
| P-05: diagnósticos normativos tipados | estabilidade de integração | enum documentado dos códigos de `policy` | Restringe valores (breaking se fechado) | Tipos | Mensagens | Nenhum | Contrato |

Sobre P-05: recomenda-se documentar os códigos sem fechar o enum.

Versionamento: um minor do protocolo (`1.0.0-draft.N+1`) com período de compatibilidade (SPEC §25). Até lá, a E7c usa só o que a P0 já tem.

## 14. Plano E7a (esta etapa)

| Entrega | Estado |
|---|---|
| Encerramento da E6 (merge, árvore, CI, mensagem, worktrees, memória) | Concluído |
| Documentação atualizada (ROADMAP, AGENTS, README) | Concluído |
| Levantamento normativo e manifesto | Concluído |
| Spikes S3 (geração), S4 (classificação) e S5 (titular) | Concluídos (nota §7) |
| Este plano | Proposto |

Commits locais, sem push nem PR.

## 15. Plano E7b — geração AD-RB (dividida em E7b.1 e E7b.2; ver §21.4)

### Entregas

1. `policies/icp_brasil/registry.py`: entrada AD-RB PAdES 1.3 (`generate`), 1.0/1.1 (`recognized_only`) e 1.2 (`revoked`), com teste que fixa todos os valores e o hash do registro.
2. **Validação da política pedida na preparação:**
   - `icpbr-pades-rb` resolve para a entrada `generate`;
   - política desconhecida ou desabilitada: `UNSUPPORTED_POLICY` (F-03);
   - instante fora do período de assinatura ou política revogada no snapshot: recusa.
3. **Perfil do certificado antes de assinar**, quando aplicável. Verificações locais (algoritmo, tamanho, KU digitalSignature) recusam cedo. DOC-ICP-15.01 2.2.2.7 deixa a decisão à aplicação, exceto expiração (D-11).
4. **Preparação via `PdfCMSEmbedder`:**
   - `SignatureObject(subfilter=PBAD_PADES)` com `/Filter /PBAD_PAdES`, `/M` = instante do relógio do Engine e reserva atual;
   - atributos via `ExternalSigner.signed_attrs` com `CAdESSignedAttrSpec(signature_policy_identifier=…)`;
   - sigPolicyHash sem `parameters`, um `spuri`.
5. **Pré e pós-condições E6 inalteradas**, mais verificação de que o dicionário tem os valores mandados.
6. **`cms/bindings.py`:** conjunto esperado de atributos e checagem do sigPolicyId derivados da entrada do registro; `signature_field.py` com SubFilter e Filter da entrada.
7. **Finalização:**
   - verificação RSA antes do CMS;
   - CMS com os atributos congelados;
   - verificação independente do artefato (atributos, OID, hash interno, dicionário, OpenSSL);
   - completação e recuperação revalidam o vínculo (§11.3).
8. **Preparações pré-E7b** recusadas na completação (D-06).
9. **Documentação:** nota E7b; `GET /v1/policies` só na E9.

### Testes

| Área | Testes |
|---|---|
| Positivos | T-G01..T-G13 |
| Negativos | T-N01..T-N12 |
| Persistência | T-P01..T-P06 |
| Regressão | E0–E6 completas |
| Independente | T-X01..T-X03 |

### Mutações previstas (E7B)

| ID | Mutação |
|---|---|
| M-B01 | Omitir o sigPolicyId |
| M-B02 | Usar o hash do arquivo (LPA) em vez do interno |
| M-B03 | OID 1.2 em vez de 1.3 |
| M-B04 | `parameters` NULL no hash |
| M-B05 | Manter `/Adobe.PPKLite` |
| M-B06 | Manter `ETSI.CAdES.detached` |
| M-B07 | Aceitar política revogada |
| M-B08 | Não checar o período |
| M-B09 | Bindings aceitam três atributos |
| M-B10 | Recuperação sem revalidar a política |
| M-B11 | Pós-condição do dicionário desligada |
| M-B12 | signingTime incluído |
| M-B13 | Dois spuri |

### Critérios de aceite

- PDF sintético assinado pelo fluxo interrompido com AD-RB 1.3 e todas as regras R-01..R-16 verificadas por código independente e OpenSSL.
- Todas as suítes verdes (789 + novos testes do Engine; 279 da P0).
- Mutações M-B detectadas ou documentadas como equivalentes.
- P0, `uv.lock` e `pyproject.toml` inalterados.
- Nenhuma afirmação de conformidade: `validation_status = experimental`.

## 16. Plano E7c — validação normativa (após autorização)

### Entregas

1. **Trust bundle `icp-brasil`:**
   - script que monta o bundle a partir das URLs oficiais do AC-Raiz, com SHA-256 fixado do certificado (v5 `caa53fc6…9b17`, v12 `d8478e37…4b01`), executado pelo operador;
   - nenhum arquivo no Git (L08);
   - âncoras aceitas pela política = subconjunto do bundle.
2. **Perfil `icp-brasil` de certificado** (D-11), separado do sintético.
3. **`PolicyEvaluator`** sobre a análise única de E6 (`analyse_pdf`): atributos, sigPolicyId, dicionário, algoritmos, âncoras, período e LPA. O resultado é a dimensão `policy` (matriz §10.2).
4. **Extração do titular** (`holder.py`) para `icp_brasil_holder_cpf` (inspeção), com as regras do S5 (D-12). Não-PF não preenche o campo.
5. **`expected_policy`:** substitui o D4 da E5. A comparação passa a ser feita, e o `POLICY_NOT_EVALUATED` fica para os casos não implementados.
6. **Múltiplas assinaturas:** política por assinatura; a assinatura esperada segue `expected_targets` (E6b).
7. **Relatório:**
   - evidência de política por assinatura no relatório cifrado (id, OID, versão, regras e códigos, hash do registro, id e hash do bundle, hash do snapshot da LPA);
   - formato interno versionado;
   - tombstones e retenção inalterados.
8. **Snapshot da LPA** (D-05): verificação offline da assinatura da LPA contra o bundle ICP e cálculo de `nextUpdate`.

### Testes

| Área | Testes |
|---|---|
| Validação | T-V01..T-V23 |
| Certificado | T-C01..T-C08 |
| Titular | T-H01..T-H12 |
| Persistência | T-P05..T-P08 |
| Regressão | E0–E6 |

### Mutações previstas (E7C)

| ID | Mutação |
|---|---|
| M-C01 | Política passed sem checar o hash |
| M-C02 | Hash do arquivo aceito |
| M-C03 | OID comparado por prefixo |
| M-C04 | Duplicado aceito |
| M-C05 | signingTime aceito |
| M-C06 | `/Filter` ignorado |
| M-C07 | Âncora fora da política aceita |
| M-C08 | 1.1 avaliada como 1.3 |
| M-C09 | Política revogada aceita |
| M-C10 | LPA vencida aceita |
| M-C11 | Aprovação de política promove `indeterminate` |
| M-C12 | nonRepudiation exigido no perfil ICP |
| M-C13 | CPF lido do CN |
| M-C14 | CPF do responsável PJ tratado como do titular |
| M-C15 | Dígito verificador não checado |
| M-C16 | `expected_policy` ignorada |
| M-C17 | Período não checado |
| M-C18 | Política avaliada só na primeira assinatura |

### Critérios de aceite

- Matriz §10.2 coberta por testes.
- Nenhum caminho em que a política promova outra dimensão.
- `valid` só com todas as dimensões passed.
- Relatórios históricos de E5/E6 continuam legíveis.
- Mutações detectadas ou equivalentes documentadas.

## 17. Plano E8 — certificado real e VALIDAR (somente com autorização específica)

> Especializado em `docs/plans/P1-E8-real-certificate-interoperability.md` (E8 autorizada em 08/12/2026 para preparação e testes sintéticos). Em caso de divergência, vale o plano especializado.

### Pré-requisitos

E7b e E7c mergeadas, com autorização escrita para:
- uso de um certificado A1 real do mantenedor (ou de titular que consinta);
- envio de um PDF **sintético** ao VALIDAR, ciente de que o PDF assinado contém nome e CPF do titular e de que o upload os expõe ao ITI (P1 §7).

### Ambiente controlado

- Máquina do mantenedor, fora do CI.
- Diretório de trabalho ignorado pelo Git e apagado ao fim.
- PIN/senha digitados interativamente, nunca em arquivo, variável persistida ou histórico de shell.
- A chave privada nunca é exportada nem copiada; quando possível, a assinatura sai do token/keystore com a operação de hash pré-calculado.

### Seleção do certificado

- ICP-Brasil A1 (ou A3 com middleware) vigente e não revogado.
- Emitido sob AC encadeada a AC Raiz v5 ou v12.
- RSA de pelo menos 2048 bits; KU com digitalSignature.

### Procedimento

1. Gerar o PDF sintético (sem dados pessoais, texto fixo) e registrar o SHA-256.
2. Preparar pelo Engine (processo A) com o certificado público e a cadeia.
3. Assinar o `signed_attributes_digest` fora do Engine com a chave do titular (`SignHash`).
4. Finalizar em outro processo (processo B, prova de retomada).
5. Verificar de forma independente:
   - `openssl cms -verify` sobre o ByteRange;
   - script de checagem dos atributos e do dicionário (o mesmo da E7b).
6. Validar localmente (E7c) com o bundle ICP e revogação online habilitada sob a política E5c.
7. Submeter manualmente ao VALIDAR e salvar o relatório de conformidade fora do Git.
8. Repetir para os casos de interoperabilidade:
   - **Q-02:** o mesmo PDF também com `/Filter /Adobe.PPKLite` + `ETSI.CAdES.detached`, somente como evidência de comparação, nunca como perfil de produção;
   - **Q-03:** com e sem NULL em `digestAlgorithms`, se viável;
   - **assinatura incremental:** segunda assinatura sobre documento já assinado;
   - **leitor PDF:** abrir no Adobe Reader e registrar a exibição, sem confundir a confiança do Adobe com a do ICP-Brasil.

### Evidência registrada no Git (sanitizada)

Data, versões (Engine/commit, pyHanko, OpenSSL), política e OID, SHA-256 do PDF, resultado e indicadores do VALIDAR transcritos, e divergências.

Nunca registrar:
- certificado com chave, PFX/P12, senha ou PIN;
- CPF/CNPJ, nome do titular, número de série completo;
- o PDF assinado, capturas de tela com dados pessoais, dumps.

### Divergências e aprovação

**Divergências** são tratadas assim:
- VALIDAR reprova e o Engine aprova: bug do Engine até prova em contrário, com nova mutação/teste;
- o contrário: análise e registro;
- nada é ajustado para "passar no VALIDAR" sem base normativa.

**Critérios de aprovação:**
- PDF AD-RB 1.3 aceito pelo VALIDAR como conforme à política;
- validação local concordante;
- evidência sanitizada registrada.

Só então `GET /v1/policies` pode anunciar `iti_validated_samples` (E9).

**Limitações da evidência externa:**
- uma amostra não garante todos os documentos;
- VALIDAR aceito não é homologação institucional do SignPort (SPEC §§27–28).

## 18. Estratégia de testes (catálogo)

| ID | Caso | Etapa |
|---|---|---|
| T-G01..T-G04 | Detached; contentType; messageDigest = ByteRange; signingCertificateV2 só signatário, `hashAlgorithm` omitido | E7b |
| T-G05 | sigPolicyId presente, OID 1.3 | E7b |
| T-G06 | Hash = interno da PA (≠ hash do arquivo) | E7b |
| T-G07 | Um único sigPolicyId, um valor | E7b |
| T-G08 | Atributos re-codificam byte a byte (DER canônico) | E7b |
| T-G09 | Hash sem `parameters` | E7b |
| T-G10 | Um único spuri com a URL da PA | E7b |
| T-G11/T-G12 | `/Filter /PBAD_PAdES`; `/SubFilter /PBAD.PAdES` | E7b |
| T-G13 | RSA < 2048 recusado; SHA-256 apenas | E7b |
| T-N01..T-N12 | Política pedida desconhecida; revogada; fora do período; certificado KU sem digitalSignature; assinatura RSA inválida; digest divergente; CMS inválido; reserva excedida; preparação pré-E7b; registro adulterado; PDF com assinatura anterior + AD-RB; FieldMDP bloqueando | E7b |
| T-P01..T-P08 | Persistência e recuperação após crash em cada ponto; recuperação com registro novo; política revogada entre preparar e completar; LPA vencida; relatório histórico relido com contexto normativo; atualização de versão da política preserva relatórios antigos | E7b/E7c |
| T-V01..T-V23 | Linhas da matriz §10.2, mais: assinatura sem política; política esperada divergente; múltiplas assinaturas com políticas distintas; signingTime presente; `/Cert` presente; DSS opcional | E7c |
| T-C01..T-C08 | Cadeia até v5; até v12; até raiz fora da política (v10 SSL sintética); bundle ausente; certificado revogado; expirado; KU sem nonRepudiation aceito; KU com keyCertSign recusado | E7c |
| T-H01..T-H12 | Casos do S5 (CPF válido OCTET/Printable; zero; DV inválido; repetido; curto; minúsculas; não dígito; tipo errado; PF repetido; PJ; PF+PJ; CN ignorado) e certificado com otherName não DER (comportamento do parser) | E7c |
| T-X01..T-X03 | OpenSSL `cms -verify` sobre o ByteRange; `asn1parse` dos atributos; verificação independente do digest dos atributos | E7b |
| T-R01..T-R05 | Regressões E0–E6 completas; preparação incremental sobre PBAD; validação de assinatura E6 (`ETSI.CAdES.detached`) inalterada | E7b/E7c |
| T-E8-01..T-E8-06 | Procedimento §17 | E8 |
| T-G14 | `digestAlgorithms` e `SignerInfo.digestAlgorithm` sem parâmetros; `signatureAlgorithm` com NULL; atributos e assinatura byte-idênticos após a recodificação | E7b.2 |
| T-R06..T-R10 | Inventário E6 com PBAD; mistos PBAD/ETSI; recusa antes do `PdfCMSEmbedder` (P=1, `/Lock`); equivalência estrutural; binding por perfil | E7b.2 |
| T-P09..T-P15 | Estado v2: adulteração, `policy_id` ≠ coluna, entrada ausente, hash divergente, perfil incompatível, atributo ≠ esperado, recuperação com política divergente | E7b.1/E7b.2 |
| T-L01..T-L12 | LPA: íntegra, `.p7s`/LPA adulterados, CNPJ divergente, sem intermediária, raiz fora da política, signatário revogado, sem evidência, `nextUpdate` vencido, rollback, entrada ausente, resumo divergente | E7b.1 |
| T-N13..T-N16 | Estado v1: CONFLICT sem transição, recuperação não adota, relatório `POLICY_ABSENT`/`POLICY_EXPECTED_ABSENT`, nenhuma geração genérica rotulada | E7b.1/E7b.2/E7c |

**Mutações.** As baterias E7B (M-B01..13) e E7C (M-C01..18) rodam em worktrees isoladas, como na E6. Equivalentes e obsoletas são documentadas separadamente, e não se criam testes artificiais para elevar o placar.

## 19. Riscos

| Risco | Impacto | Mitigação |
|---|---|---|
| VALIDAR ou leitores não aceitam `/Filter /PBAD_PAdES` | Interoperabilidade | Evidência comparativa na E8 (Q-02); decisão D-02 registrada |
| Troca do `PdfSigner` pelo `PdfCMSEmbedder` quebra garantia E6 | Segurança das assinaturas incrementais | Teste de equivalência, regressão E6 completa e mutações |
| LPA vence (01/01/2027) | Política deixa de ser comprovadamente vigente | Snapshot do operador e falha fechada (D-05) |
| Interpretação errada de Tdec/Tref | Falso passed histórico | Somente no instante atual; histórico indeterminate |
| Redistribuição de PA/LPA/raízes não autorizada | Empacotamento | Artefatos do operador; L08 antes da P8 |
| Uso de CPF real em testes | Privacidade | Padrão sintético fixo; teste de higiene |
| Política nova publicada pelo ITI | Geração desatualizada | Entrada nova por PR com fonte; a antiga permanece |
| NULL em `digestAlgorithms` rejeitado por algum validador | Interoperabilidade | Evidência E8 (Q-03) |

## 20. Decisões pendentes (aprovação necessária)

| ID | Decisão | Recomendação |
|---|---|---|
| D-01 | Versão a implementar primeiro | **Aprovada.** Gerar só AD-RB PAdES 1.3; validar 1.3; 1.0/1.1 `recognized_only`; 1.2 revogada |
| D-02 | Valores de `/Filter` e `/SubFilter` | **Aprovada.** Seguir a PA (`PBAD_PAdES`/`PBAD.PAdES`); comparar com o par ETSI somente como evidência na E8 |
| D-03 | Mecanismo da preparação | **Aprovada** (implementação na E7b.2). `PdfCMSEmbedder` (API documentada) com as mesmas pré e pós-condições E6; sem monkeypatch do pyHanko |
| D-04 | Registro de políticas | **Aprovada.** Constantes congeladas em código, com fonte e teste de integridade; artefatos opcionais do operador verificados por hash; nenhum download |
| D-05 | Vigência da política e LPA | **Aprovada com refinamentos (E-3):** snapshot provisionado pelo operador (DER, p7s, intermediárias, evidências) com manifesto fixado; autenticação em sete condições (ADR-0015); sem tolerância após `nextUpdate`; ausente/vencido/não autenticado → validação `indeterminate`, preparação e completação recusadas |
| D-05b | Proteção contra rollback da LPA | **Aprovada:** estado de aceitação autenticado em `engine_meta` (HMAC), atualização monotônica sob o lock exclusivo; rollback coordenado de todo o armazenamento não é detectado (risco aceito) |
| D-06 | Preparações pré-E7b | **Aprovada:** `CONFLICT` na completação de estado v1 rotulado `icpbr-pades-rb` quando a geração AD-RB estiver habilitada; sem transição, sem regeneração, sem adoção na recuperação (E-4) |
| D-07 | Contratos | **Aprovada.** P0 inalterada em E7b/E7c; `icpbr-pades-rb` = versão de geração atual (1.3); propostas P-01..P-05 para versão futura |
| D-08 | Parâmetros de AlgorithmIdentifier | **Aprovada na versão da errata E-8:** gerar SHA-2 sem parâmetros em `SignedData.digestAlgorithms`, `SignerInfo.digestAlgorithm` e `sigPolicyHash`; manter NULL em `sha256WithRSAEncryption` e no DigestInfo do PKCS#1; ESSCertIDv2 omite o default (tabela §21.2) |
| D-09 | Trust bundle ICP | **Aprovada.** Bundle `icp-brasil` do operador (script com hashes fixados); âncoras por política v5/v12; sem outras raízes (v10/v11 fora) |
| D-10 | Tempo na RB | **Aprovada com revisão para DOC-ICP-15 v4.0 (E-2, §10.3):** Tref = instante da validação; `/M` = Tdec declarado, só consistência; histórico indeterminate até haver carimbo com confiança temporal |
| D-11 | Perfil de certificado ICP | **Aprovada** com perfil separado do sintético, sem enfraquecer PKIX, EKU aplicável, extensões críticas, cadeia ou revogação. KU digitalSignature obrigatório; nonRepudiation e keyEncipherment opcionais; keyCertSign/cRLSign proibidos; EKU não usado para recusar (a PA não o exige), apenas reportado |
| D-12 | CPF do titular | **Aprovada.** Somente do otherName 2.16.76.1.3.1 de certificado PF, nos formatos e regras do S5; PJ não preenche; nunca do Subject |
| D-13 | Alerta de scripts (15.01 2.2.1.4) | **Adiada**, com backlog obrigatório (ROADMAP E7c) e rastreabilidade normativa |
| D-14 | ADR | **Aprovada:** ADR-0015 criado (`docs/architecture/ADR-0015-icp-brasil-policy-registry.md`) |

### Propostas de ajuste da SPEC (não aplicadas)

- **S-1 (§10/§27):** o id `icpbr-pades-rb` designa a versão AD-RB PAdES de geração do registro do Engine, hoje a 1.3 (OID 2.16.76.1.7.1.11.1.3). O dicionário usa `/Filter /PBAD_PAdES` e `/SubFilter /PBAD.PAdES` conforme DOC-ICP-15.03 v9.1, Tabela A.18.
- **S-2 (§10):** registrar que, sem carimbo do tempo, a validação AD-RB só se afirma no instante da validação.
- **S-3 (plano P1 §E7):** substituir "subfilter `ETSI.CAdES.detached`" pela referência a este plano.

S-1 e S-3 aprovadas e aplicadas (SPEC §10; plano P1 §E7); S-2 aprovada após a revisão do DOC-ICP-15 v4.0 e aplicada (SPEC §10).

Nenhum requisito normativo nem contrato foi alterado em silêncio.

## 21. Aprovação de 02/12/2026 e refinamentos (prevalece)

### 21.1 Correções normativas

- **DOC-ICP-15 v4.0** (Res. CG ICP-Brasil nº 182, 18/02/2021) substitui a v3.0 como referência. O §6.12 mantém as definições de Tdec, Tref e Ivu; a renumeração das tabelas (2 e 3) foi registrada. Q-04 e D-10 revistas a partir do texto da v4.0 (§10.3), sem cópia automática da interpretação anterior.
- **Q-01 resolvida** pela Nota Técnica ITI nº 16/2025: a AD-RB PAdES 1.2 (IN 33/2025) foi revogada porque os valores de Filter e SubFilter tinham um espaço final; a 1.3 (IN 34/2025) corrige e vigora desde 23/07/2025. Verificado nos artefatos: a PA 1.2 traz `"PBAD_PAdES "` e `"PBAD.PAdES "` (UTF8String de 11 bytes); 1.1 e 1.3 trazem os valores sem espaço. A Nota cita a IN 33 como "de 10 de julho de 2025", e o texto da IN 33 é de 12/06/2025: divergência de data registrada, sem efeito técnico.
- **Referências complementares concluídas** (versão, origem, seção e aplicabilidade no manifesto e na nota §11).

### 21.2 Parâmetros de AlgorithmIdentifier (D-08 corrigida, E-8)

| Campo | Regra | Fonte | Engine hoje | E7b.2 |
|---|---|---|---|---|
| `SignedData.digestAlgorithms` (SHA-256) | gerar **sem** parâmetros; aceitar ausente e NULL | RFC 5754 §2 | NULL | gerar sem |
| `SignerInfo.digestAlgorithm` (SHA-256) | idem | RFC 5754 §2 | NULL | gerar sem |
| `SignerInfo.signatureAlgorithm` (`sha256WithRSAEncryption`) | parâmetros **NULL**; aceitar ausente | RFC 4055 §5 | NULL | manter |
| `sigPolicyHash.hashAlgorithm` (SHA-256) | sem parâmetros | RFC 5754 §2; DOC-ICP-15.03 A.1 n.3 | — | gerar sem (S3) |
| `ESSCertIDv2.hashAlgorithm` | DEFAULT SHA-256: omitido em DER | RFC 5035 | omitido | manter |
| DigestInfo do RSA PKCS#1 v1.5 | prefixo DER fixo **com** NULL | RFC 8017 §9.2 nota 1 | NULL (cryptography) | manter |

NULL nunca é removido globalmente.

### 21.3 Pendências submetidas à revisão (não aplicadas)

- Regra detalhada do período de assinatura da PA na RB sem carimbo (Tdec e Tref contra o período; E7c).
- Identidade do ITI na LPA: o CNPJ 04.039.532/0001-93 vem do otherName do certificado oficial observado e é corroborado pela página oficial do ITI (licitações e contratos → PNCP); confirmação formal com o ITI recomendada antes da E8.
- EKU do certificado da LPA: recusar EKU presente que não inclua `clientAuth`, `emailProtection` ou `anyExtendedKeyUsage` (perfil de assinatura do DOC-ICP-04 7.1.2.4 f) [I].

### 21.4 Divisão da E7b

**E7b.1 — Policy Foundation (autorizada):** registro de políticas; provisionamento de artefatos pelo operador; parsing estrito de PA e LPA; autenticação da LPA; aceitação monotônica autenticada; estado v2 (codificação, leitura estrita, verificação do vínculo contra o registro); tratamento de estados v1 e v2 na completação; interfaces do perfil de certificado ICP para a LPA. A geração AD-RB permanece **desabilitada**; o mecanismo de preparação (`PdfSigner`) não muda.

**E7b.2 — AD-RB Signature Generation (aguarda autorização):** `PdfCMSEmbedder`, dicionário PBAD, atributo de política, recodificação de `digestAlgorithms`, estado v2 gravado na preparação, binding por perfil na finalização e recuperação, ativação do CONFLICT para v1.

### 21.5 Revisão de segurança da E7b — decisões do mantenedor (06/12/2026)

**E7B2-R02 — checkpoint de aceitação normativa (emenda à ADR-0015).** Um registro autenticado complementar (`engine_meta['normative_checkpoint']`), gravado na mesma transação de toda escrita do catálogo (formato 4), vincula instalação, chave, geração, SHA-256 do catálogo, sequência e hash da LPA. Detecta adulteração, remoção ou restauração isolada do catálogo ou do checkpoint, inconsistência entre ambos e cópia entre instalações. Não detecta a restauração coordenada dos dois registros nem do banco inteiro, com ou sem a configuração: não é âncora externa (P1.5). Os formatos 1–3 só são lidos na transação de migração (schema v3).

**E7B2-R04 — autorização durável de publicação ([ADR-0016](../architecture/ADR-0016-durable-publication-authorization.md)).**
- **Registro.** Antes de gravar o artefato, o detentor da lease registra, cercado e autenticado, a decisão de publicar exatamente aquele artefato. O registro inclui o evento `publication_authorized` e uma linha em `publication_authorizations` (schema v3). A decisão é tomada sob o contexto normativo reautenticado (R03).
- **Recuperação.** Reconcilia apenas o artefato nomeado pela autorização, sem redecidir o contexto normativo e sem nova assinatura. Uma LPA expirada ou revogada depois da publicação durável não impede a reconciliação. Nova finalização continua exigindo o contexto atual.
- **Limites.** Sem janela adicional além do deadline E4. A autorização não é carimbo do tempo nem prova normativa histórica.

Registro da revisão, testes, mutações e riscos residuais: [P1 E7b review](../architecture/notes/P1-E7b-review.md).
