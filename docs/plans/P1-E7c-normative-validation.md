# P1 — E7c: validação normativa ICP-Brasil (plano executivo)

Estado: **autorizada em 08/12/2026** (E7c.1, E7c.2 e E7c.3 numa única rodada), em desenvolvimento na `feat/engine-icp-brasil-validation`, a partir da `main` em `a533a6c` (E7a/E7b mergeadas pelo PR #6).

Especializa o §16 do plano `P1-E7-E8-icp-brasil-policy-interoperability.md`; as decisões D-01..D-14, as erratas E-1..E-8 e a §21 continuam valendo. Rótulos: **[N]** requisito normativo (documento, versão e item), **[I]** interpretação técnica, **[D]** decisão do SignPort. Nada aqui declara conformidade ou homologação ICP-Brasil.

## 1. Arquitetura

```
validation/signatures.py   análise única E6 → SignatureAssessment (+ PolicyInput capturado, âncora validada)
          │                 perfil por assinatura: icp-brasil se declara política do registro (D-11)
          ▼
validation/service.py      contexto normativo uma vez por relatório (LPA reautenticada em checked_at)
          │                 evaluate() por assinatura → dimensão policy + PolicyEvidence
          ▼
validation/report.py       relatório cifrado formato 2 (evidência por assinatura + contexto normativo)

policies/icp_brasil/
  evaluator.py      PolicyEvaluator: regras da política sobre o PolicyInput (independente do gerador)
  holder.py         CPF do titular PF (D-12), só estrutural
  trust_bundle.py   montagem do bundle icp-brasil pelo operador (sem rede, âncoras fixadas)
```

Sem pipeline paralelo: o PDF é analisado uma vez (E6), o CMS é validado pelo pyHanko uma vez, e a cadeia sai da mesma fábrica de `ValidationContext` (E5). Sem migração SQLite: a evidência nova fica no payload cifrado do relatório. Contratos P0 inalterados (códigos novos em `Check.code`, padrão livre).

## 2. E7c.1 — certificados, âncoras e titular

**Trust bundle `icp-brasil` (D-09).**
- `python -m signport_engine.policies.icp_brasil.trust_bundle --out <dir> --version <v> <v5> <v12>`, executado pelo operador.
- Sem download: o operador obtém os certificados do repositório da AC-Raiz. A nota E7a §2 registra que eles são idênticos às âncoras embutidas na PA 1.3 [V].
- Aceita somente os SHA-256 fixados no build (`current_basis()`) e exige o conjunto completo.
- Recusa intermediárias e raízes não fixadas; o manifesto é determinístico.
- Grava atomicamente e confere o resultado com o carregador do Engine.
- Os arquivos oficiais nunca entram no Git (L08).
- **[D]** O bundle é o trust store da E5. As âncoras aceitas por política continuam sendo a lista da própria política (`SignaturePolicy.trust_anchors`), conferida sobre o caminho **validado pela biblioteca**. Sem caminho validado não há âncora (resultado `indeterminate`).

**Perfil `icp-brasil` (D-11).** É escolhido por assinatura quando ela declara uma política do registro; as demais mantêm o perfil do serviço.

| Requisito | Classe | Efeito |
|---|---|---|
| digitalSignature obrigatório | [N] DOC-ICP-04 v8.3 Anexo I §1 (perfil; a citação "7.1.2.4 f" da nota E7a foi corrigida na E7C-REV-01) | `key_usage` failed; `policy` indeterminate (`POLICY_CERTIFICATE_PROFILE`), sem dupla contagem |
| nonRepudiation e keyEncipherment opcionais | [N] idem; D-11 | nunca exigidos (M-C12) |
| keyCertSign e cRLSign proibidos | [D] D-11; RFC 5280 §4.2.1.3 | `key_usage` failed (`KEY_USAGE_FORBIDDEN`) |
| cA=TRUE no signatário | [I] RFC 5280 §4.2.1.9 | `policy` failed (`POLICY_CERTIFICATE_PROFILE`) |
| EKU ausente | [N] RFC 5280 §4.2.1.12 (sem restrição); [I] o Anexo I item 8.7 prevê clientAuth (O) | regra passa; diagnóstico `eku-absent` (E7C-REV-01) |
| EKU presente com clientAuth, emailProtection, documentSigning (RFC 9336) ou anyExtendedKeyUsage | [N] Anexo I item 8.7 (clientAuth O, emailProtection P); [I] RFC 9336 | regra passa; EKU crítico vira diagnóstico `eku-critical` ([I] o Anexo I o define não crítico) |
| EKU presente só com finalidades incompatíveis (serverAuth, codeSigning, timeStamping, OCSPSigning…) | [N] RFC 5280 §4.2.1.12: o certificado só pode ser usado para as finalidades listadas | `policy` failed (`POLICY_CERTIFICATE_PROFILE`); nunca `valid`. A regra do signatário institucional da LPA não é estendida ao titular |
| Extensão crítica desconhecida | [N] RFC 5280 §4.2 | rejeitada pela validação PKIX (`chain`) |
| certificatePolicies | [N] só na PA 1.0 | 1.3 tem conjunto vazio: não filtra |
| Algoritmo e tamanho de chave | [N] PA 1.3 5.2.3.1.1.1–2 | pares (OID, mínimo) da entrada; algoritmo permitido nunca falha por falta de suporte |
| Algoritmo × família da chave × digestAlgorithm do CMS | [N] RFC 5754 (RSA, ECDSA); [N] RFC 8419 §2.3/§3.1: Ed25519 com id-sha512 sem parâmetros; Ed448 com id-shake256-len (parâmetro INTEGER 512); parâmetros da assinatura EdDSA ausentes | par incoerente, parâmetro divergente ou algoritmo fora da tabela: `POLICY_ALGORITHM_NOT_ALLOWED` (revisão de segurança M1 e L3; E7C-REV-05 removeu Ed448 com SHA-512 ou id-shake256) |
| Ed25519ph e Ed448ph (1.3.101.114/115) | [N] DOC-ICP-01.01 v6.0 item 2 os lista; [I] RFC 8419 usa só PureEdDSA e não define as variantes ph em CMS | permitidas pela política mas não avaliáveis: `indeterminate` (`POLICY_ALGORITHM_UNSUPPORTED`), nunca "não permitidas" por falta de suporte |
| RSA ≥ 2048 | [N] DOC-ICP-01.01 v6.0 item 2 | `chain` (`WEAK_KEY`) |

**Titular (D-12, `holder.py`).** [N] DOC-ICP-04 v8.3 7.1.2.2 a)–h) e Anexo I §1 item 8.5 (E7C-REV-02):
- **Origem do CPF:** só do otherName 2.16.76.1.3.1 único, valor OCTET STRING ou PrintableString (a), A–Z0–9 (g).
- **Layout:**
  - [N] data `ddmmaaaa` (8), CPF (11), NIS (11), RG (15), órgão expedidor + UF (até 10, só as posições usadas, f);
  - [N] número indisponível é preenchido inteiro com zeros (b); números variáveis recebem zeros à esquerda até o máximo (e); sem RG, órgão e UF não são preenchidos (c);
  - [I] logo, o valor tem de 45 a 55 caracteres. Valor que termina depois do CPF (19), ou em qualquer ponto antes de 45, não é o layout normativo e não produz CPF. NIS só com dígitos; RG zerado com órgão preenchido é malformado.
- **Vigência:** [N] o Anexo I marca o otherName 3.1 como "O*", obrigatório provisoriamente até 31/12/2028; depois o CPF passa ao `serialNumber` do Subject. O Engine **não** lê o Subject (D-12): essa transição fica para decisão futura.
- **PJ:** qualquer identificador PJ (3.2, 3.3, 3.4, 3.7) faz do certificado um certificado PJ: não há CPF. PF junto com PJ é ambíguo.
- **Sem CPF:**
  - CPF zerado: "não informado" [N];
  - DV inválido ou dígitos repetidos: malformado [I];
  - duplicado ou ambíguo.
- **Fontes proibidas:** nunca o CN, o OU ou o Subject.
- **Escopo:** extração estrutural. Não prova cadeia, vigência nem revogação.
- **Privacidade:** o CPF só aparece em `CertificateInfo.icp_brasil_holder_cpf`. Nunca vai para logs, exceções, diagnósticos ou relatórios, e o `repr` não o mostra.

## 3. E7c.2 — PolicyEvaluator

Avalia a assinatura **recebida**, independente do gerador AD-RB:
- não exige sigPolicyId byte a byte;
- aceita `spuri` ausente e ESSCertIDv2 com SHA-256 explícito ou omitido;
- não proíbe `/Reference`.

O dicionário só é lido quando a estrutura E6 passou, o que já recusa um objeto redefinido depois da assinatura. Nunca vem de uma revisão posterior.

### Matriz normativa (dimensão `policy`)

| Situação | Resultado | Código | Classe |
|---|---|---|---|
| Sem sigPolicyId, sem `expected_policy` | not_applicable | `POLICY_ABSENT` | [D] §10.2 |
| `expected_policy` no alvo, sem sigPolicyId | failed | `POLICY_EXPECTED_ABSENT` | [D] §10.2 |
| OID declarado e desconhecido (dentro ou fora do arco ICP 2.16.76.1.7.) | indeterminate | `POLICY_UNKNOWN` | [D] E7C-REV-03: uma política declarada e não avaliada nunca aparece como "não aplicável"; integridade e cadeia seguem independentes |
| 1.0, 1.1 (reconhecidas) | indeterminate | `POLICY_NOT_IMPLEMENTED` | [D] D-01 |
| 1.2 (revogada na LPA) | indeterminate | `POLICY_REVOKED` | [N] LPA; [D] |
| `expected_policy` não satisfeita pelo OID | failed | `POLICY_UNEXPECTED` | [D] D-07 (`icpbr-pades-rb` = 1.3) |
| Formato diferente de PAdES | failed | `POLICY_FORMAT_MISMATCH` | [D] |
| Hash ≠ hash interno (inclusive hash do arquivo) | failed | `POLICY_HASH_MISMATCH` | [N] A.1 n.2 |
| Algoritmo do hash ≠ SHA-256 | failed | `POLICY_HASH_ALGORITHM_INVALID` | [N] A.1 n.3 |
| `parameters` NULL | diagnóstico | — | [N] recomendação |
| sigPolicyId duplicado, multivalorado, implícito, malformado ou não DER; qualificador além de um `spuri` | failed | `POLICY_ATTRIBUTE_INVALID` | [N] A.1 n.1; RFC 5652 (atributos assinados em DER) |
| Atributo obrigatório ausente | failed | `POLICY_ATTRIBUTE_MISSING` | [N] A.14 |
| signingTime, signingCertificate v1, signerLocation, adbe-revInfo | failed | `POLICY_ATTRIBUTE_FORBIDDEN` | [N] A.14; 15.02 |
| Atributo assinado não previsto | indeterminate | `POLICY_ATTRIBUTE_UNEXPECTED` | [I] Q-05 |
| signingCertificateV2 com outro certificado ou mais de um | failed | `POLICY_SIGNING_CERTIFICATE_INVALID` | [N] T11 5.2.1.1.4 |
| Signatário fora de `SignedData.certificates` | failed | `POLICY_SIGNER_CERTIFICATE_ABSENT` | [N] T11 5.2.1.1.5 |
| `/Filter` ou `/SubFilter` diferente do mandado, ou string em vez de nome PDF | failed | `POLICY_DICTIONARY_MISMATCH` | [N] A.18; PA ext.; ISO 32000 (valores são nomes) |
| `/Cert`, `/R`, `/Prop_AuthType` | failed | `POLICY_DICTIONARY_FORBIDDEN` | [N] A.18 |
| Dicionário não confiável (estrutura falhou) | indeterminate | `POLICY_STRUCTURE_NOT_EVALUATED` | [D] |
| Algoritmo ou chave fora da PA | failed | `POLICY_ALGORITHM_NOT_ALLOWED` | [N] PA 5.2.3 |
| Cadeia validada em âncora fora da política | failed | `POLICY_TRUST_ANCHOR_NOT_ALLOWED` | [N] T11 5.2.2.1.1 |
| Sem caminho validado | indeterminate | `POLICY_TRUST_NOT_EVALUATED` | [D] |
| Contexto LPA indisponível, desatualizado ou não aceito | indeterminate | `POLICY_LIST_UNAVAILABLE` | [D] D-05 |
| LPA vencida | indeterminate | `POLICY_LIST_STALE` | [D] D-05 |
| LPA não autenticada | indeterminate | `POLICY_LIST_NOT_AUTHENTICATED` | [D] D-05 |
| Política fora da LPA | indeterminate | `POLICY_NOT_LISTED` | [D] |
| Revogada (LPA atual ou histórico aceito) | indeterminate | `POLICY_REVOKED` | [D] sem invalidez retroativa |

A dimensão `policy` recebe a pior regra: a primeira com failed; senão, a primeira com indeterminate. A evidência guarda todas as regras.

### Matriz temporal (§21.3 resolvida pela interpretação conservadora autorizada)

Definições (E7C-REV-04, reverificadas no DOC-ICP-15 v4.0 §6.12.1–6.12.5, Tabelas 2 e 3):
- [N] **Tdec:** instante de geração declarado pelo signatário; no PAdES, a entrada `/M` (§6.12.3); confiabilidade "Não" (Tabela 3);
- [N] **Tref:** instante de verificação do certificado (§6.12.4); fonte principal é o carimbo do tempo;
- [D] D-10: sem carimbo (AD-RB), Tref = `checked_at`. É decisão do SignPort, não requisito;
- [N] **Ivu:** de Tivc a min(Trc, Ttvc) (Tabela 2);
- relações Tdec ∈ Ivu, Tref ∈ Ivu e Tdec < Tref: DOC-ICP-15.01 v4.0 2.2.3.11 conforme a nota E7a. **O texto não foi reextraído nesta revisão**; ficam marcadas [N] com essa ressalva.

| Condição | Resultado | Código | Classe |
|---|---|---|---|
| Tref antes do início do período da PA ou do `notBefore` da LPA | failed | `POLICY_PERIOD` | [D] §10.2: a assinatura é anterior à política |
| Tref depois do fim do período (PA ou LPA) | indeterminate | `POLICY_PERIOD` | [D] sem tempo confiável não se prova o instante |
| `/M` ausente (opcional na A.18) | indeterminate | `POLICY_DECLARED_TIME_ABSENT` | [D] §10.3 |
| `/M` malformado ou sem fuso | indeterminate | `POLICY_DECLARED_TIME_INVALID` | [I] |
| Tdec > Tref | failed | `POLICY_DECLARED_TIME_INCONSISTENT` | [N] Tdec < Tref (15.01, com a ressalva acima) |
| Tdec = Tref | passed | — | [D] resolução de 1 s da data PDF; o `<` estrito recusaria uma assinatura validada no mesmo segundo |
| Tdec fora da validade do certificado do signatário | failed | `POLICY_DECLARED_TIME_INCONSISTENT` | [N] Tdec ∈ Ivu |
| Tdec antes do início do período da PA | failed | `POLICY_PERIOD` | [I] a declaração contradiz a política declarada; nenhum texto específico encontrado |
| Tdec depois do fim do período da PA | indeterminate | `POLICY_PERIOD` | [D] como Tdec ≤ Tref, Tref também está depois do fim (linha 2) |
| Tdec em relação ao `revocationDate` | dimensão `revocation` | — | [N] Tdec ∈ Ivu; o Engine verifica revogação em Tref ≥ Tdec: certificado revogado já falha em `revocation`, sem nenhum caminho para `valid` |
| Tref ∈ Ivu | dimensões `validity_period` e `revocation` | — | E5 |
| `/M` consistente | passed | — | [D] não prova o instante real |
| Política revogada | indeterminate | `POLICY_REVOKED` | [D] sem presumir invalidez retroativa nem conformidade histórica |

`policy = passed` significa conformidade das regras avaliadas **no instante da validação**. Conformidade histórica exige evidência temporal confiável (carimbo, fora da E7c). Um carimbo presente continua `TIMESTAMP_NOT_EVALUATED` e nunca promove nada.

Ambiguidades registradas, nenhuma bloqueante:
- DOC-ICP-15.01 2.2.3.11 e o texto da PA 1.3 sobre Tdec e período não reextraídos;
- tolerância de relógio para `/M`: nenhuma encontrada; não há tolerância além da resolução de 1 s [D];
- o `/M` nunca é tratado como prova: sem carimbo não existe validação histórica, e uma política revogada nunca é presumida inválida retroativamente.

## 4. E7c.3 — integração e evidência

- **Avaliação por assinatura (M-C18).** Assinaturas, removidas e não reconhecidas (dicionário não confiável) são todas avaliadas. Carimbos de documento ficam com `policy` not_applicable.
- **`expected_policy`** vale só para os alvos `expected_targets` (assinantes da última revisão, E6b); as demais assinaturas são avaliadas pelo que declaram. A falha de identidade `EXPECTED_CERTIFICATE_MISMATCH` (D4) continua tendo precedência.
- **Decisão:** continua sendo o pior resultado das dimensões. A política nunca promove nada, e `passed` exige caminho validado e LPA autenticada.
- **Contexto normativo:**
  - avaliado uma vez por relatório, só se alguma assinatura declara política do registro;
  - lido sob o lock compartilhado (mesma regra da E7b), sem escrita, download ou aceitação;
  - LPA reautenticada em `checked_at`, o mesmo instante de todas as dimensões;
  - a autorização de publicação da E7b nunca é prova normativa.
- **Relatório formato 2.** Por assinatura, `policy_evidence`: id interno, OID, versão, hash do registro, regras e diagnósticos. No relatório, `normative`: hash do registro, `evaluated_at`, estado e motivo do contexto, hash do manifesto do bundle de políticas, e hash, `nextUpdate` e sequência da LPA. O bundle de confiança já está em `context`.
- **Compatibilidade:**
  - o formato 1 é lido como formato 1 (`report_format=1`, sem evidência) e nunca aparece como avaliado;
  - cada formato tem decodificação estrita: um formato 2 sem algum membro é erro de integridade;
  - AEAD, AAD, MAC, retenção, tombstones, rewrap e aposentadoria ficam inalterados (mesmo envelope);
  - a visão P0 não muda.

## 5. Segurança e privacidade

- Sem rede para políticas e âncoras: a revogação online da E5c continua só para LCR/OCSP.
- Nenhuma raiz do sistema, nenhuma promoção de intermediária e nenhuma âncora vinda do cliente.
- ASN.1 com `strict=True`; atributos duplicados e multivalorados são recusados.
- CPF fora de logs e relatórios. A evidência normativa não guarda dados pessoais.
- Recuperação E4/E7b inalterada.

## 6. Testes e mutações

- **Testes:**
  - `tests/unit/test_e7c_evaluator.py`: matriz completa, todos os códigos;
  - `tests/unit/test_e7c_holder.py`: T-H01..T-H12;
  - `tests/unit/test_e7c_trust_bundle.py`;
  - `tests/integration/test_e7c_normative_validation.py`: ponta a ponta, múltiplas assinaturas, LPA, âncora, compatibilidade, CPF.
  - Ajustados: semântica pré-E7c de `expected_policy` e OID desconhecido (`test_validation_reports.py`), e registro (`test_e7b1_policy_foundation.py`).
- **Mutações:** bateria `mutate_e7c.py` com M-C01..M-C18 do plano e N01..N16 para propriedades novas:
  - perfil, dicionário confiável, formato legado, `/M`, âncora não validada, AC como signatário, CPF malformado, hash do signingCertificateV2, algoritmo e entradas proibidas;
  - da revisão de segurança: par algoritmo/digest, família da chave, `/Filter` string e sigPolicyId não DER;
  - da revisão externa (E7C-REV-01..05): R01..R09 (EKU incompatível, layout 45–55, NIS, RG zerado com órgão, OID desconhecido, pares e parâmetros EdDSA, variantes ph, parâmetros não capturados).
  - Históricas só onde a âncora toca trechos alterados.
- **Gate final:** completo uma única vez, com `SIGNPORT_REQUIRE_OPENSSL=1`, `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`, `UV_PYTHON_PREFERENCE=only-managed` e `--durations=25`.

## 7. Critérios de aceite

- Matriz coberta por testes; nenhum caminho em que `policy` promova outra dimensão; `valid` só com todas as dimensões passed.
- Relatórios E5/E6 legíveis; contratos e dependências inalterados.
- Mutações detectadas ou equivalentes justificadas.

## 8. Limitações

- Sem confiança temporal (AD-RT, carimbo): `passed` vale para o instante da validação.
- 1.0 e 1.1 não implementadas.
- Algoritmos ECDSA e EdDSA permitidos pela PA são classificados pela política, mas a integridade depende do suporte do pyHanko.
- PJ: CNPJ e CPF do responsável ficam no backlog P-03.
- A identidade institucional do ITI deve ser confirmada antes da E8.
- D-13 (alerta de scripts) adiado.
