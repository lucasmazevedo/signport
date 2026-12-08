# P1 E8 — Interoperabilidade com certificado real (plano executivo)

Status: autorizada em 08/12/2026 para preparação, infraestrutura de interoperabilidade e testes sintéticos. O uso de certificado real e o envio ao VALIDAR exigem **duas autorizações específicas e separadas** do titular. Especializa o §17 de `P1-E7-E8-icp-brasil-policy-interoperability.md`. Base: `main` em `0bdc895` (E7c mergeada).

Etiquetas: [N] texto normativo lido; [I] interpretação; [D] decisão de projeto. Nenhuma conclusão aqui tem confirmação formal do ITI.

## 1. Objetivo e dimensões separadas

Demonstrar que um PDF PAdES AD-RB 1.3 gerado pelo Engine com um certificado ICP-Brasil A1 real é interoperável. São cinco dimensões, que nunca se confundem:

1. **Integridade criptográfica**: CMS, ByteRange e assinatura RSA.
2. **Validação PKIX**: cadeia, validade e revogação.
3. **Avaliação normativa do SignPort**: E7c.
4. **Aceitação pelo VALIDAR**: verificador do ITI.
5. **Homologação institucional**: fora do escopo.

Aceitação pelo VALIDAR **não** é homologação. Sucesso no OpenSSL **não** é aprovação normativa.

Fora de escopo: E9 (API HTTP), E10, P1.5, contratos P0, atualização de dependências, Desktop.

## 2. Pré-requisitos

- E7b e E7c mergeadas (PR #6 `a533a6c`, PR #7 `0bdc895`).
- Bloqueio **B-01** resolvido (§6).
- LPA vigente no instante da execução. A LPA atual tem `nextUpdate` em 01/01/2027; depois disso é preciso o novo ciclo.
- Autorização 1: uso do certificado real, conforme o roteiro do §8.
- Autorização 2: envio manual ao VALIDAR. Só depois da autorização 1 e da validação local.

## 3. Ambiente controlado

- Máquina do mantenedor, fora do CI. Os testes automatizados nunca usam material real.
- Diretório de trabalho privado (0700), **fora do repositório e fora do diretório home sincronizado**. Exemplo: `/private/tmp/signport-e8-<data>`. O harness recusa caminhos dentro do repositório (resolvidos), o próprio home e diretórios já existentes.
- `umask 077`. Arquivos do harness 0600; blobs do Engine 0440 em diretórios 0700 (política existente).
- Sem upload automático e sem sincronização com nuvem: não usar pastas do iCloud, Dropbox ou similares.
- Caminho do PKCS#12 sempre informado explicitamente pelo operador. Nenhuma busca automática de certificados.
- Senha só digitada no terminal, sem eco, no processo signatário. Nunca em argumento, variável, arquivo, log ou histórico, e nunca colada na conversa com o assistente. `--password-stdin` só é aceito com `SIGNPORT_INTEROP_SYNTHETIC=1` (testes sintéticos).

## 4. Provisionamento normativo (operador)

O Engine não baixa nada implicitamente. Os artefatos oficiais ficam no diretório privado e nunca vão para o Git. A autenticidade vem de verificação, e não do nome do arquivo ou da URL.

| Artefato | Origem | Verificação |
|---|---|---|
| `LPA_PAdES.der`, `PA_PAdES_AD_RB_v1_3.der` | `tools/engine-research/fetch_official_artifacts.py` (hash pinado em `sources.json`) | SHA-256 pinado. A LPA é autenticada pelo Engine na aceitação. |
| `LPA_PAdES.p7s` | `http://politicas.icpbrasil.gov.br/LPA_PAdES.p7s` | O `*-sha256.txt` publicado é só conferência, porque vem por HTTP. A autenticidade vem da assinatura CMS, da identidade (CNPJ do ITI), do papel e da cadeia, verificados pelo Engine. |
| AC Raiz v5 e v12 | `https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv{5,12}.crt`, por HTTPS com o trust store do sistema | O builder do trust bundle só aceita as raízes cujo hash DER está pinado no build (`ROOT_V5`, `ROOT_V12`). |
| AC Presidência da República v5 (AC do signatário da LPA) | `http://repositorio.serpro.gov.br/cadeias/acprv5.p7b` (AIA do certificado do ITI) | Encadeamento até a raiz pinada, verificado pelo Engine. O `.p7s` traz só o certificado do ITI. |
| LCRs da cadeia da LPA | `http://repositorio.serpro.gov.br/lcr/acprv5.crl` e `http://acraiz.icpbrasil.gov.br/LCRacraizv5.crl` | Assinatura e validade verificadas pelo Engine. A LCR da AC PR v5 tem ciclo de 1 dia: baixar no dia da execução. |
| Cadeia e LCRs do titular | AIA e CRL DP do certificado do titular | Idem. Com `init --online-revocation`, o Engine coleta sob a política E5c (SSRF guardado). |

O operador **não desabilita** verificações. Se o bundle real não autenticar, isso é bloqueio, não ajuste.

Ensaio de 08/12/2026, só com artefatos públicos e sem certificado pessoal:
- hashes conferidos;
- trust bundle oficial montado;
- assinatura CMS da LPA, CNPJ do ITI, papel do signatário, cadeia até AC Raiz v5 e LCRs aprovados;
- aceitação da LPA **recusada** com `LPA_DATES_INCOHERENT` (B-01, §6).

## 5. Harness (`tools/engine-research/interop/`, somente desenvolvimento)

O harness reutiliza o Engine e não é uma segunda implementação. Não é API pública e não altera o fluxo de produção. Cada etapa roda em processo próprio.

| Etapa | Processo | O que faz |
|---|---|---|
| `init` | harness | Diretório 0700, marcador, chave de estado aleatória. |
| `provision` | harness | Monta o trust bundle (raízes pinadas) e o bundle de políticas, e executa `accept_policy_lpa()`. |
| `pdf` | harness | PDF sintético de texto fixo, sem dados pessoais, e seu SHA-256. |
| `export-public` | **signatário** | Abre o PKCS#12 e grava só os certificados públicos (DER). |
| `diagnose` | harness | Diagnóstico sanitizado (§7). |
| `prepare` | harness (**A**) | `PreparationService.prepare(policy="icpbr-pades-rb")` e `signed_attributes_digest`. |
| `sign` | **signatário** | Mostra a preparação e o prefixo do digest, e exige digitar `SIGN`. Confere o certificado com a preparação. RSA PKCS#1 v1.5 com `Prehashed(SHA256)`, sem duplo hash. Grava só a assinatura bruta. Core dump desabilitado. |
| `complete` | harness (**B**) | Novo processo: retoma o estado cifrado, verifica vínculos e assinatura, revalida as normas e publica (E4/E7b). |
| `verify` | harness | Checagens independentes, OpenSSL, `validate_pdf` do Engine e evidência sanitizada. |
| `cleanup` | harness | Remove o diretório, só se o marcador for exato e o dono for o usuário. |

A chave privada existe só na memória do processo signatário. Nunca é exportada para PEM nem copiada. O processo que importa o Engine nunca abre o PKCS#12. O Python não garante zerar memória, por isso o processo termina logo após a operação.

## 6. Bloqueio B-01 — data de assinatura da LPA oficial

- **Fato.** A `LPA_PAdES` vigente (hash pinado `ffb2404d…`) declara `signingTime` 15/09/2026 14:50:50Z e `nextUpdate` 01/01/2027. Entre as duas datas há 108 dias. A página do ITI publica o ciclo como de 03/10/2026 a 01/01/2027: 90 dias, assinado com 18 dias de antecedência.
- **Regra do Engine (E7B1-R01, [I] aprovada).** Exige `nextUpdate − agora ≤ 90 d` e, quando há `signingTime`, também `nextUpdate − signingTime ≤ 90 d`. A segunda condição recusa a LPA oficial.
- **Base [N].** DOC-ICP-15.03 Anexo 3 §4.3 diz que a LPA é atualizada no máximo a cada 90 dias e traz a data da próxima atualização. O texto limita o **ciclo de publicação**. Não limita a distância entre a assinatura e o `nextUpdate`.
- **Diagnóstico (em memória, repositório intocado).** Com o limite da segunda condição afrouxado, a LPA oficial autentica (`LPA_AUTHENTICATED`). A data é o único impedimento.
- **Proposta [D], pendente de aprovação humana** (altera decisão aprovada):
  - **(A, recomendada)** Manter `nextUpdate − agora ≤ 90 d`, `signingTime ≤ agora` e `signingTime < nextUpdate`. Remover `nextUpdate − signingTime ≤ 90 d`. O frescor continua limitado pela primeira condição e pela aceitação monotônica.
  - **(B)** Manter a condição com uma tolerância explícita de assinatura antecipada, por exemplo 90 + 30 d. A tolerância seria empírica, e não normativa.
- **Se aprovada.** Reprodução sintética sanitizada (LPA assinada 108 d antes do `nextUpdate`), correção com regressão positiva e negativa, mutação dedicada e reexecução dos controles históricos de datas (E7b.1). Registrar como emenda da E7B1-R01.

## 7. Critérios do certificado e diagnóstico sanitizado

O certificado precisa ser ICP-Brasil A1 vigente e não revogado, com RSA ≥ 2048, KU digitalSignature (nonRepudiation opcional), cadeia até AC Raiz v5 ou v12 e EKU ausente ou compatível com assinatura.

`diagnose` informa só:
- prefixo de 16 hex do SHA-256 do certificado;
- tipo e tamanho da chave;
- KU/EKU resumidos;
- validade e dias restantes;
- **status** da identificação do titular (nunca o valor);
- número de certificados da cadeia;
- âncora;
- checks do Engine (perfil ICP) e decisão.

Nunca informa nome, CPF/CNPJ ou número de série completo.

## 8. Roteiro da execução real (após B-01 e autorização 1)

```sh
export W=/private/tmp/signport-e8-$(date +%Y%m%d)   # fora do repo e do home sincronizado
export A=/private/tmp/signport-e8-artifacts         # artefatos oficiais (§4), 0700
U="uv run --project apps/engine --locked python -I"
H=tools/engine-research/interop/signport_interop.py; S=tools/engine-research/interop/external_signer.py
$U $H init "$W" --online-revocation
$U $H provision "$W" --roots "$A/ICP-Brasilv5.crt" "$A/ICP-Brasilv12.crt" \
   --lpa "$A/LPA_PAdES.der" --lpa-signature "$A/LPA_PAdES.p7s" --pa "$A/PA_PAdES_AD_RB_v1_3.der" \
   --lpa-chain "$A/acprv5.der" --lpa-crl "$A/acprv5.crl" "$A/LCRacraizv5.crl"
$U $H pdf "$W"
$U $S export-public "$W" --pkcs12 /CAMINHO/EXPLICITO/certificado.pfx   # senha sem eco
$U $H diagnose "$W" [--chain AC_do_titular.der ...]                      # revisar antes de seguir
$U $H prepare "$W"                                                      # processo A
$U $S sign "$W" --pkcs12 /CAMINHO/EXPLICITO/certificado.pfx            # confirma SIGN, senha sem eco
$U $H complete "$W"                                                     # processo B
$U $H verify "$W"                                                       # evidência sanitizada
```

O PDF assinado (`$W/main.signed.pdf`) **contém o certificado público do titular**: nome, CPF e número de série. São dados pessoais. Ele não sai do diretório privado sem a autorização 2. Ao assistente, o operador repassa só o JSON de `diagnose` e `verify`, que é sanitizado.

## 9. Verificação independente e validação interna

Checagens independentes do `verify`, sem pyHanko:
- SHA-256 do PDF original;
- ByteRange cobre tudo menos `/Contents`, e o original é preservado como prefixo;
- padding zero e CMS destacado com um SignerInfo;
- exatamente os 4 atributos assinados: contentType, messageDigest, signingCertificateV2 e sigPolicyId; signingTime ausente;
- messageDigest igual ao SHA-256 do ByteRange;
- ESSCertIDv2 único, igual ao certificado do signatário;
- OID da PA e hash **interno** da PA, diferente do hash do arquivo;
- DigestAlgorithms e SignatureAlgorithm com OID e parâmetros;
- DER canônico;
- `/Filter /PBAD_PAdES`, `/SubFilter /PBAD.PAdES`, `/M` presente; `/Cert`, `/R` e `/Prop_AuthType` ausentes;
- `openssl cms -verify` (matemática e cadeia até as raízes pinadas, com mensagens de erro só de uma allowlist).

Validação interna: `validate_pdf(expected_policy="icpbr-pades-rb")`, com as dimensões do Engine e as regras normativas (E7c).

## 10. VALIDAR (após autorização 2)

O operador envia manualmente `$W/main.signed.pdf` em https://validar.iti.gov.br. Não há automação nem repetição sem nova autorização.

Transcrever só indicadores sem dados pessoais:
- resultado geral;
- política identificada e versão;
- status de integridade, cadeia, revogação e atributos obrigatórios;
- alertas.

O relatório original, as capturas de tela e o PDF ficam fora do Git e são apagados no `cleanup`.

## 11. Casos de interoperabilidade

| Caso | Status |
|---|---|
| Principal AD-RB 1.3 | Pronto (sintético verde). |
| Assinatura incremental (segunda assinatura) | Pronto (sintético verde: `prepare --name second --input $W/main.signed.pdf`). |
| Adobe Reader | Manual, sem confundir a confiança do Adobe com a do ICP-Brasil. Registrar só a exibição. |
| Q-02 `Adobe.PPKLite` + `ETSI.CAdES.detached` | **Limitação**: o Engine só gera PBAD. Uma variante exigiria uma implementação paralela (vedada). Fica fora, salvo autorização para um spike descartável fora do Engine. |
| Q-03 NULL em `digestAlgorithm` | **Limitação**: o Engine gera parâmetros ausentes (RFC 5754 §2 [N]: gerar ausente, aceitar ambos). A variante NULL exigiria reescrever o CMS fora do Engine. O caso se justifica só se o VALIDAR rejeitar o caso principal por esse motivo. |

## 12. Divergências

- **VALIDAR reprova e o Engine aprova.** É defeito do Engine até prova em contrário. Fazer uma reprodução sintética sanitizada e corrigir com fundamento, regressão e mutação.
- **Engine reprova e o VALIDAR aprova.** Investigar o escopo; nada é afrouxado automaticamente. B-01 é desse tipo, ainda antes do VALIDAR.
- Nenhum ajuste para "passar no VALIDAR" sem base normativa. Sem tentativa e erro, sem novos uploads sem autorização.

Observação: o pyHanko grava `/M (D\072…)`, com escape octal de `:`. A string PDF é equivalente; o comportamento será registrado na interoperabilidade.

## 13. Evidência e limpeza

A nota `docs/architecture/notes/P1-E8-interoperability.md` é escrita ao fim e só contém dados sanitizados:
- data e commit do Engine;
- versões de Python, pyHanko, certvalidator, cryptography e OpenSSL;
- política e OID;
- SHA-256 do PDF sintético;
- resultados do OpenSSL e da validação local;
- indicadores do VALIDAR transcritos;
- divergências, limitações e referências normativas.

Antes de qualquer commit, revisar o diff e o índice.

Limpeza: `$U $H cleanup "$W"` e remoção de `$A`. A remoção apaga os arquivos (unlink), mas não garante apagamento físico. Com FileVault ativo o risco é residual.

## 14. Critérios de aceite

- [ ] B-01 resolvido com decisão aprovada, regressão e mutação.
- [ ] Harness sintético verde. Feito em 08/12/2026: 4 testes, incluindo a assinatura incremental.
- [ ] Execução real conforme o §8, com a autorização 1.
- [ ] OpenSSL e checagens independentes verdes; validação local `valid` com `policy = passed`.
- [ ] VALIDAR: PDF aceito como conforme à PA AD-RB 1.3 (autorização 2), indicadores transcritos.
- [ ] Nota de evidência sanitizada. Gate completo uma vez antes da publicação final (OpenSSL e legacy obrigatórios, zero skips, P0).

## 15. Pendências normativas (análise E8, 08/12/2026)

1. **Temporal.**
   - [N] DOC-ICP-15.01 v4.0 2.2.3.11: Tdec ∈ Ivu, Tref ∈ Ivu, Tdec < Tref (definições no DOC-ICP-15 §6.12).
   - [N] Sem exigência de `/M`. A PA AD-RB exige só Type, Filter, SubFilter, Contents e ByteRange.
   - [I] Ausência de `/M` não é falha de Tdec ∈ Ivu.
2. **Texto da PA 1.3.**
   - O 15.03 compilado no gov.br é a v9.0 e traz até a 1.2.
   - A 1.3 vem do artefato e da v9.1 citada na E7a. Não foi relido.
   - Os valores PBAD vêm do artefato (extensão 2.16.76.1.8.1).
3. **Signatário da LPA.**
   - [N] 15.03 Anexo 3 §4.4: certificado de pessoa jurídica do ITI. §7.3: verificar no momento atual.
   - [I] Identidade pelo CNPJ 04039532000193. Não há publicação oficial do sujeito ou da impressão digital.
   - Pergunta ao ITI.
4. **Âncoras.**
   - [N] A PA 1.2/1.3 cita v5 e v12.
   - A página do ITI não publica impressões digitais.
   - [D] Pin local do hash DER, marcado como "não publicado pelo ITI".
5. **Ed448.**
   - [N] 15.03 §5.2.3.1.1.2: 456 bits.
   - [I] 456 = 57 octetos codificados (RFC 8032/8410); 448 é o tamanho da curva.
   - Não implementado na E8.
6. **AlgorithmIdentifier.**
   - [N] RFC 5754 §2: gerar SHA-2 sem parâmetros e aceitar ausente ou NULL. §3.2: sha*WithRSAEncryption com NULL.
   - O Engine gera sha256 sem parâmetros e sha256WithRSAEncryption com NULL (verificado no sintético).

Perguntas abertas ao ITI:
- identidade e rotação do signatário da LPA;
- impressões digitais oficiais das raízes;
- Ed448: 456 × 448;
- exigência de `/Filter /PBAD_PAdES` no VALIDAR;
- texto da PA 1.3 (v9.1).
