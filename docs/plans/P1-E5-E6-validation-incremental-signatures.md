# P1 — E5–E6: validação e assinaturas incrementais (plano detalhado)

Estado:
- **Aprovado em 30/11/2026** com as decisões da §17, que prevalecem sobre o texto das demais seções onde houver divergência.
- E5a autorizada na `feat/engine-validation`.
- E5 (E5a, E5b, E5c) concluída: PR #4 mergeado como `2575413` em 30/11/2026.
- E6a autorizada em 30/11/2026 na `feat/engine-incremental-signatures`; E6b aguarda autorização própria. Ajustes da E6a na §18.

Base:
- `main` em `9dfa036`: E3–E4 mergeadas pelo PR #3, CI verde, 248 testes do Engine e 279 da P0.
- SPEC v2.3.1 (§§4 ENG-01/ENG-05, 5, 7, 10, 11, 25.2) e ROADMAP.
- `AGENTS.md` e `apps/engine/AGENTS.md`.
- Planos `P1-engine-cryptographic-core.md` e `P1-E3-E6-persistence-finalization-validation.md` (§§8–9 e 15.5, que este documento detalha e, onde houver divergência, substitui depois de aprovado).
- Notas `P1-E2-pyhanko-spike.md`, `P1-E3-E4-persistence-finalization.md` e `P1-E3-E4-code-review.md`.
- Contratos `packages/protocol` (`engine/api.schema.json`, `common.schema.json`, `errors.schema.json`, `openapi/engine.v1.yaml`).

Versões em uso, confirmadas no código instalado: pyHanko 0.38.2, pyhanko-certvalidator 0.33.0, aiohttp 3.14.5 (já transitiva), cryptography 50.0.2 e asn1crypto 1.5.1.

Branches (D10 aprovada):
- `feat/engine-validation`: E5a, E5b e E5c;
- depois, `feat/engine-incremental-signatures`: E6a e E6b, criada a partir da `main` atualizada.

Fora de escopo nesta etapa:
- AD-RB e OIDs DOC-ICP-15 (E7);
- VALIDAR/ITI (E8);
- API HTTP e FastAPI (E9–E10);
- carimbo de tempo e LTV;
- certificar documentos;
- certificado A1 real.

---

## 0. Fatos verificados nas bibliotecas fixadas (impactam o desenho)

| # | Fato (código instalado) | Consequência |
|---|---|---|
| B1 | `ValidationContext(trust_roots=None)` cai na lista de confiança do sistema operacional, e `extra_trust_roots` acrescenta a ela | Nunca construir `ValidationContext` fora de uma única fábrica que exige um `TrustStore` não vazio; `extra_trust_roots` é proibido |
| B2 | `revocation_mode="hard-fail"` = `CHECK_IF_DECLARED`: um signatário revogado e sem CRL DP sai válido (achado crítico de E2) | Usar sempre `revinfo_policy=CertRevTrustPolicy(RevocationCheckingPolicy(CRL_OR_OCSP_REQUIRED, CRL_OR_OCSP_REQUIRED), freshness=…)`; o parâmetro `revocation_mode` nunca é passado |
| B3 | Com revogação essencial, `allow_fetching=False` e `crls`/`ocsps` = `None`, o construtor lança `ValueError` | Passar sempre listas, mesmo vazias, e classificar a ausência como `REVOCATION_SOURCE_UNAVAILABLE` |
| B4 | `moment` explícito (validação em ponto no tempo) **não pode** ser combinado com `allow_fetching=True` | Busca online só com validação "agora"; validação em instante passado só offline |
| B5 | Com `allow_fetching=True` e `fetchers=None`, o certvalidator instancia `_default_fetcher_backend()` (aiohttp), que **segue redirecionamentos**: `session.get`/`post` sem `allow_redirects=False`, até 10 saltos. Também lê o corpo **sem limite** (`response.read()`) | Os fetchers padrão não servem. Implementar `CRLFetcher`/`OCSPFetcher`/`CertificateFetcher` próprios (API pública `fetchers.api`) sobre um cliente restrito, passados por `fetchers=` |
| B6 | `fetchers.common_utils.format_ocsp_request` e `process_ocsp_response_data` são públicos | A montagem e o processamento OCSP (nonce, CertID) ficam com o certvalidator, não com código próprio |
| B7 | `requests` não está instalado; `requests_fetchers` não importa | Teste de higiene garante que continue assim (nenhum fetcher alternativo) |
| B8 | As indicações AdES do pyHanko (`AdESIndeterminate.TRY_LATER`, `CERTIFICATE_CHAIN_GENERAL_FAILURE` …) não distinguem com segurança "evidência indisponível" de "evidência inválida" | Avaliação própria das evidências (`EvidenceAssessor`, §3.5), feita antes, com a mesma política, apenas para classificar; a decisão continua sendo do certvalidator |
| B9 | `PdfSigner._enforce_certification_constraints` recusa DocMDP P=1 ("Author signature forbids all changes"), mas tem um TODO: **não** aplica os locks FieldMDP/`/Lock` de assinaturas de aprovação anteriores | O Engine faz uma pré-verificação própria de FieldMDP e `/Lock` antes de preparar (§5.3) |
| B10 | `PdfSignatureStatus` expõe `intact`, `valid`, `trusted`/`trust_problem_indic`, `revocation_details`, `coverage`, `diff_result`, `docmdp_ok`, `modification_level` (`NONE`, `LTA_UPDATES`, `FORM_FILLING`, `ANNOTATIONS`, `OTHER`) e `validation_time` | Base do mapeamento para `SignatureChecks` (§3.7) |
| B11 | `KeyUsageConstraints(key_usage, key_usage_forbidden, extd_key_usage, explicit_extd_key_usage_required, match_all_key_usages)` | O perfil de uso de chave é declarativo e por perfil (§3.4) |
| B12 | Hoje o campo de assinatura do Engine tem nome fixo (`SignPortSignature1`), e `bind_signature_field` exige o nome exatamente uma vez | Na E6 o nome do campo passa a ser único por preparação (§5.2); o vínculo estrutural continua por nome |

---

## Parte I — E5: validação

### 1. Escopo
1. `ValidationService`:
   - valida um PDF assinado (artefato do próprio Engine ou bytes fornecidos);
   - produz `ValidationReport` (P0);
   - persiste o relatório cifrado com retenção.
2. `CertificateService`:
   - `inspect` (gera `CertificateInfo`);
   - `validate` (gera `CertificateValidation`), com a mesma pilha de confiança e revogação.
3. Trust stores explícitos e versionados.
4. Política de revogação estrita, offline por padrão.
5. Busca online opcional (desligada), com proteção contra SSRF.
6. Integração com a finalização: `completed` continua significando apenas "assinado e vinculado". A validação é uma operação separada, e o relatório dela é o que a liberação no Hub exige (ENG-05, HUB-07).

### 2. Arquitetura

```
src/signport_engine/
  validation/
    __init__.py
    trust.py          # TrustStore, TrustBundleManifest, load_trust_bundle()
    policy.py         # ValidationProfile (KU/EKU, algoritmos, limites), RevocationPolicy
    context.py        # build_validation_context(): ÚNICO ponto que cria ValidationContext
    evidence.py       # EvidenceAssessor: classifica CRL/OCSP (indisponível / inválida / válida)
    report.py         # modelo interno + mapeamento -> P0 ValidationReport / CertificateValidation
    service.py        # ValidationService, CertificateService
    limits.py         # orçamentos de recursos e timeouts
  network/
    __init__.py
    egress.py         # EgressPolicy, GuardedResolver, GuardedHttpClient (aiohttp)
    fetchers.py       # GuardedCRLFetcher, GuardedOCSPFetcher, RefusingCertificateFetcher
  persistence/
    sqlite.py         # + migração v2: tabela validations (cifrada) e referências de chave
```

Os nomes seguem a organização do SPEC §25.2 (`validation`). Trust store e revogação ficam em `validation/` porque só existem para ela; o cliente de rede fica isolado em `network/`, o único módulo autorizado a abrir sockets.

**Interfaces (assinaturas propostas):**

```python
class TrustStore:                       # imutável; nunca vazio
    bundle_id: str                      # p.ex. "synthetic-test" | "icp-brasil" (E7)
    version: str                        # vira ValidationReport.trust_bundle_version
    manifest_sha256: str
    roots: tuple[asn1crypto.x509.Certificate, ...]

def load_trust_bundle(path: Path, *, expected_manifest_sha256: str) -> TrustStore: ...

@dataclass(frozen=True)
class RevocationPolicy:
    online: bool                        # padrão False
    freshness: timedelta                # idade máxima aceita da evidência
    require_for_intermediates: bool = True   # sempre True no perfil padrão

def build_validation_context(
    trust: TrustStore, profile: ValidationProfile, revocation: RevocationPolicy,
    *, crls: Sequence[bytes], ocsps: Sequence[bytes], other_certs: Sequence[bytes],
    moment: datetime | None, fetchers: GuardedFetchers | None,
) -> ValidationContext: ...

class ValidationService:
    async def validate_artifact(self, artifact_ref: str, *, expected_sha256: str,
                                expected_policy: str | None = None,
                                expected_certificate_sha256: str | None = None,
                                evidence: RevocationEvidence | None = None) -> ValidationRecord: ...
    async def validate_pdf(self, pdf: bytes, *, expected_sha256: str, ...) -> ValidationRecord: ...
    def get(self, validation_id: str) -> ValidationRecord: ...
    def cleanup(self, *, limit: int = 500) -> dict[str, int]: ...

class CertificateService:
    def inspect(self, certificate_der: bytes) -> dict[str, object]: ...        # CertificateInfo
    async def validate(self, certificate_der: bytes, chain_der: Sequence[bytes], *,
                       validation_time: datetime | None = None,
                       evidence: RevocationEvidence | None = None) -> dict[str, object]: ...
```

**Regras da fábrica (`context.py`):**
- É o único lugar autorizado a chamar `ValidationContext(...)`. Um teste AST de higiene rejeita qualquer outro uso em `src`.
- Sempre passa:
  - `trust_roots` (do `TrustStore`);
  - `revinfo_policy` (B2);
  - `crls` e `ocsps` como listas (B3);
  - `allow_fetching = revocation.online`;
  - `fetchers = GuardedFetchers` quando online, senão `None`.
- Nunca passa `extra_trust_roots`, `revocation_mode` nem `fetcher_backend`.
- `moment`:
  - offline: o instante pedido;
  - online: `None` (B4); o instante efetivo vai para `checked_at`.

### 3. Validação

#### 3.1 Separação das dimensões

O relatório separa quatro camadas, que nunca se compensam:

| Camada | Checks P0 | Fonte |
|---|---|---|
| Integridade criptográfica | `integrity`, `coverage`, `modifications` | pyHanko (`intact`, `valid`, `coverage`, `diff_result`, `docmdp_ok`) mais as verificações estruturais próprias já existentes (`bind_signature_field`, ByteRange) |
| Confiança | `chain`, `validity_period`, `key_usage` | certvalidator com `TrustStore` explícito e `ValidationProfile` |
| Revogação | `revocation` | certvalidator com política estrita, mais a classificação do `EvidenceAssessor` |
| Conformidade normativa | `policy`, `timestamp` | E7. Na E5: `policy` = `not_applicable` sem `expected_policy`, ou `indeterminate`/`POLICY_NOT_EVALUATED` com ele; `timestamp` = `not_applicable` (sem carimbo na P1) |

Validade criptográfica **não** é conformidade ICP-Brasil (descrição de `ValidationReport` na P0).

#### 3.2 Trust stores
- **Formato do bundle:** diretório com `manifest.json` (`bundle_id`, `version`, `created_at`, `certificates: [{file, sha256, subject_hint}]`) e os DERs.
- **Configuração:** `ENGINE_TRUST_BUNDLE_DIR` e `ENGINE_TRUST_BUNDLE_SHA256` (SHA-256 do manifesto, obrigatório). Divergência, arquivo ausente, hash de certificado divergente, certificado não-CA ou bundle vazio → o Engine **não inicia** (`ConfigurationError`).
- **Âncoras:** somente certificados raiz autoassinados com `basicConstraints CA=TRUE` e `keyCertSign`. Intermediárias vêm da cadeia do documento ou do pedido (`other_certs`), nunca como âncora.
- **Separação:** `bundle_id` distingue o store sintético (testes, gerado em memória ou `tmp_path`) do ICP-Brasil, que só entra na E7 por script com hash fixado (L08, sem redistribuição no Git). O Engine carrega exatamente um bundle por processo.
- **Proibições:**
  - sem `certifi`, sem raízes do sistema e sem raízes enviadas pelo cliente (`ValidateCertificateRequest` ignora-as por contrato);
  - um teste com `filterwarnings=error` falha diante de qualquer `DeprecationWarning` de fallback;
  - um teste monkeypatch faz `certifi.where()` e a carga de raízes do sistema lançarem exceção, e a suíte passa.

#### 3.3 Cadeia de certificação
- Construção e validação de caminho pelo certvalidator (RFC 5280: assinatura, nomes, `basicConstraints`, `pathLen`, políticas, algoritmos fracos via `DisallowWeakAlgorithmsPolicy`, RSA < 2048 recusado pelo perfil).
- AIA (busca de emissor) **desativado**: `RefusingCertificateFetcher`. A cadeia precisa vir do CMS ou do pedido.
- Limites: profundidade máxima de 6, no máximo 50 certificados adicionais e tamanho por certificado.

#### 3.4 Vigência, KeyUsage e EKU (perfil)
- **`ValidationProfile`** declarativo:
  - `synthetic`: KU exige `digitalSignature` **e** `nonRepudiation` (`match_all_key_usages=True`); proíbe `keyCertSign` na folha; EKU não exigido (`explicit_extd_key_usage_required=False`), mas, se presente com `anyExtendedKeyUsage` ausente e sem uso compatível, falha;
  - `icp-brasil`: definido na E7 conforme DOC-ICP-04/15.
- **Vigência sem carimbo de tempo** (nenhuma prova de existência na P1): a folha ou CA expirada, ou ainda não válida, no instante de validação resulta em `validity_period=failed` (`CERT_EXPIRED` / `CERT_NOT_YET_VALID`) e decisão `invalid`. Isso alinha com o SPEC §11 ("certificado vencido → bloqueado"). *Decisão D3.*
- O `/M` declarado no PDF nunca é usado como verdade (`signer_reported_dt` é só informativo).

#### 3.5 Revogação — política estrita e risco crítico de E2
1. **Regra:** `CRL_OR_OCSP_REQUIRED` para a folha **e** para as intermediárias. Sem soft-fail, sem `CHECK_IF_DECLARED` e sem modos legados.
2. **Resolução do risco de E2:**
   - o teste `test_legacy_hard_fail_mode_skips_crls_without_distribution_points` é preservado e continua documentando o comportamento da biblioteca;
   - um novo teste, `test_production_path_rejects_revoked_signer_without_crl_dp`, monta o mesmo cenário pela fábrica de produção e exige `revocation=failed/REVOKED` e decisão `invalid`;
   - uma mutação que troque a regra por `CHECK_IF_DECLARED` precisa ser detectada.
3. **`EvidenceAssessor`** (classificação; não substitui o certvalidator). Para cada certificado do caminho e cada evidência:
   - **CRL:**
     - assinatura verificada pela chave do emissor do certificado (ou por um emissor de CRL indireta autorizado: `cRLSign` e cadeia própria);
     - `issuer` igual ao do certificado;
     - `thisUpdate ≤ instante ≤ nextUpdate`, e `nextUpdate` presente;
     - idade ≤ `freshness`;
     - escopo pelo IDP, quando houver: sem *delta*, sem `onlyContainsAttributeCerts` e coerência com CA/folha;
     - extensões críticas desconhecidas → inválida.
   - **OCSP:**
     - assinante = CA emissora **ou** responder delegado com EKU `id-kp-OCSPSigning`, emitido pela CA emissora e dentro da vigência;
     - `CertID` correspondente;
     - `thisUpdate`/`nextUpdate` e `producedAt` dentro da janela;
     - nonce conferido quando a requisição foi online.
   - **Resultado por certificado:**
     - `REVOKED`: revogado com evidência válida;
     - `REVOCATION_EVIDENCE_INVALID`: há evidência, mas nenhuma é válida;
     - `REVOCATION_SOURCE_UNAVAILABLE`: nenhuma evidência, rede, timeout, URL bloqueada ou resposta acima do limite;
     - OK: evidência válida e não revogado.
4. **Combinação com o certvalidator.** A decisão final da dimensão segue a regra mais conservadora:
   - se o certvalidator indicar revogação → `failed/REVOKED`;
   - se indicar falha de revogação por qualquer motivo → `indeterminate`, com o código do `EvidenceAssessor`, ou `REVOCATION_CHECK_FAILED` quando ele não souber dizer;
   - `passed` exige **as duas fontes** OK.
5. **`certificateHold`** (suspensão) → `failed/REVOKED`. Suspensão não é tratada como válida.
6. **Ausência de evidência nunca resulta em `valid`.** Teste de propriedade: sem nenhuma CRL/OCSP, a decisão nunca é `valid`, para todas as combinações dos demais checks.

#### 3.6 Busca online (desligada por padrão)
- **Configuração:**
  - `ENGINE_REVOCATION_FETCH=off|on` (padrão `off`);
  - limites `ENGINE_REVOCATION_MAX_BYTES` (10 MiB), `ENGINE_REVOCATION_REQUEST_TIMEOUT_MS` (5000), `ENGINE_REVOCATION_TOTAL_TIMEOUT_MS` (20000), `ENGINE_REVOCATION_MAX_CONCURRENCY` (4) e `ENGINE_REVOCATION_MAX_FETCHES` (16 por validação).
- **Dependência:** `aiohttp==3.14.5` promovido a dependência direta e fixada (mesma versão do lock; nenhuma nova biblioteca). Licença Apache-2.0; transitivas `yarl`, `multidict`, `frozenlist`, `aiosignal`, `aiohappyeyeballs`, `propcache` e `attrs` (Apache-2.0/MIT), todas já no `uv.lock`. Isso diverge do SPEC §25.2, que cita HTTPX; ver *incompatibilidade I1*.
- **`EgressPolicy`** (valida cada URL antes de qualquer resolução):
  - esquema `http` ou `https`; porta efetiva 80 ou 443;
  - sem `userinfo`; host com no máximo 253 caracteres, normalizado por IDNA;
  - sem IP literal privado;
  - URL com no máximo 2048 bytes e no máximo 8 URLs por certificado (CRL DP + AIA-OCSP).
- **`GuardedResolver`** (`aiohttp.abc.AbstractResolver`):
  - resolve com `getaddrinfo` e descarta o resultado inteiro se **algum** endereço for:
    - loopback, `0.0.0.0/8`;
    - RFC 1918, CGNAT 100.64/10;
    - link-local (169.254/16, inclusive 169.254.169.254, e fe80::/10);
    - ULA fc00::/7, multicast, broadcast;
    - reservados/documentação, IPv4 mapeado ou compatível em IPv6, 6to4/Teredo que embutam privados, NAT64 `64:ff9b::/96` com privado embutido;
  - a conexão é feita no IP já validado, sem nova resolução (`use_dns_cache=False`), o que protege contra DNS rebinding;
  - a lista de bloqueio usa `ipaddress` (`is_global` mais as regras explícitas acima).
- **`GuardedHttpClient`:**
  - `ClientSession(trust_env=False)`: ignora `HTTP(S)_PROXY`, `NO_PROXY` e `.netrc`, impedindo desvio por proxy;
  - `allow_redirects=False` em toda requisição; qualquer 3xx → indisponível;
  - leitura em blocos com teto (`Content-Length` acima do limite → aborta antes de ler);
  - timeout por requisição e orçamento total (`asyncio.timeout`); semáforo de concorrência; sem cookies, sem cache, sem compressão;
  - HTTPS com verificação padrão (hostname e cadeia do sistema **para TLS**, que é distinto do trust store de assinatura);
  - `User-Agent` genérico sem dados da instalação.
- **Fetchers** (`fetchers.py`):
  - `GuardedCRLFetcher`/`GuardedOCSPFetcher` implementam a API pública `fetchers.api` e usam `GuardedHttpClient`;
  - o OCSP usa `format_ocsp_request` e `process_ocsp_response_data` (B6);
  - `RefusingCertificateFetcher` (sem AIA);
  - toda exceção vira "indisponível" com motivo interno.
- **Bloqueio de mecanismos alternativos:**
  - a fábrica nunca deixa `fetchers=None` com `allow_fetching=True`;
  - um teste monkeypatcha `_default_fetcher_backend` para lançar e exercita o modo online;
  - um teste de higiene AST proíbe `aiohttp`, `socket`, `urllib.request`, `http.client`, `requests` e `httpx` fora de `network/`;
  - uma fixture global de testes bloqueia `socket.connect` exceto para o servidor local controlado;
  - o lock garante que `requests` não está instalado (B7).
- **Testes SSRF** (servidor local controlado + resolvedor injetado): loopback, 169.254.169.254, RFC 1918, IPv6 ULA/mapeado/NAT64, redirecionamento 301/302/307 para IP interno, porta 8080, `userinfo`, `file://`, resposta acima do limite, resposta lenta (timeout), rebinding (primeira resolução pública, segunda privada, e a conexão nunca ocorre no IP privado), variável `HTTPS_PROXY` definida e ignorada.

#### 3.7 Mapeamento para P0 e classificação

Por assinatura (`SignatureChecks`):

| Check | `passed` | `failed` (código) | `indeterminate` (código) |
|---|---|---|---|
| `integrity` | `intact` e `valid`, CMS estrutural OK | `DIGEST_MISMATCH`, `SIGNATURE_INVALID`, `CMS_MALFORMED` | — |
| `coverage` | `ENTIRE_FILE` (última) ou `ENTIRE_REVISION` (anterior, ver E6) | `COVERAGE_INCOMPLETE` (ByteRange não cobre a revisão inteira, buracos ou sobreposição) | — |
| `chain` | caminho até âncora do bundle | `CHAIN_INVALID` (assinatura, `basicConstraints`, nomes) | `CHAIN_NOT_FOUND` (cadeia incompleta) |
| `validity_period` | vigente no instante | `CERT_EXPIRED`, `CERT_NOT_YET_VALID` (D3) | — |
| `revocation` | §3.5, ambas as fontes OK | `REVOKED` | `REVOCATION_SOURCE_UNAVAILABLE`, `REVOCATION_EVIDENCE_INVALID`, `REVOCATION_CHECK_FAILED` |
| `key_usage` | perfil satisfeito | `KEY_USAGE_INVALID`, `EXTENDED_KEY_USAGE_INVALID` | — |
| `policy` | (E7) | `EXPECTED_CERTIFICATE_MISMATCH` (D4) | `POLICY_NOT_EVALUATED` (com `expected_policy` antes da E7) |
| `timestamp` | (futuro) | — | `not_applicable` na P1 |
| `modifications` | E6 §6.3 | `MODIFICATION_NOT_PERMITTED`, `DOCMDP_VIOLATION`, `FIELDMDP_VIOLATION` | `MODIFICATION_UNCLASSIFIED` |

Decisão por assinatura:
- `invalid` se algum check for `failed`;
- senão `indeterminate` se algum for `indeterminate`;
- senão `valid`. `not_applicable` é neutro.

Decisão do documento:
- `invalid` se alguma assinatura for `invalid` ou se não houver assinatura (D5);
- senão `indeterminate` se alguma for `indeterminate`;
- senão `valid`.

`indeterminate` bloqueia a liberação automática (ENG-05). Os códigos seguem o padrão `^[A-Z][A-Z0-9_]*$`, até 64 caracteres. O exemplo do contrato (`REVOCATION_SOURCE_UNAVAILABLE`) é adotado, e não `REVOCATION_UNAVAILABLE` como no plano anterior.

Relatório (`ValidationReport`):
- `status`: `completed` quando a validação rodou até o fim; `failed` quando não pôde rodar (timeout, limite de recursos, erro interno), com `decision=null` e `checked_at=null` (D6);
- `trust_bundle_version` = `TrustStore.version`;
- `policy` = `expected_policy`, quando informada;
- os resultados internos detalhados (subindicações AdES e motivos do `EvidenceAssessor`) ficam só no registro interno, nunca na resposta.

#### 3.8 Persistência e retenção dos relatórios
- **Migração v2** (a v1 continua sendo a base, sem alteração): tabela `validations`.
  - Colunas: `validation_id`, `status`, `artifact_sha256`, `decision`, `report_envelope`, `report_key_id`, `created_at`, `checked_at`, `terminal_at`, `mac_key_id`, `row_mac`. É `STRICT`.
  - Os eventos reutilizam a cadeia autenticada, com uma tabela própria `validation_events` ou `preparation_events` generalizada (decidir na implementação, preferindo a menor mudança).
- **Cifragem:** o relatório é cifrado no envelope v2 com o novo `EnvelopeKind.VALIDATION_REPORT` → `Purpose.STATE`.
  - Não há nova finalidade HKDF, portanto nenhum contador novo nem mudança no catálogo (REV-15/18).
  - A AAD inclui o tipo, o `validation_id` e `artifact_sha256`.
  - O relatório contém hashes de certificados, que são identificadores pessoais indiretos, e por isso é tratado como dado sensível.
- **Integração com os mecanismos de E3–E4:**
  - `key_ids_referenced`, `rewrap_candidates`/`rewrap` e `key_ids_in_use` passam a incluir `validations`;
  - os testes REV-01 e REV-10 são estendidos: rewrap paginado cobre relatórios, e a aposentadoria é recusada enquanto um relatório usar a chave;
  - toda operação de validação usa `_shared()` (freshness REV-16/17) e `_guard()`.
- **Retenção:** `ENGINE_VALIDATION_RETENTION_SECONDS` (padrão 7 dias, contado de `terminal_at`). `cleanup()` remove o envelope primeiro (descarte lógico) e depois a linha, mantendo a ordem "referência antes do arquivo" de REV-07, embora aqui não haja arquivo.
- **Idempotência:** `validation_id` é UUIDv7 gerado pelo Engine. Não há deduplicação por conteúdo: cada pedido gera um relatório, porque o instante e as evidências mudam o resultado.

#### 3.9 Limites de recursos

Configuráveis, com padrões propostos:
- PDF ≤ `ENGINE_MAX_PDF_BYTES` (20 MiB);
- no máximo 20 assinaturas por documento (`ENGINE_MAX_SIGNATURES`, ≤ 100 pelo contrato);
- no máximo 64 revisões;
- CRL ≤ 10 MiB; no máximo 16 evidências por pedido;
- profundidade de cadeia ≤ 6;
- timeout total por validação de 60 s (`asyncio.timeout`);
- no máximo 2 validações concorrentes por processo (semáforo).

Excesso de tamanho → `PAYLOAD_TOO_LARGE`. Excesso de tempo → relatório `failed`. PDFs criptografados → `DOCUMENT_INVALID`.

#### 3.10 Cenários de falha (E5)

| # | Cenário | Esperado |
|---|---|---|
| V1 | Signatário revogado, sem CRL DP, CRL fornecida | `revocation=failed/REVOKED`, `invalid` |
| V2 | Nenhuma evidência | `indeterminate/REVOCATION_SOURCE_UNAVAILABLE` |
| V3 | CRL assinada por outra AC, ou vencida (`nextUpdate` passado) | `indeterminate/REVOCATION_EVIDENCE_INVALID` |
| V4 | OCSP de responder não autorizado (sem `OCSPSigning`) | `indeterminate/REVOCATION_EVIDENCE_INVALID` |
| V5 | Intermediária revogada, folha boa | `failed/REVOKED` |
| V6 | Intermediária sem evidência | `indeterminate` |
| V7 | `certificateHold` | `failed/REVOKED` |
| V8 | Cadeia incompleta | `chain=indeterminate/CHAIN_NOT_FOUND` |
| V9 | Raiz fora do bundle (raiz própria do cliente) | `chain` não `passed`; decisão nunca `valid` |
| V10 | Folha expirada ou ainda não válida | `validity_period=failed` |
| V11 | KU sem `nonRepudiation` / com `keyCertSign` | `key_usage=failed` |
| V12 | RSA-1024 / SHA-1 | `integrity` ou `chain` `failed` (algoritmo fraco) |
| V13 | Byte alterado em região coberta | `integrity=failed` |
| V14 | Timeout total | `status=failed`, `decision=null` |
| V15 | Bundle adulterado ou hash do manifesto divergente | Engine não inicia |
| V16 | SSRF (lista de §3.6) | Nenhuma conexão a destino bloqueado; `REVOCATION_SOURCE_UNAVAILABLE` |
| V17 | Relatório adulterado no banco | Falha fechada (MAC/AEAD) |
| V18 | `expected_sha256` divergente do artefato | Erro `DOCUMENT_HASH_MISMATCH` (pedido), sem relatório |
| V19 | `expected_certificate_sha256` divergente | `policy=failed/EXPECTED_CERTIFICATE_MISMATCH` (D4) |

---

## Parte II — E6: assinaturas incrementais

### 4. Escopo
1. Preparar a assinatura de um PDF que já contém assinaturas, por atualização incremental, preservando byte a byte todas as revisões anteriores.
2. Respeitar DocMDP e FieldMDP de assinaturas anteriores.
3. Validar cada assinatura individualmente e classificar as alterações posteriores a cada uma.
4. O Engine **não certifica** documentos na API v1: não existe campo no contrato, e `PdfSignatureMetadata.certify` fica sempre `False`, com teste. Documentos certificados aparecem só como entrada, gerados por pyHanko nos testes.

### 5. Preparação incremental
#### 5.1 Pré-condições
- **PDF:** parse estrito (já existente); sem criptografia; revisões ≤ 64; assinaturas existentes ≤ `ENGINE_MAX_SIGNATURES`.
- **Assinaturas existentes:** cada uma precisa estar estruturalmente íntegra. A estrutura é verificada de forma independente pelo `bind_signature_field` generalizado:
  - `ByteRange` com 4 inteiros, começando em 0, sem sobreposição nem buraco além do `/Contents`;
  - o gap contém exatamente o `/Contents` daquele dicionário;
  - a revisão coberta termina exatamente no `%%EOF` daquela revisão.

  Se houver uma assinatura anterior estruturalmente quebrada, a preparação é recusada com `DOCUMENT_INVALID` (decisão D7: não assinar sobre um documento já corrompido). A validade **de confiança** das anteriores não bloqueia a preparação; isso é papel do relatório e do Hub.

#### 5.2 Campo de assinatura
- O nome passa a ser único por preparação: `SignPort-<preparation_id sem hífens>`, com até 200 caracteres e só ASCII (o nome continua persistido no estado).
- Campo já existente com o mesmo nome → `DOCUMENT_INVALID`.
- Um campo vazio preexistente com outro nome é ignorado. O Engine sempre cria um campo novo e não preenche campos alheios nesta etapa (D8).
- `bind_signature_field` continua exigindo que o nome ocorra exatamente uma vez.

#### 5.3 DocMDP, FieldMDP e locks
1. **DocMDP** (assinatura de certificação existente):
   - P=1 → recusa (`DOCUMENT_INVALID`, "DocMDP forbids changes"). O pyHanko já recusa (B9), e o Engine verifica **antes** dele, com teste;
   - P=2 e P=3 → permitido adicionar assinatura.
2. **FieldMDP / `/Lock`** de assinaturas de aprovação anteriores (lacuna do pyHanko, B9):
   - o Engine lê `/Reference` → `/TransformMethod /FieldMDP` (`/Action All|Include|Exclude`, `/Fields`) e o `/Lock` dos campos;
   - se o novo campo, ou qualquer alteração que a preparação fará (o novo campo, a entrada em `/AcroForm /Fields` e anotações), cair num conjunto bloqueado, ou se um `/Lock` tiver `/P 1`, a preparação é recusada;
   - para ler esses dicionários usa-se a API do leitor do pyHanko (`pdf_utils.reader`, `sign.fields`), sem parser próprio.
3. **Pós-condição obrigatória**, antes de persistir:
   - `prepared[:len(original)] == original` (prefixo idêntico);
   - re-execução do *diff analysis* do pyHanko de cada assinatura anterior contra o PDF preparado (com `/Contents` zerado). Resultado exigido: nível ≤ `FORM_FILLING` e `docmdp_ok`. Caso contrário, `DOCUMENT_INVALID`;
   - esse comportamento com placeholder precisa ser confirmado no spike S2 (§9).

### 6. Validação de documentos com múltiplas assinaturas
#### 6.1 Por assinatura
Cada `EmbeddedPdfSignature` (via `PdfFileReader.embedded_signatures`) é validada individualmente:
- mesma fábrica de contexto e mesmo perfil;
- `diff_policy = StandardDiffPolicy` padrão do pyHanko, com DocMDP e FieldMDP considerados;
- o `SignatureReport` traz o `field_name` daquela assinatura.

#### 6.2 Estrutura por revisão
- Para cada assinatura:
  - o `ByteRange` estrutural (§5.1);
  - a revisão coberta, isto é, o offset do fim de revisão que corresponde a `ByteRange[2]+ByteRange[3]`;
  - a cobertura: `ENTIRE_FILE` apenas para a última assinatura sem atualizações depois dela; `ENTIRE_REVISION` para as anteriores.
- `CONTIGUOUS_BLOCK_FROM_START` ou qualquer cobertura parcial → `coverage=failed`.
- Bytes depois do último `%%EOF` coberto, que não formam uma revisão válida → `coverage=failed` na última assinatura.

#### 6.3 Classificação das alterações posteriores (`modifications`)

| `ModificationLevel` / situação | Resultado |
|---|---|
| `NONE`, ou só `LTA_UPDATES` (DSS/VRI, carimbo de documento) | `passed` |
| `FORM_FILLING` (inclui adicionar outra assinatura) | `passed` se DocMDP (P≥2) e FieldMDP permitirem; senão `failed/DOCMDP_VIOLATION` ou `FIELDMDP_VIOLATION` |
| `ANNOTATIONS` | `passed` só se DocMDP P=3 (ou sem certificação) e FieldMDP permitirem; senão `failed` |
| `OTHER` (conteúdo de página, objetos sobrescritos, fontes, estrutura) | `failed/MODIFICATION_NOT_PERMITTED` |
| Diff analysis sem conclusão (`SuspiciousModification`, erro de parse) | `failed/MODIFICATION_NOT_PERMITTED` (D9: mais conservador que `indeterminate`) |
| Campo de assinatura anterior removido ou esvaziado numa revisão posterior | `failed` (a assinatura some do conjunto; detectada comparando os campos de assinatura por revisão) |

Uma alteração incompatível com as permissões resulta em `failed`, e a decisão daquela assinatura é `invalid`. As outras assinaturas recebem a classificação delas próprias.

### 7. Cenários de falha (E6)

| # | Cenário | Esperado |
|---|---|---|
| M1 | Segunda assinatura por outro titular sintético | Ambas `valid`; prefixo preservado byte a byte |
| M2 | Documento certificado P=1 | Preparação recusada (`DOCUMENT_INVALID`) |
| M3 | Certificado P=2 → nova assinatura | Permitido; anterior `modifications=passed` |
| M4 | Certificado P=2 → anotação adicionada | Anterior `modifications=failed/DOCMDP_VIOLATION` |
| M5 | FieldMDP bloqueia o campo X; X alterado depois | `failed/FIELDMDP_VIOLATION` |
| M6 | FieldMDP `/Action All` → nova assinatura do Engine | Preparação recusada |
| M7 | Atualização maliciosa: troca de conteúdo de página | Anterior `modifications=failed`, decisão `invalid` |
| M8 | Objeto sobrescrito (redefinição de objeto assinado) | `failed` |
| M9 | Assinatura cobrindo revisão parcialmente / ByteRange com buraco | `coverage=failed` |
| M10 | Campo de assinatura anterior removido | `failed` |
| M11 | Assinatura anterior estruturalmente corrompida | Preparação recusada |
| M12 | Campo com o mesmo nome já existe | Preparação recusada |
| M13 | Bytes extras depois do último `%%EOF` | `coverage=failed` |
| M14 | Recuperação/crash na finalização sobre um PDF já assinado | Mesmas garantias de E4 (REV-05/06/19); recuperação só adota o artefato após a verificação semântica e estrutural, agora também das anteriores |
| M15 | Engine solicitado a certificar | Impossível: `certify` nunca é verdadeiro (teste) |

---

## Parte III — Segurança, regressão e qualidade

### 8. Preservação de E0–E4
- Todas as garantias permanecem e os testes existentes (248) não mudam de semântica:
  - três digests distintos; sem hash duplo; RSA verificada antes do claim;
  - envelope v2; catálogo de chaves; geração; locks; fencing; deadline; intents; durabilidade;
  - REV-01 a REV-19 e as correções posteriores (`mark_failed`).
- **Regressão explícita:**
  - rewrap, aposentadoria, freshness, cleanup e rollback documentados cobrem também `validations` (§3.8);
  - a recuperação (REV-05) continua usando `verify_signed_artifact`, generalizado para documentos com assinaturas anteriores;
  - `bind_signature_field` continua estrutural, sem parser próprio.
- As 42 mutações existentes continuam no conjunto, e as novas são acrescentadas (§10.3).

### 9. Spikes no início de cada subetapa (resultado registrado em nota)
- **S1 (E5a):**
  - confirmar no código instalado o comportamento da política estrita com CRLs e OCSP fornecidos;
  - o que o certvalidator expõe sobre a causa de falha de revogação (B8);
  - que `freshness` e `FreshnessReqType` se comportam como documentado.
- **S2 (E6a):** diff analysis das assinaturas anteriores contra o PDF preparado com placeholder zerado (§5.3), e leitura de FieldMDP/`/Lock` pela API do pyHanko.
- **S3 (E5c):** fetchers próprios plugados por `fetchers=`, sem qualquer instanciação do backend padrão (B5).

Se um spike mostrar que a biblioteca não atende, o plano é revisado antes de implementar.

### 10. Testes
#### 10.1 Unitários
- `TrustStore`/manifesto: hash divergente, não-CA, vazio, duplicado, arquivo extra.
- `EgressPolicy` e `GuardedResolver`: tabela exaustiva de endereços, incluindo IPv6 com embutidos.
- `EvidenceAssessor`: cada regra de CRL e OCSP, positiva e negativa.
- Mapeamento: tabela §3.7, com um teste por linha e coluna.
- Combinação de decisões, com teste de propriedade enumerativo sobre todas as combinações de status (sem `hypothesis`, que fica para E10).
- Higiene: AST da fábrica única, imports de rede, `certify` falso, ausência de `requests`.

#### 10.2 Integração
- PKI sintética estendida, gerada em memória com o `pki.py` existente:
  - intermediária revogada;
  - responder OCSP delegado, com e sem `OCSPSigning`;
  - CRL indireta;
  - `certificateHold`;
  - folha sem CRL DP;
  - RSA-1024.
- Servidor HTTP local (stdlib `http.server` numa thread, porta efêmera) para CRL e OCSP online, redirecionamentos, respostas grandes ou lentas e rebinding (resolvedor injetado).
- Validação de ponta a ponta:
  - prepare → complete (E4) → validate (E5), com o relatório validado contra `ValidationReport` da P0 (jsonschema, como nos testes atuais);
  - `CertificateValidation` e `CertificateInfo` validados contra a P0;
  - OpenSSL continua como verificador independente de integridade.
- Multiprocesso:
  - validação concorrente com rewrap (o lock exclusivo bloqueia);
  - processo desatualizado é recusado (REV-16) também em `validate`.
- E6: cenários M1–M15, com PDFs certificados gerados pelo pyHanko em teste (`certify=True`, `docmdp_permissions` P1, P2 e P3), sem nenhum PDF no Git (higiene).

#### 10.3 Mutações dirigidas (mesmo método de E3–E4)

| # | Mutação | Deve ser detectada por |
|---|---|---|
| N43 | Regra de revogação → `CHECK_IF_DECLARED` | V1 |
| N44 | Intermediárias `NO_CHECK` | V5/V6 |
| N45 | `trust_roots` omitido (fallback do sistema) | Higiene + V9 |
| N46 | `extra_trust_roots` em vez de `trust_roots` | V9 |
| N47 | Ausência de evidência tratada como `passed` | V2 + teste de propriedade |
| N48 | `EvidenceAssessor` não verifica a assinatura da CRL | V3 |
| N49 | OCSP sem checagem de `OCSPSigning` | V4 |
| N50 | `nextUpdate` ignorado | V3 |
| N51 | `certificateHold` aceito | V7 |
| N52 | `allow_redirects` verdadeiro | SSRF redirect |
| N53 | Resolver não filtra IPv4 mapeado em IPv6 | SSRF |
| N54 | `trust_env=True` | SSRF proxy |
| N55 | Teto de bytes removido | SSRF tamanho |
| N56 | Fetchers padrão permitidos (`fetchers=None`) | S3/higiene |
| N57 | `expected_certificate_sha256` ignorado | V19 |
| N58 | Expirado mapeado como `passed` | V10 |
| N59 | `indeterminate` tratado como `valid` na decisão | Teste de combinação |
| N60 | Pré-verificação FieldMDP removida | M6 |
| N61 | DocMDP P=1 não verificado pelo Engine | M2 (com o guard do pyHanko neutralizado no teste) |
| N62 | Pós-condição de prefixo removida | M1/M11 |
| N63 | `ANNOTATIONS` aceito com P=2 | M4 |
| N64 | `OTHER` classificado como `passed` | M7 |
| N65 | Rewrap ignora `validations` | REV-01 estendido |
| N66 | Aposentadoria ignora chaves de relatórios | REV-10 estendido |

### 11. Critérios de aceite por subetapa

**E5a — Trust store e política de revogação offline**
- [ ] Fábrica única; sem trust store explícito é impossível validar; nenhum fallback de raízes (testes B1, N45 e N46).
- [ ] V1–V12: classificação e códigos corretos; o teste de E2 preservado e o novo caminho de produção rejeita o caso.
- [ ] Ausência de evidência nunca resulta em `valid` (teste de propriedade).

**E5b — Relatório, persistência e serviço de certificados**
- [ ] `ValidationReport`, `CertificateValidation` e `CertificateInfo` válidos contra a P0 em todos os cenários.
- [ ] Migração v2; relatório cifrado; rewrap, aposentadoria, cleanup e freshness cobrem `validations` (N65 e N66).
- [ ] V13, V14 e V17–V19; limites de recursos.

**E5c — Busca online protegida (desligada por padrão)**
- [ ] `aiohttp` direto e fixado; nenhuma outra dependência.
- [ ] Todos os testes SSRF de §3.6; nenhuma conexão fora do servidor de teste (fixture de socket).
- [ ] Modo online exercitado só com fetchers próprios (N52–N56).

**E6a — Preparação incremental**
- [ ] Nome de campo único; M1, M2, M6, M11, M12 e M15; prefixo byte a byte; diff analysis pós-preparação.
- [ ] Finalização e recuperação de E4 sobre um documento já assinado (M14).

**E6b — Validação de múltiplas assinaturas**
- [ ] M3–M5, M7–M10 e M13; cada assinatura com o seu relatório; classificação da §6.3.

**Comum a todas:**
- Ruff, Pyright strict e `SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra`;
- suíte da P0 (279);
- mutações N01–N66 detectadas;
- `git diff --check`;
- nenhum segredo, PDF ou certificado no Git;
- contratos da P0 inalterados.

### 12. Divisão incremental e commits (`feat/engine-validation`)
1. `docs(engine): approve E5-E6 plan` (este plano + status do ROADMAP/AGENTS)
2. `feat(engine): add explicit trust bundles and a single validation context factory` (E5a)
3. `feat(engine): enforce strict revocation with evidence classification` (E5a)
4. `feat(engine): map validation results to P0 reports and persist them encrypted` (E5b)
5. `feat(engine): add certificate inspection and validation services` (E5b)
6. `feat(engine): add guarded revocation fetching behind an egress policy` (E5c)
7. `feat(engine): prepare signatures incrementally over signed documents` (E6a)
8. `feat(engine): validate multi-signature documents with DocMDP and FieldMDP` (E6b)
9. `test(engine): …` junto de cada etapa, e `docs(engine): record E5-E6 evidence and review` no fim.

Proposta: um único PR E5–E6, revisado por subetapa em commits separados. Alternativa: PR E5 e PR E6 em sequência, se o mantenedor preferir revisões menores (D10).

### 13. Dependências e licenças
- **Runtime:** `aiohttp==3.14.5` passa a direto (Apache-2.0). Nenhuma outra dependência; todas as transitivas já estão no lock (Apache-2.0/MIT/BSD).
- `certifi` (MPL-2.0) continua transitivo, mas **não é usado**; um teste garante isso.
- **Dev:** nenhuma nova. O servidor de teste usa stdlib, e jsonschema e referencing já existem.
- A política `exclude-newer` continua; nenhum upgrade.

### 14. Riscos e limitações
1. **Sem carimbo de tempo:**
   - a validação refere-se ao instante da validação;
   - uma assinatura feita com certificado válido que depois expira passa a `invalid` (D3) ou, no máximo, `indeterminate`;
   - LTV e prova de existência ficam fora da P1.
2. **Classificação de evidência própria (B8):** é uma camada a mais de código de verificação. Ela só **rebaixa** a decisão (nunca promove a `passed` sem o certvalidator), o que mitiga o risco de erro dela.
3. **DNS:** a proteção depende de o Engine resolver e conectar no IP validado. Resolvedores do sistema comprometidos estão fora de escopo. TLS da busca usa as raízes do sistema **somente para o transporte**; a confiança de assinatura continua exclusiva do bundle.
4. **Diff analysis do pyHanko:** é heurística por desenho, e casos não classificados resultam em `failed` (D9), o que pode rejeitar documentos legítimos e exóticos.
5. **FieldMDP:** a verificação própria cobre `/Action All|Include|Exclude` e `/Lock`. Variantes raras (`/SV` seed values com `/LockDocument`) são recusadas quando não reconhecidas.
6. **Herdados:** host único/SQLite, lock local e consultivo, rollback coordenado (aceito; reconciliação na P1.5).
7. **Sem conformidade:** `valid` na E5 significa criptograficamente íntegro, confiável no bundle sintético e não revogado. Não significa AD-RB nem ICP-Brasil (E7/E8).

---

## 15. Decisões que pedem aprovação
- **D1:** `aiohttp==3.14.5` como dependência direta para a busca online, com cliente e fetchers próprios. Os fetchers padrão do certvalidator são proibidos (B5). Diverge do SPEC §25.2 (HTTPX); propõe-se registrar a mudança no catálogo do SPEC.
- **D2:** `EvidenceAssessor` próprio só para classificar (unavailable × invalid) e rebaixar decisões, nunca para aprovar.
- **D3:** sem carimbo de tempo, certificado expirado ou ainda não válido no instante da validação resulta em `validity_period=failed` e `invalid`, em vez de `indeterminate` (AdES `OUT_OF_BOUNDS_NO_POE`).
- **D4:** como a P0 não tem dimensão de "signatário esperado", `expected_certificate_sha256` divergente vira `policy=failed/EXPECTED_CERTIFICATE_MISMATCH`, e `expected_policy` antes da E7 vira `policy=indeterminate/POLICY_NOT_EVALUATED`.
- **D5:** documento sem assinaturas → `status=completed`, `decision=invalid`, `signatures=[]`.
- **D6:** `status=failed` (com `decision=null`) só quando a validação não pôde rodar (timeout, limite, erro interno); qualquer conclusão é `completed`.
- **D7:** recusar preparação sobre um documento com assinatura anterior estruturalmente corrompida.
- **D8:** sempre criar um campo novo (`SignPort-<id>`), sem preencher campos vazios preexistentes (pode ser revisto com contrato próprio no futuro).
- **D9:** alteração não classificável → `failed`, e não `indeterminate`.
- **D10:** PR único E5–E6, com commits por subetapa, ou dois PRs.
- **D11:** busca online só para validação "agora" (B4); validação em instante passado só offline.
- **D12:** AIA (busca de emissores) desativado; a cadeia deve vir do CMS ou do pedido.
- **D13:** relatórios cifrados com `Purpose.STATE` e novo `EnvelopeKind` (sem nova finalidade HKDF) e retenção de 7 dias.
- **D14:** `field_name` não representável como `ShortText` (controle ou > 200 caracteres) é reportado como `field-<n>` (índice estável), e o nome real fica só no registro interno; e assinatura sem certificado do signatário no CMS (impossível preencher `signer_certificate_sha256`) → pedido recusado com `DOCUMENT_INVALID` até haver ajuste de contrato.

## 16. Incompatibilidades e lacunas identificadas
- **I1 (SPEC):** §25.2 cita HTTPX para chamadas externas; a decisão vigente e o certvalidator usam aiohttp. Proposta: ajustar o catálogo do SPEC (D1).
- **I2 (P0):** `SignatureReport.signer_certificate_sha256` é obrigatório. Uma assinatura cujo CMS não traz o certificado do signatário não pode ser representada. Interim: D14. Proposta futura (fora desta etapa): torná-lo anulável numa revisão aprovada do contrato.
- **I3 (P0):** não há campo para achados de nível de documento: bytes após a última revisão, documento sem assinaturas, PDF malformado. Interim: D5 e §6.2 (refletidos na última assinatura). Proposta futura: um `document_checks` opcional.
- **I4 (P0):** não há dimensão de "signatário esperado"; o contrato só traz `expected_certificate_sha256` no pedido. Interim: D4.
- **I5 (P0):** `CreateValidationRequest` não tem `validation_time` (só `ValidateCertificateRequest` tem). A validação de PDF é sempre "agora"; coerente com D11.
- **I6 (P0):** `Check.code` menciona `REVOCATION_SOURCE_UNAVAILABLE`, e o plano anterior usava `REVOCATION_UNAVAILABLE`. Adota-se o nome do contrato.
- **I7 (P0):** `field_name` é `ShortText` (≤ 200 caracteres, sem controle), mas nomes de campo vêm de PDFs não confiáveis. Interim: D14.
- **I8 (biblioteca):** B4, B5, B8 e B9, tratados respectivamente por D11, D1, D2 e §5.3.
- **I9 (P0):** `PolicyId` só tem `icpbr-pades-rb`. Sem a E7, qualquer `expected_policy` resulta em `indeterminate` (D4). É intencional e impede que a P1 declare conformidade.
- **I10 (docs):** `ROADMAP.md` (P1 "E0–E2 in review") e `apps/engine/AGENTS.md` ("E3–E4 em revisão") estão desatualizados. A correção vai no primeiro commit documental da branch.

Nenhuma mudança de contrato da P0 é proposta para esta etapa. I2, I3 e I4 ficam registradas para uma revisão futura do contrato, que exige proposta e aprovação.


---

## 17. Decisões da revisão de 30/11/2026 (aprovadas; prevalecem)

### 17.1 Decisões D1–D14
- **D1 (aprovada):** `aiohttp==3.14.5` passa a dependência direta **quando utilizado, em E5c**. Na mesma etapa:
  - atualizar SPEC §25.2 (HTTPX → aiohttp), `pyproject.toml` e `uv.lock`;
  - não atualizar as demais dependências.
- **D2 (aprovada):** a classificação complementar de revogação só **mantém ou rebaixa** a decisão da biblioteca. Nunca promove a `valid` uma validação que a biblioteca rejeitou.
- **D3 (substitui a proposta original):**
  - a vigência é avaliada no **instante relevante**, e um certificado fora da vigência reprova a dimensão `validity_period` naquele instante;
  - a validade atual não é confundida com a validade histórica da assinatura;
  - o `signingTime` (ou `/M`) declarado não é evidência temporal confiável.
- **D4 (provisória):**
  - certificado esperado divergente → `policy=failed`, com diagnóstico específico compatível com a P0 (`EXPECTED_CERTIFICATE_MISMATCH`);
  - essa divergência de identidade **não** torna `integrity` inválida (a assinatura matemática não é inválida por isso);
  - política conhecida e ainda não implementada → `indeterminate` (`POLICY_NOT_EVALUATED`).
- **D5 (aprovada):** documento sem assinaturas → `invalid`.
- **D6 (aprovada):**
  - `status=failed` só quando a validação não consegue ser executada ou concluída;
  - evidência indisponível → validação `completed` com resultado `indeterminate`.
- **D7 (aprovada, ampliada):** a preparação é recusada sobre assinatura anterior **estrutural ou criptograficamente** corrompida. Corrupção (integridade) é distinta de ausência de confiança atual (cadeia/revogação), que não bloqueia a preparação.
- **D8 (aprovada):** campo novo por preparação **somente quando DocMDP e FieldMDP permitirem**; não preencher campos vazios nesta versão.
- **D9 (substitui a proposta original):** alteração não classificável impede a aprovação automática. Distinguir:
  - alteração comprovadamente proibida → `failed`;
  - incerteza → `indeterminate` / `MODIFICATION_UNCLASSIFIED`;
  - falha interna → `status=failed`.
- **D10 (aprovada):** dois PRs sequenciais, `feat/engine-validation` (E5a, E5b, E5c) e `feat/engine-incremental-signatures` (E6a, E6b).
- **D11 (aprovada):** busca online só para avaliação atual. A validação histórica usa apenas evidências explicitamente fornecidas e aplicáveis ao instante avaliado.
- **D12 (aprovada):** sem busca de certificados intermediários por AIA.
- **D13 (substitui a proposta original):**
  - relatórios cifrados, migração v2 e retenção padrão configurável de 7 dias;
  - os relatórios usam uma **finalidade HKDF independente `validation-report`**;
  - preservar o catálogo autenticado, o histórico de chaves, os contadores existentes e as garantias REV-15 a REV-18;
  - a migração é autenticada e transacional, cria os contadores da nova finalidade para as chaves registradas e reautentica o catálogo, **sem recriar o banco**.
- **D14 (substitui a proposta original):**
  - **`field_name` inválido:** identificadores substitutos **determinísticos** e sem colisão (derivados do índice e de um hash do nome real, com verificação de unicidade); o nome real continua sendo usado na análise estrutural interna;
  - **CMS sem certificado incorporado:** procurar correspondência **inequívoca** nas fontes explicitamente disponíveis (cadeia do pedido, certificados adicionais) antes de recusar;
  - nunca inventar fingerprints nem omitir assinaturas silenciosamente;
  - incompatibilidades da P0 (I2–I4, I7) documentadas, e a evolução contratual será proposta separadamente antes da release.

### 17.2 Requisitos complementares
- **E5a (autorizada agora):**
  - fundação offline: fábrica única de `ValidationContext`, trust stores explícitos e nenhum fallback para raízes do sistema ou `certifi`;
  - separação entre intermediárias e âncoras; cadeia, vigência e restrições;
  - política estrita de revogação; CRL/OCSP offline com autenticidade, vigência, autorização e cobertura das evidências; folha e intermediárias;
  - classificação revogado × indisponível × inválida; ausência de evidência nunca resulta em `valid`;
  - teste de E2 preservado e novo teste do caminho de produção;
  - **nenhuma requisição de rede**;
  - uma evidência inválida **não prova** revogação; resultados negativos da biblioteca nunca são promovidos.
- **E5b:**
  - relatórios conforme a P0, persistência cifrada (finalidade `validation-report`), migração autenticada e transacional, retenção configurável;
  - inspeção e validação de certificados;
  - integração com rewrap, aposentadoria, manutenção exclusiva e cleanup.
- **E5c:**
  - `aiohttp` direto e fixado, fetchers próprios, busca desativada por padrão;
  - somente HTTP/HTTPS, sem redirecionamentos e sem proxies do ambiente;
  - proteção contra DNS rebinding, com **verificação do endereço efetivamente usado na conexão**;
  - bloqueio de IPs privados, loopback, link-local e demais não permitidos; normalização de IPv4 mapeado em IPv6;
  - limite de resposta **após descompressão**; timeout por requisição e orçamento global; limites de concorrência e de quantidade;
  - nenhum fetcher padrão nem caminho alternativo; sem AIA.
  - Valores iniciais configuráveis, a revisar com evidências técnicas: 10 s por requisição, 30 s por validação online, 4 requisições simultâneas, 20 no total, CRL ≤ 16 MiB, OCSP ≤ 256 KiB. Substituem os valores da §3.6.
- **E6:**
  - verificar as assinaturas anteriores **antes e depois** da nova finalização;
  - preservar integralmente os bytes das revisões anteriores;
  - DocMDP e FieldMDP, inclusive as restrições de assinaturas de aprovação anteriores, avaliadas de forma **cumulativa**;
  - ByteRange estrutural por assinatura;
  - recusar alterações proibidas e impedir aprovação automática quando a classificação for indeterminada;
  - sem certificação pela API v1.

### 17.3 Ajustes decorrentes no plano
- §3.6: os limites passam a ser os de §17.2 (E5c).
- §3.8: a finalidade é `validation-report` (D13), não `Purpose.STATE`.
- §6.3: a linha "diff analysis sem conclusão" passa a `indeterminate/MODIFICATION_UNCLASSIFIED` (D9).
- §3.4 e §3.7: `validity_period` avaliado no instante relevante (D3).
- §12: os commits de E6 vão para o segundo PR (D10). Na E5a a sequência é:
  1. `docs(engine): define validation and incremental signature implementation plan`;
  2. os commits de implementação da E5a, **somente após a revisão da E5a**.
- `ROADMAP.md` e `apps/engine/AGENTS.md` são atualizados neste commit documental (I10). O SPEC §25.2 muda em E5c (D1).


---

## 18. E6a — ajustes após a E5 e o spike S2 (30/11/2026)

### 18.1 Spike S2 (pyHanko 0.38.2, código instalado)
| # | Observação | Consequência |
|---|---|---|
| S2.1 | Com certificação P=1, o `PdfSigner` recusa a preparação com um erro genérico | O Engine verifica antes, com mensagem própria (M2) |
| S2.2 | Com P=2 e P=3, a preparação mantém o prefixo, e o diff analysis da assinatura anterior contra o PDF preparado (placeholder zerado) resulta em `FORM_FILLING` | A pós-condição de diff analysis funciona com o placeholder |
| S2.3 | Para P=3, o `StandardDiffPolicy` registra em log que "não foi desenhado" para esse nível | Limitação registrada; o resultado continua sendo exigido ≤ DocMDP |
| S2.4 | FieldMDP `/Action /All` de uma aprovação anterior: o `PdfSigner` prepara **sem objeção**; só o diff analysis acusa `SuspiciousModification` | Confirma B9: pré-verificação do Engine e pós-condição |
| S2.5 | `/Lock` com `/P 1` numa aprovação anterior: o `PdfSigner` prepara; o diff analysis dá `FORM_FILLING` contra DocMDP `NO_CHANGES` | Recusa na pré-verificação; a pós-condição compara o nível com o DocMDP cumulativo |
| S2.6 | `EmbeddedPdfSignature.fieldmdp` só lê o `/Reference`, nunca o `/Lock` do campo (TODO no código) | O Engine lê o `/Lock` de cada campo assinado com `FieldMDPSpec.from_pdf_object` |
| S2.7 | `FieldMDPSpec.is_locked` trata nomes hierárquicos por prefixo (`pai.filho`) | Os nomes comparados são sempre os nomes completos |
| S2.8 | `validate_sig_integrity` verifica a assinatura CMS e o `messageDigest`, sem confiança | Integridade criptográfica das anteriores sem misturar com confiança (D7) |

### 18.2 Ajustes
- O `preparation_id` passa a ser gerado **antes** da preparação, para formar o nome único do campo (§5.2). Nenhuma mudança de contrato: a P0 não expõe o nome do campo.
- O DocMDP cumulativo é o menor P entre a certificação e os `/Lock /P` das assinaturas anteriores.
- Os conjuntos travados são a união dos FieldMDP de todas as assinaturas anteriores (`/Reference` e `/Lock`).
- Assinaturas de carimbo de documento (`/DocTimeStamp`) anteriores também precisam estar íntegras: estrutura, assinatura do token e `messageImprint` igual ao digest do ByteRange. Elas não trazem restrições MDP.
- As pós-condições (prefixo, campos AcroForm preservados, diff analysis de cada anterior) rodam sobre o PDF preparado, sobre o finalizado e na adoção do artefato pela recuperação (M14).
- Contratos da P0 inalterados; nenhuma dependência nova.

## 19. Backlog da E10 registrado na revisão da E6 (E6-REV-05, 01/12/2026)
A análise estrutural do PDF (`analyse_pdf` → `pdf/prior_signatures.analyse_document`) é síncrona e CPU-bound, e roda **antes** de `asyncio.timeout(validation_timeout_seconds)` em `ValidationService.validate_pdf`. O timeout atual não a abrange, e `asyncio.timeout()` não interrompe operações síncronas (nem as CPU-bound dentro do bloco). Hoje ela é limitada apenas pelos limites estruturais (64 revisões, 20 assinaturas por documento, 10.000 campos e profundidade 32 por revisão, ciclos e referências malformadas) e pelo limite de tamanho do PDF. Nesta etapa não se implementam subprocessos, sandbox nem novo isolamento.

Itens da E10 (API HTTP), a detalhar no plano da E9–E10:
- **Limites efetivos de CPU** por validação/preparação (tempo de CPU, não só tempo de parede).
- **Limites de memória** por processamento de documento não confiável.
- **Deadline do processamento completo** (análise estrutural, pyHanko, CMS, revogação e persistência), aplicado de fora do código síncrono.
- **Isolamento de documentos não confiáveis** (processo de trabalho com limites de recursos, sem acesso à rede salvo o fetcher guardado, sem acesso ao armazenamento além do necessário).

Relação com a P8 (distribuição): os limites de CPU e memória e o isolamento dependem do empacotamento (Compose, serviço Windows/MSI): limites de contêiner ou cgroup, usuário sem privilégios, sistema de arquivos somente leitura e política de rede. A E10 define os controles da aplicação e os pontos de configuração; a P8 os aplica e documenta por plataforma.
