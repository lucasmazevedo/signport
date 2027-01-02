# apps/engine

Leia ../../AGENTS.md quando estiver dois níveis abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `AGPL-3.0-or-later`.

Python 3.13 / FastAPI / pyHanko / uv. PoC interrupted signing primeiro; persistir estado seguro sem pickle não confiável. Testar digest CMS, ByteRange, alteração incremental, cadeia e revogação. Pytest, Ruff, Pyright. Não aceitar assinatura externa sem verificação. Avaliar Java DSS se gate ICP-Brasil falhar.

Python 3.13.18 (patch exato em `.python-version`) gerenciado por uv sem alterar o Python do sistema: `uv python install` em `apps/engine`; no CI, `UV_PYTHON_PREFERENCE=only-managed`. Autenticação de serviço obrigatória em todos os perfis; HTTP apenas em desenvolvimento/testes isolados (SPEC §10 EXC-01), TLS em produção e mTLS opcional.

API canônica (ADR-0014): `packages/protocol/openapi/engine.v1.yaml`; não criar aliases nem rotas fora do contrato.

Estado:
- P1 E0–E6 concluídas (PR #2 `6539868`, PR #3 `9dfa036`, PR #4 `2575413`, PR #5 `3b72bcb`).
- E7a, E7b.1 e E7b.2 concluídas e aprovadas; mergeadas pelo PR #6 como `a533a6c` (08/12/2026; head aprovado `e51a891`; CI pós-merge 48064383555). Revisões E7B1-R01..R08, E7B2-R01..R06 e E7B-REV-07 resolvidas (`docs/architecture/notes/P1-E7b1-review.md`, `P1-E7b-review.md`; ADR-0015 emendada, ADR-0016). Baseline: 1040 testes do Engine e 279 da P0, sem skips.
- E7c (validação normativa) concluída e mergeada pelo PR #7 como `0bdc895` (08/12/2026; head aprovado `153d7a3`; CI pós-merge 48083538337). O avaliador (`policies/icp_brasil/evaluator.py`) é independente do gerador AD-RB; o CPF do titular só sai de `holder.py` e nunca vai para logs, exceções ou relatórios. Baseline: 1509 testes do Engine e 279 da P0, sem skips. E8 autorizada para preparação e testes sintéticos (`docs/plans/P1-E8-real-certificate-interoperability.md`); certificado real e VALIDAR exigem autorizações específicas. O harness de interoperabilidade (`tools/engine-research/interop/`) é ferramenta de desenvolvimento: nunca API pública nem dependência do Engine.
- E8 (interoperabilidade real) concluída e mergeada pelo PR #8 como `add3e83` (08/12/2026; head aprovado `bf31f90`; CI pós-merge 48106529048; baseline Engine 1534, Protocol 279, sem skips): duas assinaturas AD-RB 1.3 com certificado A1 real via macOS Keychain (chave nunca exportada), aprovadas por OpenSSL, Engine e VALIDAR; evidência sanitizada em `docs/architecture/notes/P1-E8-interoperability.md`. Certificados, PDFs assinados e relatórios reais nunca entram no Git nem nas suítes; os testes do harness usam só PKI sintética.
- E9 (API HTTP do Engine) mergeada pelo PR #43 como `040ca03` (08/12/2026; head aprovado `7b415f7`; CI pós-merge 48186954381; baseline Engine 1779, Protocol 279, sem skips; plano `docs/plans/P1-E9-engine-http-api.md`, nota `docs/architecture/notes/P1-E9-engine-http-api.md`): `signport_engine/api` é só adaptação; nada de criptografia, persistência ou normatividade nos routers. Configuração HTTP: `ENGINE_PROFILE` (padrão `production`), `ENGINE_SERVICE_TOKEN` (obrigatório em todo perfil), `ENGINE_STORAGE_DIR` (disjunto do `ENGINE_DATA_DIR`), `ENGINE_PROTOCOL_DIR`, `ENGINE_TLS_*`, `ENGINE_TRUSTED_PROXIES`, `ENGINE_HTTP_*`, `ENGINE_IDEMPOTENCY_RETENTION_SECONDS`.
- E10 (endurecimento e gate de release) concluída e mergeada pelo PR #44 como `2c0ed13` (09/12/2026; head aprovado `fcb8bff`; CI pós-merge 48273770106 e L02 Linux 48273770046; baseline Engine 1928, Protocol 281, sem skips; P1 concluída; versão do pacote `0.1.0`) (plano `docs/plans/P1-E10-security-hardening.md`, nota `docs/architecture/notes/P1-E10-security-hardening.md`):
  - toda operação que interpreta entrada não confiável (PDF, certificado, CMS) é uma função de `api/operations.py` (`OPERATIONS`) e roda num worker de uso único (`api/isolation.py`, `api/worker.py`); rotas nunca chamam esses serviços diretamente; IPC só JSON estrito com tamanho prefixado (nunca pickle); o worker nunca recebe `ENGINE_SERVICE_TOKEN` nem `ENGINE_TLS_*`;
  - limites aplicados antes de qualquer entrada não confiável (`RLIMIT_CORE` 0 antes de ler o `init`; temporizador do deadline `setitimer` antes de abrir os serviços; `RLIMIT_CPU`, `RLIMIT_AS` no Linux antes do job); deadline fixado na admissão e nunca reiniciado; vaga liberada só depois de o grupo do worker ser morto e colhido;
  - `ENGINE_ISOLATION=inline` só nos perfis `test`/`development`; produção exige `process` e Linux;
  - EKU do signatário de documento por papel (`signport_engine/eku.py`); não estender a regra a AC, signatário da LPA, TSA ou OCSP;
  - falha de worker nunca vira sucesso nem veredito criptográfico; só códigos do registro P0.
- `authorize_publication` exige `decision_window` (keyword obrigatória desde a E9; estrutura inválida é recusada, janela vazia é `DecisionWindowElapsed`). Nenhuma integração pode persistir uma autorização sem a verificação temporal.

Planos:
- `docs/plans/P1-engine-cryptographic-core.md`;
- `docs/plans/P1-E3-E6-persistence-finalization-validation.md`;
- `docs/plans/P1-E5-E6-validation-incremental-signatures.md` (decisões D1–D14 na §17);
- `docs/plans/P1-E7-E8-icp-brasil-policy-interoperability.md` (E7a–E8; decisões na §§20–21);
- `docs/plans/P1-E7c-normative-validation.md` (plano executivo da E7c).

Implementação normativa (E7 em diante):
- Não inventar requisitos ICP-Brasil. Todo requisito cita documento, versão e item (manifesto `docs/references/icp-brasil/sources.json`). Fonte secundária nunca fundamenta sozinha uma decisão.
- Não inventar OIDs, hashes ou identificadores de política. Cada valor vem de um artefato oficial cujo SHA-256 foi conferido e registrado; o hash que vai no `sigPolicyHash` é o hash interno da PA (DOC-ICP-15.03, Tabela A.1, nota 2), nunca o hash do arquivo publicado na LPA.
- Não confiar exclusivamente em exemplos de terceiros, nem em outras bibliotecas como prova de conformidade.
- Uma assinatura PAdES criptograficamente válida não está, por isso, em conformidade com uma política ICP-Brasil. Separe sempre validade criptográfica, confiança PKIX e conformidade normativa; aprovação normativa nunca promove falha criptográfica ou estrutural.
- Não usar certificados, PDFs ou dados pessoais reais sem autorização; CPF/CNPJ de teste são sintéticos e nunca inferidos de texto livre do Subject.
- Não declarar homologação institucional, nem aprovação do ITI; aceitação no VALIDAR é evidência de amostra, não certificação.
- Preservar as garantias de E0–E6 (digests, assinatura externa sem double hashing, estado imutável, verificação independente, idempotência, recuperação, assinaturas incrementais, revogação estrita, trust store explícito).
- Registro de políticas (ADR-0015): entradas imutáveis em código; artefatos oficiais (PA, LPA, `.p7s`, intermediárias, evidências) somente do diretório provisionado pelo operador com manifesto de hash fixado; nunca baixar políticas; nunca versionar arquivos oficiais no Git (L08). Hash interno da PA ≠ hash do arquivo. LPA só autenticada com assinatura, CNPJ do ITI no otherName 2.16.76.1.3.3, cadeia até âncora da política, revogação estrita, `nextUpdate` vigente e datas coerentes com o horizonte de frescor de 90 dias (não é o intervalo normativo de republicação; ver nota temporal da LPA). CNPJ e âncoras são constantes do build (`policies/icp_brasil/basis.py`): nunca parâmetro, variável de ambiente ou manifesto; testes os substituem só com `monkeypatch`. Aceitação explícita, monotônica e coerente (revogações nunca desfeitas, `signingTime` não anterior) sob o lock exclusivo, registrada no catálogo de chaves autenticado (formato 4) e no checkpoint normativo autenticado (`engine_meta['normative_checkpoint']`, mesma transação, E7B2-R02). A LPA aceita é histórico; a disponibilidade é reavaliada a cada uso. Remoção, edição ou restauração isolada do catálogo ou do checkpoint falha fechada e nunca reinicializa o histórico. A restauração coordenada dos dois não é detectada: não chame isso de âncora externa.
- AlgorithmIdentifier: SHA-2 de digest (`digestAlgorithms`, `SignerInfo.digestAlgorithm`, hash da política) gerado sem parâmetros (RFC 5754 §2); `sha256WithRSAEncryption` com NULL (RFC 4055 §5); DigestInfo do PKCS#1 v1.5 com NULL (RFC 8017); ESSCertIDv2 omite o default SHA-256 (RFC 5035). Validação aceita ausente e NULL onde a RFC exige.

Notas:
- `docs/architecture/notes/P1-E2-pyhanko-spike.md`;
- `docs/architecture/notes/P1-E3-E4-persistence-finalization.md`;
- `docs/architecture/notes/P1-E3-E4-code-review.md`;
- `docs/architecture/notes/P1-E5a-validation-foundation.md`, `P1-E5b-validation-reports.md`, `P1-E5c-online-revocation-fetching.md` e `P1-E5-review.md`;
- `docs/architecture/notes/P1-E6a-incremental-preparation.md`, `P1-E6b-multi-signature-validation.md` e `P1-E6-review.md`;
- `docs/architecture/notes/P1-E7a-icp-brasil-normative-foundation.md`, `P1-E7b1-policy-foundation.md`, `P1-E7b1-review.md`, `P1-E7b2-adrb-generation.md` e `P1-E7b-review.md`; ADR-0016.

Assinaturas incrementais (E6a):
- O campo de assinatura é sempre novo, com nome único por preparação (`SignPort-<id da preparação sem hífens>`); campos vazios existentes nunca são reutilizados; nome já existente → `DOCUMENT_INVALID`.
- Antes de preparar, cada assinatura anterior precisa ser estruturalmente íntegra (ByteRange e cobertura de revisão) e criptograficamente íntegra (CMS e `messageDigest`). Corrupção bloqueia; falta de confiança atual (cadeia, revogação) não bloqueia.
- DocMDP e FieldMDP são cumulativos: certificação P=1, `/Lock /P 1` ou um FieldMDP (`/Reference` ou `/Lock` do campo) que trave o novo campo recusam a preparação. O pyHanko não aplica `/Lock` nem FieldMDP de aprovações ao assinar (B9): a verificação é do Engine.
- Pós-condições: prefixo idêntico ao original, campos AcroForm preservados e diff analysis de cada assinatura anterior (para o seu `/Reference` e o seu `/Lock`) sem alteração não permitida; repetidas sobre o PDF finalizado e na recuperação.
- `certify` nunca é verdadeiro: o Engine não certifica documentos na API v1.
- O XMP do documento é XML não confiável (`pdf/metadata.py`): assinar não o lê nem altera; na análise de alterações só é lido se mudou e sem DTD. Não usar `IncrementalPdfFileWriter` nem `DEFAULT_DIFF_POLICY` do pyHanko diretamente.

Validação (E5):
- Todo `ValidationContext` sai de uma única fábrica, com trust store explícito. Nunca use raízes do sistema/`certifi`, `extra_trust_roots`, o parâmetro legado `revocation_mode` nem os fetchers padrão do certvalidator.
- Revogação `CRL_OR_OCSP_REQUIRED` para a folha e as intermediárias.
- A classificação complementar de evidências só mantém ou rebaixa a decisão da biblioteca.
- Ausência de evidência nunca resulta em `valid`.
- Busca online de revogação (E5c):
  - desligada por padrão; `ENGINE_REVOCATION_FETCH=on` a liga, e só para validação no instante atual;
  - passa exclusivamente por `signport_engine.network` (único pacote que abre sockets), via `aiohttp`, sem redirects, sem proxies do ambiente e sem compressão;
  - o resolvedor é controlado; cada endereço candidato é verificado antes do connect TCP, de novo no `socket_factory` e, por fim, como peer efetivo antes do envio da requisição;
  - sem AIA e sem os fetchers padrão do certvalidator.
  - Limites configuráveis:
    - `ENGINE_REVOCATION_REQUEST_TIMEOUT_MS` (10000) e `ENGINE_REVOCATION_TOTAL_TIMEOUT_MS` (30000);
    - `ENGINE_REVOCATION_CONCURRENCY` (4 por validação) e `ENGINE_REVOCATION_PROCESS_CONCURRENCY` (16 por processo);
    - `ENGINE_REVOCATION_MAX_REQUESTS` (20);
    - `ENGINE_REVOCATION_MAX_CRL_BYTES` (16 MiB) e `ENGINE_REVOCATION_MAX_OCSP_BYTES` (256 KiB);
    - `ENGINE_REVOCATION_MAX_TOTAL_RAW_BYTES` e `ENGINE_REVOCATION_MAX_TOTAL_DECODED_BYTES` (32 MiB cada, cumulativos por validação).
  - `ENGINE_REVOCATION_MAX_REDIRECTS`, se definido, tem de ser 0.
  - Toda evidência obtida passa pelos mesmos controles da E5a. Indisponibilidade nunca resulta em `valid`.
  - Privacidade: consultas OCSP enviam o CertID (hashes do emissor e número de série) ao responder externo. O PDF nunca sai do Engine; não há cookies nem telemetria, e URLs e respostas não são registradas em log.
- E5b — relatórios:
  - `ValidationService` e `CertificateService` (`open_validation(env, engine)`) exigem `ENGINE_TRUST_BUNDLE_DIR` + `ENGINE_TRUST_BUNDLE_SHA256`.
  - Relatórios são cifrados (finalidade HKDF `validation-report`, envelope kind 4, AAD com instalação, id, finalidade, hash do documento, status e criação) e têm metadados autenticados por MAC.
  - O PDF submetido nunca é persistido.
  - `completed` nunca significa `valid`; documento sem assinaturas é `invalid`; falha de execução é `failed`.
  - Política ICP-Brasil nunca é aprovada antes da E7.
  - Opcionais:
    - `ENGINE_VALIDATION_RETENTION_SECONDS` (7 dias; o relatório vira um tombstone autenticado; remoção por retenção dá `NOT_FOUND`, perda inesperada dá `INTERNAL_ERROR`);
    - `ENGINE_VALIDATION_TOMBSTONE_RETENTION_SECONDS` (30 dias após a remoção; tombstones nunca ficam indefinidamente);
    - `ENGINE_VALIDATION_TIMEOUT_SECONDS` (60).
  - Rewrap e manutenção de chaves não reiniciam nenhum dos prazos.
  - Timestamps presentes não são validados nem usados como evidência temporal.
- Migração de schema v2:
  - roda só sob o lock exclusivo, numa única transação SQLite: verificação do catálogo anterior, DDL, contadores, catálogo formato 2 com geração + 1 e registro da migração; nada fica visível antes do commit;
  - cria apenas os contadores ausentes de `validation-report` (nunca altera os existentes);
  - reescreve o catálogo no formato 2 com geração + 1, de modo que o Engine anterior (E3–E4) recusa o banco migrado;
  - o Engine recusa schema mais novo que o seu.
  - Reinicie todos os processos após atualizar.

Configuração (falha segura: sem configuração válida o Engine não inicia):
- `ENGINE_DATA_DIR` (absoluto, local, 0700; nunca NFS/SMB) e `ENGINE_INSTANCE_ID` (UUID gravado no banco na primeira inicialização).
- Política ICP-Brasil (E7b.2, local): `ENGINE_POLICY_BUNDLE_DIR` + `ENGINE_POLICY_BUNDLE_SHA256` (ambos ou nenhum; com bundle, `ENGINE_TRUST_BUNDLE_*` obrigatórios). Sem bundle e LPA aceita/autenticada, `icpbr-pades-rb` é recusado (`SERVICE_UNAVAILABLE`/`UNSUPPORTED_POLICY`): nunca há PAdES genérico com esse rótulo. Aceitação da LPA é operação explícita de manutenção (`accept_policy_lpa`).
- Chave: `ENGINE_STATE_KEY` + `ENGINE_STATE_KEY_ID`, ou `ENGINE_STATE_KEY_FILE` (keyring JSON 0600, fora de `ENGINE_DATA_DIR`). Nunca gerar chave na inicialização.
- Opcionais: `ENGINE_SQLITE_BUSY_TIMEOUT_MS` (5000), `ENGINE_COMPLETION_LEASE_SECONDS` (60), `ENGINE_COMPLETION_WAIT_MS` (30000), `ENGINE_COMPLETION_GRACE_SECONDS` (300), `ENGINE_LOCK_TIMEOUT_MS` (30000), `SIGNING_PREPARATION_TTL` (600), `ENGINE_TERMINAL_RETENTION_SECONDS` e `ENGINE_ARTIFACT_RETENTION_SECONDS` (7 dias, contados de `terminal_at`), `ENGINE_ORPHAN_GRACE_SECONDS` (3600, apenas defesa adicional), `ENGINE_MAX_PDF_BYTES` (20 MiB).
- Rotação (janela de manutenção exclusiva): nova chave ativa no keyring, antigas mantidas para leitura; `rewrap()` e depois `retire_key(antiga)` (recusa enquanto houver uso no banco ou em arquivos; histórico preservado; chave aposentada nunca volta a ser ativa). O registro de chaves recusa id religado a outro material e material reutilizado sob outro id. Após restaurar backup: rotacionar para chave nunca usada e chamar `recover_after_restore()` antes de qualquer cifragem. Toda mudança do registro (chave nova, troca da ativa, aposentadoria) ocorre sob o lock exclusivo e incrementa a geração autenticada do catálogo de chaves. Processos iniciados em geração anterior são recusados (`SERVICE_UNAVAILABLE`), inclusive em manutenção: reinicie todos os demais processos após cada mudança. O catálogo autentica todo o histórico (também chaves aposentadas cujo material já saiu do keyring), os contadores de nonce e, desde o formato 3 (E7b), a LPA aceita. Desde o formato 4 (E7B2-R02), o catálogo é acompanhado do checkpoint normativo, regravado com a chave ativa na mesma transação. Adulteração, remoção ou restauração isolada de qualquer um dos dois falha fechada; rollback coordenado não é detectado. A migração v3 (tabela `publication_authorizations` + catálogo formato 4) exclui os Engines anteriores (E6 pelo schema, E3–E4 pelo rótulo do catálogo, E7b.1 pelo formato).

Comandos (uv 0.13.10 fixado em `[tool.uv] required-version`):

- `uv sync --locked`
- `uv run --locked ruff check . && uv run --locked ruff format --check .`
- `uv run --locked pyright` (strict)
- `SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra` (verificação independente via OpenSSL obrigatória)

Regras específicas:
- Logs (processo HTTP e worker, formato único em `api/logs.py`): só registros de `signport_engine` e `signport_engine.*` são escritos com conteúdo; de qualquer outro (bibliotecas, uvicorn, warnings) só logger, nível e classe, porque podem nomear o titular. Mensagens do Engine são eventos fixos, sem dados de certificado, documento ou exceção.
- Dependências com versão exata; `exclude-newer` é a política de idade mínima. Avançar a data só em revisão.
- O digest assinado é `SHA-256(signed_attrs.dump())`; atributos assinados são gerados uma vez e nunca regenerados na finalização.
- Revogação: nunca usar os modos legados `hard-fail`/`soft-fail` do certvalidator; exigir informação de revogação. Nunca usar raízes padrão (certifi): somente trust bundle explícito.
- Persistência: somente via `PreparationRepository`; transições por compare-and-set; verificar antes de transicionar (assinatura inválida não consome a preparação); artefato imutável publicado antes do commit `completed`; `completed` nunca significa validade normativa.
- Publicação (ADR-0016, E7B2-R04): contexto normativo reautenticado → autorização durável e cercada (evento `publication_authorized` + linha autenticada em `publication_authorizations`) → escrita durável do artefato → commit `completed`, só para o artefato autorizado. A recuperação reconcilia somente o artefato nomeado pela autorização mais recente, sem redecidir o contexto normativo e sem nova assinatura. Nova finalização exige o contexto atual. A autorização não é carimbo do tempo nem prova normativa.
- Tudo o que for sensível e persistido pelo Engine (estado, PDF preparado, PDF final) é cifrado com AES-256-GCM (`cryptography`), subchaves HKDF por finalidade e AAD com instalação, preparação e finalidade; nenhum PDF em claro no disco.
- `row_mac` e cadeia de eventos detectam adulteração e rollback parcial *inconsistente*; não detectam restauração coordenada (preparação junto com a cadeia anterior, contadores autenticados antigos) nem do armazenamento inteiro (riscos residuais documentados).
- Finalização protegida por `FencingToken` (dono + `state_version` + lease vigente); recuperação só adota artefato após a mesma verificação semântica do CMS e do vínculo. Remoção física de arquivos só sob lock de escrita, após checar referências e intents.
- PKI, chaves e PDFs de teste são sintéticos e gerados em memória; nenhum `*.pem`, `*.key`, `*.pfx`, `*.der` ou `*.pdf` na árvore (teste de higiene).
