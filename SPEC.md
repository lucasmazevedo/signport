# SignPort — Especificação técnica e requisitos de implementação

**Open Source Edition**

**Versão:** 2.3.2 | **Data:** 09/12/2026 (harmonização de contratos e especificação da P1.5; a 2.3.1 é de 27/11/2026, com estado atualizado em 09/12/2026; estado factual atualizado em 14/12/2026; escopo de licenciamento consolidado no ADR-0001 final, D-R11) | **Estado:** arquitetura e estratégia de licença aprovadas; P0 (Protocol) e P1 (Engine) implementadas e verificadas; release v0.1.0 publicada em 09/12/2026 como pré-release somente de código-fonte, sem artefatos anexos; P1.5 concluída (16/16) e aceita em 13/12/2026 somente para desenvolvimento, com condições; P2 em andamento (5/10 etapas formalmente aceitas, 8/10 integradas; aceite formal pendente; assinatura operacional fechada); P3 em andamento (P3-D0 aprovada e integrada; P3-D1 integrada com validação sintética de desenvolvimento aceita em 16/12/2026; P3-D2, contratos e confiança do host, integrada em 19/12/2026 com validação sintética; aceite formal de P3 bloqueado até o de P2; assinatura operacional fechada); P4 a P9 não iniciadas; produção proibida; integração cloud e homologação pendentes

**Revisão CA-1 da v2.3.2 (13/12/2026):** o payload de `signHash` passa a exigir `origin`, a origem web da página, informada pela extensão (§8.4 e §27.2; plano `docs/plans/P2-desktop-agent.md` §8.1). Protocolo Native Messaging 1 mantido, pois não existia host, extensão ou SDK implementado; pacote de contratos `0.1.0-draft.3`.

**Revisão P3-D2 da v2.3.2 (18/12/2026):** contratos novos, sem alterar o protocolo Native Messaging 1: o **protocolo Native Messaging 2** (protocolo 1 mais `getTrustStatus` e `removeTrust`, negociado por `getVersion`) e o **envelope de ponte de página versão 1** (§8.3, §8.4 e §27). O protocolo 1 permanece congelado e byte a byte idêntico; arquivos novos em `packages/protocol/schemas/v1/native/protocol-2/` e `schemas/v1/bridge/`. Decisões D2-1 a D2-14 do registro `docs/plans/P3-D2-contracts-host-trust.md`, aprovadas pelo mantenedor em 18/12/2026, inclusive a exceção do plano P3 §6.3 (o host iniciado pelo navegador compõe as duas ações de confiança mesmo com `OperationalSigning` falso, com autorização do chamador, confirmação nativa e nova correspondência exata do registro). Não autoriza assinatura operacional nem operações de confiança pela página.

**Histórico v2.3.2:** harmonização de contratos e especificação da P1.5 (plano `docs/plans/P1.5-authorization-foundation.md`, correções C-01..C-09, C-11..C-13 e RS-01..RS-08; C-10 e C-14 adiadas). §6: `local_authorizations` guarda o `jti` único (identificador público, não segredo) e `claims_sha256`, no lugar de `jti_hash`; §7: o Engine exige credencial de serviço em todo perfil, TLS fora da EXC-01 e mTLS apenas como proteção adicional; §8.5: perfil estrito de análise da autorização (Base64url canônico, UTF-8 e Unicode bem formados, sem BOM, inteiros literais seguros, limites de tamanho e profundidade), identidade de replay independente da representação da assinatura ECDSA, regras de consumo do host (uma única requisição, nunca repetida; recusa definitiva versus resultado ambíguo; mapeamento nativo), consumo sem `ORIGIN_DENIED` e emissor HTTPS canônico em todo modo de operação. Protocol `0.1.0-draft.2` e documentos OpenAPI `1.0.0-draft.2`; API REST `/v1`, Native Messaging `1`, namespace de schemas e versão do Engine inalterados.

**Histórico v2.3.1:** corrige identificador .NET alterado no rename (`RSASignaturePadding`); adota ROADMAP.md como referência canônica da ordem de implementação e harmoniza as seções 13, 21 e 28; introduz a fase P1.5 — Authorization Foundation no Hub (ADR-0013); define a API interna canônica do Engine sem aliases (ADR-0014); padroniza WiX Toolset/MSI como instalador Windows; define negociação de protocolo Native Messaging e separação de versões (§8.4); perfil JWS ES256 com R||S, rejeição de membros duplicados e JCS RFC 8785 (§8.5); exceção explícita EXC-01 para HTTP Hub→Engine apenas em desenvolvimento e testes isolados (§10). Seção 30 registra os ADRs 0013 e 0014.

**Histórico v2.3:** renomeia o projeto para SignPort e define governança founder-led, repositório pessoal inicial e identidade técnica independente. ADR-0012 (seção 29) complementa os anteriores.

**Histórico v2.2:** consolida a stack tecnológica por componente, Valkey e filesystem privado como defaults, contratos compartilhados, estratégia de extensão multi-instância e ADRs 0002–0011. Versões exatas e compatibilidade ficam sujeitas aos gates da seção 28. As decisões de licença v2.1 permanecem vigentes.

**Histórico v2.1:** adota AGPL-3.0-or-later no núcleo, GPL-3.0-or-later nos clientes nativos e Apache-2.0 nos SDKs e protocolos; define integração Bird ID opcional com credenciais por operador, análise documental e gates contratuais. A decisão de estratégia não equivale à concessão formal de direitos sobre código ainda não publicado.

**Histórico v2.0:** preserva a arquitetura Native Messaging da v1.1 e acrescenta estratégia open source, monorepo, distribuição, governança, modelo Community/Cloud, segurança de releases e gate de licenciamento Apache-2.0. A proposta Apache uniforme foi substituída pela decisão v2.1. As seções 22–24 prevalecem em matéria de licenciamento e Bird ID.

**Histórico v1.1:** substitui agente conectado por pareamento/polling por extensão Manifest V3 + Native Messaging; introduz SDK web próprio e autorização criptográfica por tentativa.

## 1. Objetivo e escopo
Construir uma plataforma centralizada de assinatura digital qualificada ICP-Brasil, independente de Lacuna Web PKI e BirdID Pro/CESS, reutilizável por sistemas clínicos, teleradiologia e outros SaaS. O MVP contempla PDF/PAdES, certificados A1 instalados e A3 físicos no Windows, Bird ID em nuvem, assinatura individual e em lote, auditoria, validação e API multi-tenant. A plataforma não emite certificados, não custodia chaves privadas e não substitui uma autoridade certificadora.

Premissas: priorizar componentes livres, manter documentos em infraestrutura controlada, usar SHA-256 e RSA inicialmente, oferecer interface web em português. Custos de certificados, Bird ID, carimbo de tempo, assinatura de código do instalador, infraestrutura e manutenção não são eliminados. A gratuidade comercial da API Bird ID não foi confirmada; o uso do certificado consome créditos do titular conforme o plano (ver seção 24).

Fora do MVP: CAdES/XAdES, Linux/macOS desktop, Firefox, Safari, upload de PFX ao servidor, assinatura GOV.BR, outros provedores de nuvem, assinatura automática sem consentimento, faturamento, aplicativo móvel próprio e perfis de arquivamento de longo prazo não homologados.

## 2. Arquitetura

```mermaid
flowchart TD
    A[Sistemas integrados] --> H[SignPortHub Laravel + React]
    U[Usuário] --> H
    H --> E[SignPortEngine FastAPI + pyHanko]
    H --> P[(PostgreSQL)]
    H --> R[(Valkey / Horizon)]
    H --> S[(Filesystem privado / S3 opcional)]
    E --> S
    H --> B[API Bird ID]
    U -->|React SDK / runtime messaging| X[SignPortExtension MV3]
    X <-->|Native Messaging stdio| D[SignPortDesktop .NET]
    D --> T[Windows CNG / CSP / token A3]
    E --> V[Validação ICP-Brasil / OCSP / CRL / ACT]
```

| Serviço | Responsabilidade | Não deve fazer |
|---|---|---|
| SignPortHub | Orquestração, autenticação, tenants, API, consentimento, sessões, adaptadores de provedores, auditoria | Implementar manualmente CMS/PDF ou receber PIN |
| SignPortEngine | Preparar PDF, atributos CMS, digest, finalizar, validar, política ICP-Brasil | Autenticar usuários finais ou custodiar chaves de assinatura |
| SignPortExtension | Ponte restrita entre página autorizada e host nativo | Custodiar chaves, PIN ou autorizações persistentes |
| SignPortSDK | SDK TypeScript para detecção e comunicação com extensão | Acessar diretamente o Engine |
| SignPortDesktop | Selecionar certificado, consentimento local, assinar desafio autorizado usando chave local | Expor API genérica de assinatura arbitrária ou armazenar PIN |

Decisão: Hub é fonte de verdade do workflow. Engine é privado e mantém artefatos temporários recuperáveis. React usa SignPortSDK e SignPortExtension para iniciar o host nativo sob demanda via Native Messaging. Não há pareamento obrigatório, heartbeat, polling do Desktop, listener localhost nem serviço Windows permanente. O Hub emite desafios assinados e recebe resultados pela sessão web autenticada. O host pode consultar o Hub por HTTPS somente para consumo atômico de autorização e obtenção de prévia autorizada; não mantém conexão permanente. O browser nunca se comunica diretamente com o Engine. Bird ID recebe apenas os dados criptográficos necessários, não o PDF.

## 3. Ferramentas propostas

| Camada | Ferramenta | Uso |
|---|---|---|
| Hub | PHP 8.4+, Laravel 13 (compatibilidade a validar), React, TypeScript, Inertia, Shadcn, Tailwind | API e interface |
| Hub | Sessão web; credenciais de aplicação com escopos em tabela própria (ADR-0020, MD-06; Sanctum não é usado para elas); Policies | Autenticação e autorização |
| Hub | PostgreSQL, Valkey, Horizon, Scheduler; Reverb opcional | Dados, filas, expiração, notificações |
| Engine | Python 3.13, FastAPI, Uvicorn, Pydantic, pyHanko, pyhanko-certvalidator, cryptography, asn1crypto | PAdES e validação |
| Extension | TypeScript, WXT, Manifest V3, React opcional | Chrome e Edge; service worker e popup de diagnóstico |
| SDK | TypeScript, Vitest | Biblioteca de integração web, inicialmente interna ao Hub |
| Desktop | .NET 10 LTS, Windows Certificate Store, System.Security.Cryptography, WPF mínimo para consentimento | Host nativo sob demanda |
| Distribuição | WiX Toolset / MSI (escolhido, condicionado à validação dos termos da versão utilizada), Chrome Web Store, Edge Add-ons | Instalação e atualização autenticadas |
| Desktop | PKCS11Interop e middleware do fabricante (fallback) | Tokens sem integração adequada ao Windows |
| Storage | Filesystem privado (default), S3 opcional, versionamento e criptografia | PDFs e estado temporário |
| Infra | Docker Compose, Caddy (Nginx alternativo), TLS, secret store, backups | Implantação inicial |
| Observabilidade | OpenTelemetry, Prometheus, Grafana, logs estruturados | Métricas e rastreabilidade |
| Testes | Pest/PHPUnit, Vitest, Playwright, pytest, xUnit, SoftHSM2 (laboratório), tokens reais | Automação e homologação |
| Contratos | OpenAPI 3.1, JSON Schema, versionamento /v1 | Integração entre serviços |

Fixar versões exatas em lockfiles depois de uma prova de conceito. Verificar licenças de todas as dependências e distribuições (inclusive MinIO, drivers e instaladores); gerar SBOM. Bibliotecas livres não garantem conformidade normativa.

## 4. Requisitos funcionais

| ID | Requisito | Prioridade / aceite |
|---|---|---|
| HUB-01 | Organizações, usuários, papéis admin/operador/assinante/auditor | P0; isolamento por tenant em todas as operações |
| HUB-02 | Aplicações externas com credencial revogável e escopos | P0; credenciais de um cliente não acessam outro |
| HUB-03 | Receber PDF, validar tipo/tamanho, versionar e calcular SHA-256 | P0; documento original imutável |
| HUB-04 | Criar solicitação vinculada a documento, versão, titular esperado e finalidade | P0; autorização de negócio antes da preparação |
| HUB-05 | Exibir PDF e resumo antes do consentimento | P0; consentimento vinculado a hash e versão |
| HUB-06 | Escolher certificado local ou Bird ID | P0; interface única, provedores independentes |
| HUB-07 | Assinar individualmente e consultar resultado | P0; só liberar PDF após validação |
| HUB-08 | Cancelar, expirar, reprocessar com nova tentativa | P0; nenhuma assinatura tardia publicada sem autorização |
| HUB-09 | Assinar lote com resultado por documento | P1; permitir sucesso parcial e retomada segura |
| HUB-10 | Download privado, histórico e webhooks | P0; URLs expiram, eventos deduplicáveis |
| HUB-11 | Verificar PDF recebido e gerar relatório | P1; distinguir válido, inválido e indeterminado |
| HUB-12 | Auditoria de ações e consentimentos | P0; sem PIN, tokens OAuth ou conteúdo clínico nos logs |
| ENG-01 | Preparar PDF em atualização incremental com ByteRange e espaço CMS | P0; preservar assinaturas prévias quando permitido |
| ENG-02 | Gerar atributos assinados, digest e política escolhida | P0; digest correto para assinatura remota |
| ENG-03 | Persistir estado de preparação e retomar após reinício | P0; sem pickle ou desserialização insegura |
| ENG-04 | Verificar assinatura bruta e montar CMS/PAdES | P0; rejeitar chave ou algoritmo divergente |
| ENG-05 | Validar cadeia, integridade, revogação, política e alterações PDF | P0; resultado indeterminado bloqueia liberação automática |
| ENG-06 | Representação visual opcional antes do cálculo do digest | P1; não confundir aparência com assinatura |
| ENG-07 | Carimbo de tempo RFC 3161 por ACT compatível | P1; obrigatório se perfil selecionado exigir |
| EXT-01 | Detectar extensão e host, informar instalação e incompatibilidade | P0; estados distintos para cada falha |
| EXT-02 | Restringir origem e validar schema de mensagens | P0; negar sites e comandos não autorizados |
| EXT-03 | Encaminhar comandos via Native Messaging | P0; correlacionar respostas, timeout e desconexão |
| EXT-04 | Publicar extensão Chrome/Edge e SDK tipado | P0; IDs fixos e permissões mínimas |
| DESK-01 | Instalar host e registrar manifesto Chrome/Edge | P0; iniciar sob demanda, desinstalar sem resíduos |
| DESK-02 | Listar certificados CurrentUser/My com chave privada acessível | P0; distinguir validade e compatibilidade |
| DESK-03 | Retornar certificado público e cadeia em DER/Base64 | P0; nunca exportar chave privada |
| DESK-04 | Exibir confirmação local e assinar digest autorizado | P0; PIN solicitado pelo middleware |
| DESK-05 | Suportar RSA SHA-256 PKCS#1 v1.5 inicialmente | P0; assinatura interoperável |
| DESK-06 | Tratar remoção de token, cancelamento, bloqueio, driver ausente | P0; sem retries automáticos de PIN |
| DESK-07 | Atualização segura e logs sanitizados | P0; instalador e updates autenticados |
| CLOUD-01 | Cadastro e autorização OAuth Bird ID | P0; state, callback, PKCE quando suportado |
| CLOUD-02 | Recuperar certificado e cadeia da sessão | P0; validar titular antes de assinar |
| CLOUD-03 | Assinar digest pela API direta e revogar/expirar autorização | P0; sem CESS |
| CLOUD-04 | Sessões e assinatura múltipla conforme escopos | P1; consentimento limitado a lote definido |

P0 = necessário para MVP homologado; P1 = incremento posterior ou habilitado conforme necessidade normativa.

## 5. Fluxo criptográfico comum

É essencial distinguir três valores: SHA-256 do PDF original (auditoria), digest dos intervalos ByteRange do PDF preparado (atributo messageDigest) e digest da codificação DER dos atributos CMS assinados (entrada da operação RSA). Não enviar simplesmente o hash do PDF original para o token ou Bird ID.

1. Hub congela versão do documento e apresenta conteúdo ao usuário.
2. Provedor retorna certificado público e cadeia; Hub verifica identidade e Engine verifica confiança e elegibilidade.
3. Engine usa `IncrementalPdfFileWriter`, `PdfSignatureMetadata`, `ExternalSigner` e fluxo interrompido `async_digest_doc_for_signing` para reservar espaço CMS e obter digest do ByteRange.
4. Engine constrói atributos CMS exatos, incluindo messageDigest, identificação do certificado e política aplicável; preserva a codificação DER canônica usada para assinar (conforme RFC 5652). Calcula SHA-256 desses atributos quando o provedor recebe hash pré-calculado.
5. Hub vincula preparação a tenant, usuário, documento, certificado, algoritmo, nonce, finalidade, expiração e tentativa. Usuário autoriza a operação.
6. Desktop executa `RSA.SignHash` ou Hub invoca Bird ID; ambos retornam assinatura criptográfica bruta (normalizada, conforme contrato do provedor).
7. Engine verifica RSA usando chave pública e os mesmos atributos. Reconstitui CMS sem alterar atributos assinados, integra ao PDF pelo mecanismo de retomada/finalização do pyHanko e verifica tamanho reservado.
8. Engine valida resultado final, salva artefato imutável e relatório. Hub publica somente se todos os controles passarem.

Nunca aplicar hash duas vezes: `SignHash` recebe o digest já calculado; `SignData` recebe os bytes originais dos atributos. Não enviar DigestInfo manualmente a uma API que já o constrói. A forma exigida por Bird ID deve ser comprovada com vetores de teste. Se o CMS exceder reserva, iniciar nova preparação e solicitar nova autorização; não mudar ByteRange depois da assinatura.

### Estado recuperável do Engine
Persistir em formato explícito versionado: ID, versão do schema/biblioteca, identificador e hash do PDF preparado, offsets do placeholder, digest ByteRange, atributos DER, certificado DER e cadeia, OID/algoritmos, política, instruções necessárias para pós-assinatura, expiração e estado. Guardar estado em storage privado com integridade e criptografia; reconstruir objetos por APIs suportadas na versão fixada. A capacidade de retomada entre processos é gate obrigatório da PoC. Não depender de objetos Python vivos em memória.

## 6. SignPortHub — implementação Laravel

Estrutura sugerida:

```
app/Domain/Signatures/{Actions,Contracts,Enums,Events,Models,Policies,Services}
app/Infrastructure/Signing/{EngineClient,BirdIdProvider,DesktopProvider}
app/Http/Controllers/Api/V1/
app/Jobs/{PrepareSignature,FinalizeSignature,ValidateSignature,DeliverWebhook,ExpireSessions}
resources/js/features/signatures/{components,hooks,pages,types}
```

Interface de adaptador conceitual: `discoverCertificates(session)`, `authorize(request)`, `submitDigest(preparation)`, `cancel(session)`; assinatura local ocorre via desafio retornado ao React, SDK, extensão e host nativo, não chamada direta do PHP ao desktop. Separar interface do motor: `prepare`, `complete`, `validate`, `cancel`. Implementar DTOs tipados; controller fino; transições de domínio centralizadas. Jobs idempotentes com locks Valkey e restrições únicas no PostgreSQL; lock não substitui integridade transacional.

### Dados

| Tabela | Campos essenciais (além de timestamps) |
|---|---|
| tenants | UUID, nome, status, configurações de política/retenção |
| users / tenant_memberships | usuário, tenant, papel, CPF protegido, status |
| integration_apps | tenant, nome, hash da credencial, scopes, status, callback permitido |
| documents | tenant, app, external_id, tipo, titular esperado, metadados mínimos |
| document_versions | document_id, versão, storage_key, sha256, size, mime, immutable_at |
| certificates | fingerprint SHA-256, issuer, serial, subject, DER, validade, identidade protegida |
| signing_requests | tenant, user, version_id, expected_signer, provider, policy, status, consent_id |
| signing_attempts | request_id, preparation_id, nonce, digest, cert_fingerprint, algorithm, expires_at, status, error_code |
| signed_artifacts | attempt_id, storage_key, sha256, validation_id, published_at |
| validation_reports | artifact_id, resultado, política, detalhes, checked_at, trust_bundle_version |
| signature_batches / batch_items | tenant, user, request_ids, contadores, estado |
| local_authorizations | attempt_id, jti (único; identificador público da autorização, não é segredo), claims_sha256 (SHA-256 dos bytes decodificados do payload), manifest_hash, issued_at, expires_at, consumed_at, revoked_at, signing_key_id |
| local_client_versions | versões mínimas SDK/extensão/host, ambiente, status de distribuição |
| cloud_sessions | provider, encrypted_token, scopes, expiry, certificate_fingerprint, state |
| consents | tenant, user, manifest_hash, version_id/lote, purpose, accepted_at |
| audit_events | tenant, actor, ação, alvo, correlation_id, resultado, timestamp |
| webhook_endpoints / deliveries | tenant, URL, segredo protegido, event_id, tentativas, status |
| outbox_events | aggregate_id, payload mínimo, published_at |

UUIDs, FKs, índices tenant/status, unicidade de `(tenant_id, app_id, external_id)` quando aplicável, uma tentativa ativa por solicitação, idempotência por tenant e operação. CPF não deve ser chave de busca em claro; se necessária busca, usar HMAC dedicado e criptografia de valor. Definir retenção conforme finalidade e obrigação clínica/legal.

### Máquina de estados
`created → awaiting_signer (somente solicitação cujo signatário convidado ainda não a assumiu, ADR-0020) → awaiting_certificate → awaiting_consent → preparing → awaiting_signature → finalizing → validating → signed`.
Estados alternativos: `failed`, `cancelled`, `expired`, `validation_indeterminate`. Transições atômicas por compare-and-set; tentativas terminais não ressuscitam. Após falha ambígua de rede, reconciliar com artefato e estado do Engine antes de gerar nova tentativa. Em lote, cada item tem máquina independente; lote pode ser `partially_signed`. Assinatura criptográfica concluída após cancelamento não significa publicação autorizada.

### API pública proposta (/api/v1)

| Método e rota | Finalidade |
|---|---|
| POST /documents | Registrar PDF (upload multipart ou fluxo de upload autorizado) |
| GET /documents/{id} | Metadados e versões |
| POST /documents/{id}/versions | Nova versão imutável |
| POST /signing-requests | Criar solicitação |
| GET /signing-requests/{id} | Status e resultado |
| POST /signing-requests/{id}/consent | Registrar consentimento do usuário autenticado |
| POST /signing-requests/{id}/cancel | Cancelar |
| POST /signing-requests/{id}/retry | Criar nova tentativa |
| GET /signing-requests/{id}/download | Download autorizado |
| POST /batches | Criar lote de solicitações |
| GET /batches/{id} | Progresso por item |
| POST /validations | Validar PDF |
| GET /validations/{id} | Relatório |
| POST /signing-requests/{id}/local/certificate | Browser entrega certificado público e cadeia |
| POST /local/authorizations | Sessão autenticada obtém autorização JWS da tentativa após preparação e consentimento (P1.5, ADR-0013) |
| POST /local/authorizations/consume | Host consome autorização assinada de uso único, via HTTPS, após consentimento local e antes da operação criptográfica (P1.5) |
| POST /local/authorizations/{id}/revoke | Revogar autorização não consumida (P1.5) |
| GET /instance | Identidade pública da instalação, versões de protocolo e link de fonte correspondente (P1.5) |
| POST /signing-requests/{id}/local/result | Browser autenticado entrega assinatura bruta e attempt_id |
| GET /local/client-versions | Versões mínimas e URLs oficiais de instalação |
| POST /cloud/birdid/authorize | Iniciar autorização OAuth |
| GET /cloud/birdid/callback | Validar retorno OAuth |

Fora do prefixo `/api/v1`: `GET /.well-known/jwks.json` publica as chaves públicas de autorização local (P1.5). Publicar JWKS não substitui o bootstrap confiável da chave no host (seção 27.1). Os contratos canônicos dos endpoints P1.5 estão em `packages/protocol/openapi/hub-authorization.v1.yaml`; os demais endpoints desta tabela serão especificados no OpenAPI na P5.

Exemplo de criação (contrato interno, não API de fornecedor):

```json
{"document_version_id":"uuid","provider":"desktop","expected_signer_user_id":"uuid","policy":"icpbr-pades-rb","purpose":"Assinatura de laudo","external_reference":"report-123"}
```

Resposta HTTP 202: `{"id":"uuid","status":"awaiting_certificate","status_url":"/api/v1/signing-requests/uuid"}`. Usar `Idempotency-Key` em operações mutáveis, 409 para conflito, 410 para expiração, 422 para dados inválidos, 429 para limite. Erros estruturados com `code`, `message`, `correlation_id`, `retryable`; não expor stack traces.

### Frontend React
Tela de documentos, visualizador PDF, escolha de provedor, detecção e instalação da extensão e do host nativo, seletor de certificados, confirmação de titular, consentimento, progresso, cancelamento, download e relatório. Lote com contagem e falhas por documento. Painel de versões dos clientes e apps revogáveis; auditoria por tenant. Usar polling web de status com backoff ou Reverb; nenhum polling do host nativo. Nunca coletar PIN do token. Para Bird ID preferir autorização no provedor; não coletar OTP no MVP.

### Webhooks
Eventos `signature.signed`, `signature.failed`, `signature.expired`, `signature.cancelled`, `batch.completed`. Payload mínimo: event_id, tenant/app, request_id, external_reference, status, timestamp. HMAC SHA-256 do corpo bruto mais timestamp; rotação de segredo, janela anti-replay, retries exponenciais, dead-letter, entrega pelo menos uma vez. Proibir destinos privados/metadata e validar DNS/redirecionamentos para evitar SSRF. Não enviar PDF, CPF ou token via webhook.

## 7. SignPortEngine — implementação Python

Estrutura de código: ver seção 25.2 (`src/signport_engine/...`).

API interna autenticada por credencial de serviço rotacionável (bearer), obrigatória em todo perfil, em rede privada; TLS obrigatório fora da exceção EXC-01 (§10); mTLS opcional como proteção adicional de transporte, nunca em substituição à credencial (ADR-0014):

Contrato canônico (ADR-0014): `packages/protocol/openapi/engine.v1.yaml`. Não há aliases nem rotas concorrentes.

| Rota | Contrato |
|---|---|
| POST /v1/pdf/preparations | document_version_id, storage_ref, document_sha256, certificado e cadeia DER, policy, algoritmos, expires_at |
| GET /v1/pdf/preparations/{id} | estado, digest dos atributos CMS a assinar, digest ByteRange, algoritmo, fingerprint, validade |
| POST /v1/pdf/preparations/{id}/complete | attempt_id, signature_b64, algoritmo, fingerprint; verifica e finaliza idempotentemente |
| DELETE /v1/pdf/preparations/{id} | cancela e programa limpeza de temporários |
| POST /v1/pdf/validations | artifact_ref, expected_sha256, expected_policy |
| GET /v1/pdf/validations/{id} | relatório estruturado |
| POST /v1/certificates/inspect | metadados do certificado público |
| POST /v1/certificates/validate | cadeia, validade, revogação e uso da chave |
| GET /v1/policies | políticas disponíveis e estado de validação |
| GET /v1/capabilities | versão, algoritmos, políticas e limites |
| GET /health/live e GET /health/ready | saúde e dependências |

Resposta de preparação (resumo; schema completo no OpenAPI): `{"preparation_id":"uuid","status":"prepared","document_sha256":"hex","byte_range_digest_b64":"...","signed_attributes_digest_b64":"...","digest_algorithm":"SHA-256","signature_algorithm":"RSA_PKCS1_V1_5","certificate_sha256":"hex","expires_at":"ISO-8601 UTC"}`. Os nomes distinguem explicitamente SHA-256 do PDF original (hex), digest ByteRange (messageDigest) e digest dos atributos CMS (entrada da assinatura). Digests em Base64 padrão, exatamente 32 bytes ao decodificar; hashes de documento e fingerprints em hexadecimal minúsculo. Assinatura em Base64 dos bytes RSA, comprimento compatível com módulo. Storage refs devem ser chaves autorizadas e não URLs ou caminhos arbitrários do usuário.

Validação deve verificar integridade, cobertura de revisão, cadeia até âncora ICP-Brasil confiável, período de validade, revogação CRL/OCSP, uso da chave, identidade, política, carimbo quando requerido, alterações incrementais e assinaturas anteriores. Resultado com dimensões separadas e decisão final. Falhas externas de revogação não equivalem a certificado válido. Manter bundle de confiança versionado; não confiar em raiz enviada pelo cliente.

Política: implementar PAdES RB conforme versão vigente DOC-ICP-15 e alterações normativas, com OIDs e atributos corretos. O id `icpbr-pades-rb` designa a versão AD-RB PAdES de geração do registro de políticas do Engine, hoje a 1.3 (OID 2.16.76.1.7.1.11.1.3), cujo dicionário de assinatura usa `/Filter /PBAD_PAdES` e `/SubFilter /PBAD.PAdES` (DOC-ICP-15.03 v9.1, Tabela A.18); registro, artefatos e LPA seguem o ADR-0015. Sem carimbo do tempo, a validação AD-RB só se afirma no instante da validação (Tref, DOC-ICP-15 v4.0 §6.12); `/M` é referência declarada (Tdec), não confiável, e nunca prova o instante da assinatura. RT depende de ACT e evidência temporal. Não presumir que PAdES Baseline B/T genérico equivale automaticamente a RB/RT ICP-Brasil. Não prometer LTV sem definir perfil aceito e homologar. A aparência visual, QR de verificação e CRM são opcionais, gerados antes do digest. CRM deve vir de cadastro autorizado e não ser inferido do certificado.

## 8. SignPortExtension, SignPortSDK e SignPortDesktop — assinatura local

### 8.1 Escopo e responsabilidades

MVP: Windows 11 x64, Chrome e Edge Chromium em versões suportadas. Windows 10 apenas se ambiente e middleware forem suportados e homologados. A extensão isolada não acessa genericamente a chave privada do Windows ou PKCS#11. O host .NET é indispensável. Executar no contexto interativo do usuário, sem serviço em Session 0. Usar interface nativa mínima para consentimento e diagnóstico; dispensar tray permanente. Fallback x86 isolado somente se drivers exigirem.

```mermaid
sequenceDiagram
    participant R as React / SDK
    participant H as Hub Laravel
    participant X as Extension MV3
    participant D as Native Host .NET
    participant E as Engine pyHanko
    R->>X: selectCertificate (a página nunca recebe o inventário)
    X->>D: Native Messaging
    D-->>R: Resposta mínima do certificado escolhido pelo usuário na janela nativa (ADR-0021); certificado completo e cadeia só em seleção para assinatura, sob decisão D-1
    R->>H: Certificado, documento e consentimento
    H->>E: Preparar PDF e atributos CMS
    E-->>H: Digest e estado de preparação
    H-->>R: Desafio JWS de uso único
    R->>X: signHash + autorização
    X->>D: Comando validado
    D->>H: Consumir autorização atomicamente
    D->>D: Confirmar operação e assinar no token
    D-->>X: Assinatura bruta
    X-->>R: Resultado correlacionado
    R->>H: Resultado da tentativa
    H->>E: Finalizar e validar PDF
    E-->>H: Artefato e relatório
    H-->>R: Status e download autorizado
```

### 8.2 Módulos no monorepo

```text
apps/extension/
  entrypoints/{background.ts,popup/,options/}   # popup: diagnóstico e versão
  lib/{native-messaging,authorization,origin-validator,protocol}.ts
  wxt.config.ts
  tests/
packages/sdk-js/
  src/{client,types,errors}.ts
  tests/
apps/desktop/
  src/SignPort.NativeHost/       # framing, dispatcher, ciclo de vida
  src/SignPort.Cryptography/     # Windows CNG/CSP e PKCS#11
  src/SignPort.Security/         # JWS, validação e consumo
  src/SignPort.Consent/          # janela nativa mínima
  src/SignPort.Contracts/
  tests/
  installer/                     # WiX Toolset / MSI
```

### 8.3 Manifest V3 e ponte web

Manifesto conceitual da extensão pública multi-instância (gerado pelo WXT; validar políticas das lojas):

```json
{
  "manifest_version": 3,
  "name": "SignPort - Assinatura Digital",
  "version": "0.1.0",
  "permissions": ["nativeMessaging", "scripting", "storage"],
  "optional_host_permissions": ["https://*/*"],
  "background": {"service_worker": "background.js", "type": "module"},
  "action": {"default_popup": "popup.html"}
}
```

O padrão amplo de permissões **opcionais** permite solicitar apenas a origem específica escolhida pelo usuário; não conceder acesso global. Não utilizar `externally_connectable` global. A extensão pública utiliza content script registrado somente para a origem aprovada e uma ponte de mensagens com a página. O service worker verifica origem real, tab/frame, schema, versão e instalação autorizada. Para diagnóstico curto usar `sendNativeMessage`; para operações interativas e lotes, `connectNative`. O SDK usa a ponte de página, não `chrome.runtime.sendMessage(extensionId, ...)` neste modo. A opção de build privado com origem fixa pode utilizar `onMessageExternal` e runtime messaging. Detalhes e ameaças na seção 27.

**Envelope da ponte de página, versão 1** (schemas em `packages/protocol/schemas/v1/bridge/`; o SDK usa o contrato sem importar código da extensão). Requisição: `{ "channel": "signport", "version": 1, "direction": "request", "requestId": "uuid", "operation": "...", "payload": { ... } }`; resposta com `direction: "response"`, `success` e exatamente um de `result` e `error`. Operações da página: `detect`, `selectCertificate` e `signHash` (a página nunca enumera nem lê certificados; ADR-0021); a página nunca informa `origin` (a extensão a obtém do navegador) e **operações de confiança (status, remoção, inscrição) nunca são operações de página**. A versão do envelope é independente das versões do protocolo nativo, da API REST e do software. Limites: envelope de no máximo 262144 bytes (acima disso, `INVALID_MESSAGE`); requisições além dos limites da extensão por origem, aba e frame, por requisições pendentes e por portas nativas recebem `RATE_LIMITED` na hora, antes de qualquer envio ao host, sem fila nem nova tentativa automática (os números ficam na etapa que implementa cada limite). Mensagem com `channel` ou `direction` inválidos, ou `requestId` que não seja UUID, não recebe resposta. `VERSION_UNSUPPORTED` na ponte significa somente versão de envelope não suportada e lista as versões suportadas; um host nativo incompatível é informado à página como host ausente (`HOST_MISSING`; `host.available=false` em `detect`), sem listas de versões do host. O resultado de `selectCertificate` é um de dois formatos fechados: a resposta mínima de identificação (ADR-0021) ou, para assinatura, o DER da folha e até 10 intermediárias, que contêm dados pessoais do titular (ADR-0022); a página não recebe inventário nem fingerprint.

SDK TypeScript próprio (nome de pacote e publicação ainda a definir): `isAvailable`, `getVersion`, `getCapabilities`, `selectCertificate`, `signHash`, `signBatch` (`listCertificates` e `readCertificate` não são operações do SDK; ADR-0021). Usar a ponte de content script no modo público ou `chrome.runtime.sendMessage(extensionId, ...)` no build privado, com timeout, correlation ID e erros tipados. Não confiar em resultados do browser sem validação no Hub/Engine. Não disponibilizar API de assinatura genérica para origens terceiras.

### 8.4 Contrato Native Messaging v1

Schemas canônicos: `packages/protocol/schemas/v1/native/`.

Envelope JSON UTF-8: `{ "protocol": 1, "requestId": "uuid", "action": "signHash", "payload": { ... } }`. Resposta: `{ "protocol": 1, "requestId": "uuid", "success": true, "result": { ... } }` ou `success:false` com `error.code`, `error.message`, `error.retryable`. Mensagens prefixadas por comprimento uint32 na ordem de bytes nativa (little endian no Windows). Limite interno de 256 KiB por mensagem, inferior ao limite do Chrome de 1 MiB do host para o navegador. Não transferir PDFs nesse canal. Ler exatamente o comprimento, tratar EOF parcial, rejeitar tamanho inválido antes de alocar e limitar JSON. stdout exclusivo do protocolo; stderr/logs sanitizados. Serializar operações com token.

| Comando | Entrada | Resultado |
|---|---|---|
| getVersion | vazio | negociação: `applicationVersion`, `supportedProtocolVersions`, `capabilities`, plataforma |
| getCapabilities | vazio | algoritmos, provedores de chave e limite de mensagem |
| listCertificates | filtros restritos | fingerprint SHA-256, nome, validade, elegibilidade indicativa (um host iniciado pelo navegador a recusa com `ORIGIN_DENIED` e não a lista; ADR-0021) |
| readCertificate | fingerprint | DER Base64 e cadeia disponível (idem: recusado a um host iniciado pelo navegador) |
| signHash | attemptId, `origin` (origem web da página), digest dos atributos CMS (Base64), algoritmos, fingerprint, JWS | assinatura RSA bruta Base64 |
| signBatch | manifesto autorizado de itens | resultado individual; P1, reservado e fora do protocolo 1 |

**Negociação e versões.** A extensão envia primeiro `getVersion` com `protocol: 1`; essa forma é congelada para todas as versões futuras. O resultado informa `applicationVersion` (release do host, SemVer), `supportedProtocolVersions` (inteiros) e `capabilities` (ações aceitas). A extensão escolhe o maior protocolo comum; sem interseção, reporta `VERSION_UNSUPPORTED` com as duas listas e nunca prossegue silenciosamente. O host valida na ordem: framing/tamanho, JSON UTF-8 sem membros duplicados, campo `protocol` e schema completo; protocolo desconhecido recebe envelope de falha do protocolo 1 com `VERSION_UNSUPPORTED` e `supportedProtocolVersions`. Versões são independentes e não podem ser confundidas:

| Versão | Exemplo |
|---|---|
| Especificação | 2.3.2 |
| Release do software (host, extensão, Hub, Engine) | 0.1.0 |
| API REST | v1 |
| Native Messaging | 1 |
| Schema individual | versão própria quando necessária (ex.: `manifest_version`) |

Erros: EXTENSION_MISSING, HOST_MISSING, VERSION_UNSUPPORTED, ORIGIN_DENIED, INVALID_MESSAGE, AUTHORIZATION_INVALID, AUTHORIZATION_EXPIRED, REPLAY, CERT_NOT_FOUND, TOKEN_REMOVED, PIN_CANCELLED, PIN_BLOCKED, DRIVER_UNAVAILABLE, UNSUPPORTED_ALGORITHM, NATIVE_DISCONNECTED, TIMEOUT. Não repetir PIN automaticamente. Resultado perdido exige reconciliação; não reexecutar desafio consumido. A lista completa e as superfícies de cada código estão em `packages/protocol/errors/registry.json`; `RATE_LIMITED` existe também na superfície da ponte de página.

**Protocolo 2 (P3-D2).** Schemas: `packages/protocol/schemas/v1/native/protocol-2/`. O protocolo 1, inclusive a forma de `getVersion`, é congelado e não muda. O protocolo 2 é o protocolo 1 mais duas ações de confiança, com o mesmo envelope, o mesmo enquadramento, os mesmos limites e os mesmos códigos de erro (nenhum código novo):

| Comando (protocolo 2) | Entrada | Resultado |
|---|---|---|
| getCapabilities | vazio | como no protocolo 1, mais `capabilities`: lista extensível das ações do protocolo 2 que o host aceita |
| listCertificates, readCertificate, signHash | como no protocolo 1 | como no protocolo 1; **um host iniciado pelo navegador recusa `listCertificates` e `readCertificate` com `ORIGIN_DENIED` e não os lista** (ADR-0021, decisão O-1; mudança de comportamento observável, não compatibilidade plena) |
| selectCertificate | `origin` (origem HTTPS tomada pela extensão do navegador, não autenticada) e `purpose`: `identify` (sem autorização) ou `select-signing-certificate` com `authorization` (JWS de seleção emitido pelo Hub, `typ` `signport-local-selection+jwt`, distinto da autorização de assinatura; ADR-0022) | resposta mínima: `selectionId` (correlação, não é credencial), `keyAlgorithm`, `expiresOn` (data), `label` (documento mascarado); sem fingerprint, DER, cadeia, serial, emissor nem nome do titular; janela nativa do Desktop com consentimento a cada seleção (ADR-0021; `docs/plans/P3-D4-contracts.md`) |

O resultado da seleção para assinatura contém só `selectionId`, o DER da folha e até 10 intermediárias (sem fingerprint, rótulo nem inventário); a validade da autorização, o consentimento, a origem, o gate de divulgação e a posse da chave são comportamento de runtime (ADR-0022).
| getTrustStatus | `issuer` (origem HTTPS) | `{ trusted: false }` ou `{ trusted: true, instanceId }`; nunca chaves, impressões digitais nem lista de instalações; armazenamento ilegível é `INTERNAL_ERROR`, nunca "não confiável" |
| removeTrust | `issuer` e `instanceId` | `{ removed: true }` depois da confirmação nativa do registro armazenado; recusa, fechamento, expiração ou desconexão são `CONSENT_DECLINED`/`NATIVE_DISCONNECTED` e nada muda; `INSTANCE_UNTRUSTED` quando nenhum registro casa com issuer e instância, ou quando o registro mudou durante a janela |

**Negociação do protocolo 2.** `getVersion` continua exclusivo do protocolo 1; um host que oferece o protocolo 2 responde `supportedProtocolVersions: [1, 2]` e continua listando em `capabilities` apenas as ações do protocolo 1. O cliente escolhe o maior protocolo comum, fixa essa versão para a conexão e, no protocolo 2, lê as ações aceitas com `getCapabilities`. Um cliente só habilita uma ação que implementa e que o host lista; nome de capacidade desconhecido é válido, não habilita nada e a lista é única e limitada. Cada protocolo tem validador fechado próprio: ação de outro protocolo é `INVALID_MESSAGE` no envelope do protocolo da requisição; protocolo desconhecido continua recebendo falha em envelope do protocolo 1 com `VERSION_UNSUPPORTED` e as versões suportadas, e esse é o único uso de `VERSION_UNSUPPORTED` no host. No protocolo 2 o `requestId` nunca é nulo; uma requisição sem `requestId` utilizável é recusada em envelope do protocolo 1. Um cliente só do protocolo 1 trata resposta de protocolo 2 como inválida. O host só anuncia o protocolo 2 onde as ações de confiança estão compostas.

**Remoção de confiança pelo navegador.** Só reduz a confiança: remove uma instalação inteira (nunca uma chave) identificada por issuer **e** `instance_id`, depois de janela nativa própria que mostra o registro armazenado, tem foco em Cancelar e libera a remoção após um atraso. Nenhum bloqueio é mantido durante a janela; sob o bloqueio de escrita do armazenamento o registro exibido é comparado de novo por inteiro e a remoção é abandonada se diferir. O caminho do navegador nunca adiciona confiança nem chaves e nunca alcança o comando `trust` nem HTTP. Chamador não autorizado não chega às ações. A revogação de operações em andamento (P3-D2b) é projeto separado.

### 8.5 Autorização criptográfica e consentimento

Hub emite JWS assimétrico (ex.: ES256, algoritmo fixado e chave dedicada), com `kid`, `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`, tenant, usuário, tentativa, preparação, SHA-256 da versão original, digest CMS, algoritmo, fingerprint do certificado, finalidade e hash do manifesto de consentimento. TTL inicial 2 minutos ajustável. Perfil obrigatório: `alg` exclusivamente ES256 e `typ` `signport-local-authz+jwt` (outros algoritmos rejeitados, nunca negociados pelo header); `aud` `org.signport.nativehost`; `iss` e `kid` vinculados a uma instalação previamente autorizada no armazenamento local do host; nenhuma chave aceita do JWS (`jwk`, `jku`, `x5u`, `x5c`, `crit` rejeitados). A assinatura ES256 do JWS é a concatenação R||S de 64 bytes (RFC 7518 §3.4), não ASN.1 DER — `openssl_sign` do PHP produz DER e exige conversão; .NET `ECDsa` usa IEEE P1363 por padrão. Header e payload são analisados rejeitando membros JSON duplicados, inclusive após decodificar escapes (RFC 7493). O hash do manifesto usa RFC 8785 (JCS) — ordenar propriedades alfabeticamente não basta — e toda implementação (PHP, .NET, JS) deve passar os vetores `packages/protocol/fixtures/v1/crypto/jcs.vectors.json`. O host recalcula o hash do manifesto antes de exibir o consentimento, exibe exatamente o manifesto assinado e só acessa a chave após consumo online confirmado; `AUTHORIZATION_CONSUME_FAILED` (timeout ou resposta ambígua) significa que a autorização pode já ter sido consumida: abortar sem operação criptográfica e consultar o estado antes de nova tentativa. O Desktop assina o digest dos atributos CMS com `SignHash()`, nunca `SignData()`, evitando hash duplo. Claims canônicos em `packages/protocol/schemas/v1/authorization/`; emissão, JWKS, consumo e revogação são implementados na P1.5 (ADR-0013). Host usa chave pública previamente confiável, valida todos os campos, algoritmo, audiência e a origem web informada pela extensão em `signHash` (afirmada por ela, não autenticada pelo host; §27.2); não aceita chaves fornecidas pela mensagem. Rotação de chaves por atualização/configuração autenticada, sem aceitar URLs de chave arbitrárias.

**Perfil estrito de análise (v2.3.2, RS-01..RS-05).** O JWS compacto tem no máximo 8192 caracteres. Cada um dos três segmentos é Base64url canônico sem padding (alfabeto A-Z a-z 0-9 - _, sem espaços, sem comprimento impossível, bits não usados zerados, igualdade entre decodificar e recodificar), e a assinatura é verificada sobre a entrada de assinatura exatamente como recebida, nunca recodificada. Header e payload decodificados têm no máximo 6144 bytes de UTF-8 bem formado, sem BOM (rejeitado, nunca removido), e são analisados rejeitando membros duplicados após decodificar escapes, surrogates isolados ou fora de ordem, profundidade de contêineres acima de 64 (objeto de topo = 1) e qualquer número que não seja literal inteiro simples `-?(0|[1-9][0-9]*)` com valor inteiro seguro (sem fração, expoente ou arredondamento; valores não finitos são rejeitados). Executável de referência: `packages/protocol/tests/support/`; vetores em `fixtures/v1/crypto/authorization-jws-strict.vectors.json`.

**Identidade de replay (RS-08).** O ECDSA admite outras assinaturas válidas para a mesma entrada (por exemplo `(r, n − s)`); por isso nem os bytes do JWS compacto nem os da assinatura identificam a autorização, e o perfil não impõe regra de low-S. A autorização é identificada pelo `jti` autenticado junto com o contexto persistido; `claims_sha256` é o SHA-256 dos bytes exatos do payload decodificado de Base64url, nunca do segmento codificado. Uma assinatura alternativa válida nunca cria novo `jti` nem capacidade utilizável independente.

**Emissor (C-12).** `iss` é a origem HTTPS canônica da instalação em todo modo de operação, inclusive desenvolvimento: host em minúsculas, porta 1–65535 sem zeros à esquerda e a porta padrão 443 omitida. A exceção EXC-01 (§10) trata apenas do enlace Hub→Engine e não altera o emissor.

Para impedir replay mesmo após reinício do host, exigir consumo online atômico do jti no Hub via HTTPS em endpoint dedicado. O endpoint aceita exclusivamente JWS válido de uso único, verifica tentativa ativa, tenant, consentimento, revogação e expiração, registra consumo antes de responder; não concede sessão web ou acesso geral. Não persistir JWS além do necessário. Se rede indisponível ou resposta ambígua, falhar fechado e solicitar nova tentativa após reconciliação. O JWS é uma capacidade sensível e não substitui autenticação da sessão web no endpoint de resultado.

**Regras de consumo do host (v2.3.2, C-04 a C-06).** O host envia exatamente uma requisição de consumo por autorização e nunca a repete automaticamente, mesmo que uma resposta defeituosa indique `retryable: true` ou traga `Retry-After`; todo `HttpError` do consumo tem `retryable: false`. Somente um 200 válido contra `ConsumeAuthorizationResponse`, com `status` `consumed` e `attempt_id` e `jti` iguais aos claims verificados, recebido dentro do prazo monotônico do host, permite o passo 9: reler o certificado e comparar o fingerprint, repetir as verificações temporais finais e então um único `SignHash()`. `authorization_id` é metadado retornado, não verificação de correlação. 401, 409, 410, 413, 422 ou 429 declarados, com `HttpError` válido, são recusa definitiva que não concede autoridade a esta execução (`REPLAY` significa que uma execução anterior consumiu a autorização); todo o restante (qualquer 5xx, timeout, falha de transporte, corpo inválido, 200 divergente ou tardio) é ambíguo. Todo resultado não positivo aborta sem acesso à chave; `ATTEMPT_NOT_ACTIVE` (exclusivo do Hub) mapeia para `AUTHORIZATION_REVOKED` nativo, e recusas sem equivalente nativo e resultados ambíguos mapeiam para `AUTHORIZATION_CONSUME_FAILED`. A precedência pública dos erros do consumo e a classificação estão em `packages/protocol/openapi/hub-authorization.v1.yaml`. O consumo não recebe origem autenticada do navegador e nunca responde `ORIGIN_DENIED`; a verificação da origem permanece no host nativo e na extensão (§27).

Mostrar confirmação nativa com origem, finalidade, titular, documentos e quantidade, a partir de manifesto autorizado; o usuário precisa revisar a versão exata do PDF no Hub antes de consentir. Para maior garantia, avaliar visualização independente no host via URL curta e vinculada ao hash. Não aceitar texto de finalidade arbitrário da extensão. Confirmar explicitamente cada operação ou lote delimitado; PIN permanece no middleware. Origem permitida não elimina risco de XSS ou comprometimento do Hub: CSP restrita, auditoria, revisão de dependências e consentimento local obrigatório.

### 8.6 Criptografia Windows

Enumerar `X509Store(StoreName.My, StoreLocation.CurrentUser)` em modo somente leitura; filtrar certificados com chave privada e validade, sem presumir que `HasPrivateKey` garante token conectado. Calcular identificador SHA-256 sobre DER; recuperar novamente certificado e conferir fingerprint antes de assinar. Cadeia local é auxiliar; confiança e CPF são verificados no servidor. Não inferir A1/A3 apenas pelo nome do certificado.

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Executar somente após autorização e consentimento verificados.
static byte[] SignDigest(X509Certificate2 cert, byte[] digest)
{
    if (digest.Length != 32)
        throw new ArgumentException("SHA-256 inválido");
    using var rsa = cert.GetRSAPrivateKey()
        ?? throw new InvalidOperationException("Chave RSA indisponível");
    return rsa.SignHash(digest, HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pkcs1);
}
```

O middleware/CNG/CSP realiza a operação com a chave privada; testar PIN UI no host iniciado pelo browser. Se necessário, usar processo auxiliar interativo com IPC restrito. Para PKCS#11, allowlist de módulos instalados confiáveis, nunca carregar DLL por caminho enviado pelo site; validar arquitetura x86/x64 e mecanismo RSA. Se o mecanismo CKM_RSA_PKCS exigir DigestInfo, construir conforme padrão uma única vez; não utilizar mecanismo que recalcula hash sobre digest já calculado. Não exportar chaves, não registrar PIN, não prometer sessão PIN reutilizável.

### 8.7 Instalação e distribuição

Manifesto nativo de exemplo (IDs fictícios a substituir):

```json
{
  "name": "org.signport.nativehost",
  "description": "SignPort Native Host",
  "path": "C:\\Program Files\\SignPort\\SignPort.NativeHost.exe",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://ID_REAL_CHROME/", "chrome-extension://ID_REAL_EDGE/"]
}
```

Registrar valor padrão (REG_SZ, caminho absoluto do manifesto) em `HKCU\Software\Google\Chrome\NativeMessagingHosts\org.signport.nativehost` e `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\org.signport.nativehost`; para instalação por máquina avaliar HKLM, ACL e arquitetura do registro. Instalador per-user deve usar diretório apropriado ao usuário, não Program Files sem privilégios. Validar IDs reais das lojas, binários e caminhos; remover registros na desinstalação. Instalador gerado com WiX Toolset/MSI, condicionado à validação dos termos da versão utilizada. Assinar código e instalador, publicar checksums e releases autenticados. Distribuir extensão via Chrome Web Store e Edge Add-ons ou políticas empresariais autorizadas. Atualizações do host independentes da extensão, com compatibilidade de protocolo N/N-1, bloqueio de versões vulneráveis e rollback seguro. Taxas de loja, assinatura de código e regras de publicação devem ser confirmadas.

### 8.8 UX e aceite

Página distingue extensão ausente, host ausente, versões incompatíveis, driver/token indisponível e certificado inválido. Oferece links de instalação oficiais, botão testar novamente e seleção de certificado; não solicita PIN na página. Lotes usam port nativo persistente apenas durante operação; status por item no Hub. Fechar aba, suspender browser ou desconectar port não publica assinatura incompleta. Testar recuperação de sessão e nova autorização. Sem heartbeat ou daemon obrigatório.

## 9. Integração Bird ID direta

A API pública de assinatura documenta `POST https://api.birdid.com.br/v0/oauth/signature`. O autocadastro documenta JWS RS256 com certificado SSL ICP-Brasil vinculado ao host. Ver seção 24 para requisitos, limitações e gates. Não confundir endpoints da API cloud com CESS.

Etapas:
1. Obter credenciais próprias por operador/instância conforme regras confirmadas pelo provedor, cadastrar redirect URI e confirmar contrato comercial, limites, escopos e uso multi-tenant.
2. Hub inicia autorização OAuth, cria state aleatório de uso único vinculado a sessão e tenant, utiliza PKCE se suportado no fluxo contratado; valida callback e troca código no servidor.
3. Recupera certificado público/alias e cadeia pelos endpoints documentados; valida CPF esperado e certificado autorizado para a sessão.
4. Engine prepara PDF pelo fluxo comum; Hub associa digest à autorização do titular. Para single_signature, garantir que consultas auxiliares não consumam autorização.
5. Hub chama endpoint de assinatura com formato de hash, algoritmo e autorização exigidos pela versão oficial; converte resposta para assinatura RSA bruta e passa ao Engine.
6. Verificar assinatura contra certificado fixado. Revogar sessão quando possível; expirar e descartar token após uso. Nunca registrar access token, código OAuth ou OTP.

Escopos documentados: `single_signature`, `multi_signature`, `signature_session`; usar o menor privilégio. Implementar lotes somente após validar limites, consentimento e semântica de consumo. Timeout após chamada de assinatura é estado ambíguo: não repetir automaticamente token de uso único. Confirmar formatos exatos, obtenção de cadeia, assinatura/algoritmo, homologação e política de revogação em PoC antes de codificar contrato definitivo do adaptador. Não inventar payload do fornecedor.

## 10. Segurança, LGPD e requisitos não funcionais

- **Exceção explícita EXC-01 (27/11/2026, aprovada pelo mantenedor; altera a regra anterior de TLS em todos os enlaces):** Hub → Engine pode usar HTTP somente em desenvolvimento local em rede isolada e em testes automatizados em ambiente isolado e efêmero. Em produção, HTTPS/TLS é obrigatório e mTLS é suportado como proteção adicional, recomendada quando os serviços estão em hosts distintos. O Hub deve recusar iniciar em produção com `ENGINE_BASE_URL` `http://`. Em qualquer perfil o Engine exige autenticação entre serviços: TLS não substitui autorização.
- TLS em todos os demais enlaces; Engine sem exposição pública; firewall e credenciais distintas por serviço. Segredos fora do repositório, rotação, acessos mínimos e backups criptografados.
- RBAC e tenant scoping em queries, storage, jobs, websockets e webhooks; testes de IDOR; API rate limiting, CSRF para sessão web, CORS restrito, proteção XSS/CSP. Integrações externas não podem consentir em nome do titular por padrão.
- Imutabilidade do original e do assinado, checksum antes/depois de cada etapa, versionamento de objetos, trilha append-only com exportação protegida. Não colocar segredos, CPF integral ou dados clínicos em logs, traces e métricas.
- PDF é entrada não confiável: limites de bytes/páginas/tempo/memória; rejeitar arquivos malformados, criptografados sem fluxo explícito, PDFs com recursos ativos não permitidos; sandbox de parsing. Nunca normalizar PDF depois da assinatura. Bloquear SSRF em AIA/CRL/OCSP com egress controlado e limites.
- Política de retenção por tenant e tipo documental; exclusão de temporários após TTL, respeito a legal hold e obrigação de guarda; minimização de CPF e metadados; plano de incidentes, revisão de operadores/suboperadores.
- Metas iniciais (propostas, não benchmarks): PDF até 20 MB, lote até 50 itens, preparação/finalização P95 até 5 s cada para PDF de 2 MB sob carga de referência a medir, excluindo PIN e rede externa; 99,5% disponibilidade mensal do Hub; RPO 24 h e RTO 4 h no MVP, sujeitos a revisão clínica. Expiração de preparação 10 min ajustável; sincronizar relógios por NTP.
- Escalar workers por fila e Engine por CPU/memória; não manter conexões HTTP abertas enquanto aguarda PIN; limites de concorrência por tenant. Métricas: latência por etapa, taxas de falha por provedor, expirações, idade da fila, validações indeterminadas, disponibilidade de revogação e uso de storage. Correlation ID em todos os serviços.

## 11. Testes e homologação

| Teste | Resultado obrigatório |
|---|---|
| Digest conhecido e assinatura RSA de referência | Verificação correta; sem hash duplo |
| PDF preparado reiniciado em outro worker | Finalização idêntica em semântica |
| Hash, certificado ou atributo adulterado | Rejeitado |
| A1 instalado e A3 USB/cartão de fabricantes distintos | Assinatura válida, chave não exportada |
| Token removido/PIN cancelado | Erro tratável, sem retry de PIN |
| Bird ID single/multi/session em homologação | Escopos respeitados, assinatura verificável |
| Certificado vencido/revogado ou titular divergente | Bloqueado |
| CRL/OCSP indisponível | Indeterminado, não publicado |
| PDF com assinatura anterior e DocMDP | Preservar quando permitido ou rejeitar |
| PDF modificado após assinatura | Validação detecta modificação/cobertura |
| Duas finalizações simultâneas | Um único artefato publicado |
| Reinício após gravação S3 e antes de commit DB | Reconciliação segura |
| Replay de nonce, code ou resultado | Rejeitado ou resposta idempotente |
| Tenant A acessa IDs/paths de B | Negado |
| Lote cancelado parcialmente | Status por item sem perda de resultado válido |
| Webhook duplicado/falha de rede | Retry e deduplicação |
| Instalador/update adulterado | Rejeitado |
| Chrome e Edge: instalação, atualização, desinstalação | Host detectado, IDs corretos e registro limpo |
| Origem externa não autorizada / comando desconhecido | Bloqueado antes do host |
| Framing truncado, JSON inválido, mensagem excessiva | Falha controlada sem crash explorável |
| JWS adulterado, expirado, algoritmo incorreto | Rejeitado pelo host |
| Replay do JWS após reinício ou em duas instâncias | Consumo atômico permite no máximo uma operação autorizada |
| Fechar aba, reiniciar worker, desconectar host durante PIN | Reconciliação sem nova assinatura automática |
| Versão incompatível ou chave de autorização rotacionada | Diagnóstico e atualização segura |
| Validação oficial ITI | PDFs de teste aprovados no perfil exigido |

Usar documentos sintéticos e certificados de teste; não subir laudos reais a serviços externos sem base e autorização. Validação local e ITI são complementares; aprovação de amostra não garante todos os documentos ou conformidade jurídica setorial. Testar Reader/visualizadores também, sem confundir confiança do Adobe com confiança ICP-Brasil.

## 12. Implantação e operação

**Origens (ADR-0020, MD-02).** `app.<domínio>` é o emissor da instalação e a única origem de assinatura (JWKS, `/api/v1/instance`, `/api/v1/local/*`); `console.<domínio>` administra aplicações; `api.<domínio>` serve a API pública sob `/api/v1`. Todas são configuráveis (`SIGNPORT_ISSUER_ORIGIN`, `SIGNPORT_CONSOLE_ORIGIN`, `SIGNPORT_API_ORIGIN`); vazio significa a origem do emissor (perfil de domínio único, com isolamento mais fraco). Nenhuma origem de aplicação externa é autorizada a usar a extensão ou o Desktop. O emissor é praticamente permanente, pois cada Desktop o fixa. Builds distribuídos aceitam apenas nomes DNS (P3-Q13); loopback só em desenvolvimento. Valkey e Horizon (ADR-0008) ficam para depois do MVP, que usa uma fila de saída (outbox) no PostgreSQL (MD-07). A seleção de certificado no navegador (ADR-0021) só é habilitada quando a origem do App é distinta da origem do Console; no perfil de domínio único, em que o Console divide a origem do App, o host não distingue as duas superfícies e a seleção permanece desabilitada.

Monorepo inicial com módulos `hub`, `engine`, `extension`, `desktop` e SDKs (ver seção 17); contratos OpenAPI versionados e testes de compatibilidade. Ambientes dev/homolog/prod separados, credenciais e trust bundles distintos. Docker Compose inicial: caddy, hub-php, hub-worker, scheduler, engine, postgres, valkey; volume privado ou storage externo. Engine sem porta publicada. Pipeline CI executa testes, SAST, dependency scan, build, SBOM e assinatura de releases. Migrações backward-compatible e rollback ensaiado.

Variáveis sugeridas (sem valores secretos): `ENGINE_BASE_URL` (`http://` apenas em desenvolvimento/testes isolados, EXC-01 na seção 10), `ENGINE_SERVICE_TOKEN`, `BIRDID_BASE_URL`, `BIRDID_CLIENT_ID`, `BIRDID_CLIENT_SECRET`, `BIRDID_REDIRECT_URI`, `SIGNING_PREPARATION_TTL`, `S3_BUCKET`, `TRUST_BUNDLE_VERSION`, `WEBHOOK_SIGNING_KEY`. Desktop recebe URL oficial do Hub, chaves públicas de autorização e configuração de ambiente autenticada; nenhum segredo global embutido. Hub mantém chave privada JWS separada da chave de webhook. Engine: `ENGINE_DATA_DIR`, `ENGINE_INSTANCE_ID`, `ENGINE_STATE_KEY` + `ENGINE_STATE_KEY_ID` ou `ENGINE_STATE_KEY_FILE` (keyring fora do diretório de dados; sem chave o Engine não inicia) e `ENGINE_SQLITE_BUSY_TIMEOUT_MS`; detalhes em `apps/engine/AGENTS.md`. Configurar `LOCAL_AUTH_SIGNING_KEY`, `LOCAL_AUTH_KEY_ID`, `LOCAL_AUTH_TTL`, IDs da extensão Chrome/Edge e versões mínimas por ambiente. CI adicional: build MV3, testes de mensagens, instalação em Windows, assinatura de binário e submissão às lojas.

Provisionamento inicial sugerido para testes: Hub e Engine em host 4 vCPU/8 GB com limites de recursos, storage externo e backup; produção dimensionada por benchmark, volume e SLA, não pela estimativa inicial. Não executar Engine como root. Separar serviços em hosts distintos quando carga ou risco justificar.

## 13. Roadmap e gates

ROADMAP.md é a referência canônica da ordem de implementação (ADR-0013). Esta seção, a seção 21 e a seção 28 apenas detalham gates.

| Fase | Entregas | Gate de saída |
|---|---|---|
| P0 — Protocol | OpenAPI 3.1, JSON Schema, envelope Native Messaging, claims de autorização, taxonomia de erros, fixtures sintéticas | Contratos validados em CI; testes positivos e negativos |
| P1 — Engine PoC | pyHanko interrompido, RSA externo, CMS, política RB, retomada | PDF sintético válido, retomada após restart, relatório de política; ITI conforme seção 28 |
| P1.5 — Authorization Foundation | Bootstrap Laravel em `apps/hub`, identidade da instalação, emissão/validação JWS, JWKS, persistência, consumo atômico, expiração, revogação, auditoria mínima | Testes de concorrência e replay; vinculação completa da autorização |
| P2 — Desktop | Native Host .NET, A1/A3 Windows, consentimento, digest autorizado | Tokens reais, SoftHSM, VALIDAR |
| P3 — Extension | MV3, Native Messaging, multi-instância, revogação | Chrome/Edge e testes de segurança da seção 27 |
| P4 — SDK JS | Ponte browser e cliente REST | Integração sem segredos privilegiados |
| P5 — Hub | Expansão da P1.5: tenants, documentos, workflow, API, auditoria, filas, webhooks, recuperação | Isolamento, idempotência e restauração |
| P6 — Bird ID | Cadastro, OAuth, certificado, assinatura RAW | Credenciais e termos confirmados; PDF válido |
| P7 — SDK PHP | Cliente PSR e exemplo externo | Testes de integração |
| P8 — Distribuição | Compose, instalador WiX, artefatos assinados, SBOM, fonte correspondente | Instalação limpa, backup/restore |
| P9 — Beta pública | Docs, revisão jurídica e de segurança, matriz de plataformas | Gates das seções 23 e 28 |

A ordem reduz risco: provar interoperabilidade criptográfica antes de implementar toda a interface. Lotes, reconciliação e observabilidade avançada (antiga fase "Lotes e robustez") e o piloto operacional são critérios das releases v0.5.0–v1.0.0 (seção 21). MVP só é concluído quando P0, homologação e requisitos de segurança passam; se Bird ID não liberar credenciais, liberar piloto local separadamente sem anunciar suporte cloud.

## 14. Pendências e decisões explícitas

- Confirmar custo, cotas e termos Bird ID para SaaS multi-tenant; obter credenciais e certificados de homologação.
- Fixar versões estáveis das bibliotecas e validar APIs reais do pyHanko; exemplos são arquitetura e não código executado.
- Confirmar políticas ICP-Brasil vigentes, requisitos de documentos médicos, necessidade de ACT e retenção por tipo documental com responsáveis técnicos/jurídicos.
- Definir domínio oficial do Hub, IDs das extensões, conta de publicação, estratégia de distribuição e assinatura de código; homologar ciclo de vida do MV3 e UI de PIN.
- Inventariar modelos de token e middleware dos clientes; definir suporte Windows efetivo e estratégia de assinatura de código.
- Confirmar se Hub será independente ou embutido em sistema existente; proposta assume serviço independente.
- Definir volume de produção, SLA, retenção, tamanho de PDFs e orçamento; metas deste documento são sugestões.
- Revisar licenças transitivas e segurança antes de distribuir software. Não afirmar custo zero ou conformidade automática.

## 15. Referências técnicas

- pyHanko: https://docs.pyhanko.eu/en/latest/lib-guide/signing.html (assinatura interrompida e externa).
- API pyHanko: https://docs.pyhanko.eu/en/latest/api-docs/pyhanko.sign.signers.html
- Bird ID assinatura: https://docs.vaultid.com.br/workspace/cloud/api/uso-de-certificado/assinatura-digital
- Bird ID autenticação: https://docs.vaultid.com.br/workspace/cloud/api/autenticacao-de-usuarios
- Bird ID autocadastro: https://docs.vaultid.com.br/workspace/cloud/api/manutencao/auto-cadastro-de-aplicacao
- ITI guia: https://validar.iti.gov.br/guia-desenvolvedor.html
- ITI normas vigentes: https://www.gov.br/iti/pt-br/assuntos/legislacao/instrucoes-normativas (inclui IN 34/2025, novas versões PAdES).
- ITI documentos principais: https://www.gov.br/iti/pt-br/assuntos/legislacao/documentos-principais
- VALIDAR: https://validar.iti.gov.br/
- CMS RFC 5652: https://www.rfc-editor.org/rfc/rfc5652
- RFC 3161: https://www.rfc-editor.org/rfc/rfc3161
- .NET RSA.SignHash: https://learn.microsoft.com/dotnet/api/system.security.cryptography.rsa.signhash
- PKCS11Interop: https://github.com/Pkcs11Interop/Pkcs11Interop
- Laravel: https://laravel.com/docs
- FastAPI: https://fastapi.tiangolo.com/



- Chrome Native Messaging: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
- Chrome Runtime API: https://developer.chrome.com/docs/extensions/reference/api/runtime
- Edge Native Messaging: https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/developer-guide/native-messaging
- WXT: https://wxt.dev/
- JWS RFC 7515: https://www.rfc-editor.org/rfc/rfc7515
- JWA RFC 7518 (ES256 R||S, §3.4): https://www.rfc-editor.org/rfc/rfc7518
- JCS RFC 8785: https://www.rfc-editor.org/rfc/rfc8785
- I-JSON RFC 7493 (membros duplicados): https://www.rfc-editor.org/rfc/rfc7493
- JWT BCP RFC 8725: https://www.rfc-editor.org/rfc/rfc8725
- WiX Toolset: https://wixtoolset.org/ (instalador escolhido; termos da versão a validar). Inno Setup (https://jrsoftware.org/isinfo.php) permanece apenas como alternativa contingencial.


## 16. Estratégia open source e identidade

**Missão:** tornar a infraestrutura de assinatura digital acessível, transparente, segura e independente de motores proprietários.

**Slogan:** Open-source digital signature infrastructure.

O SignPort será uma plataforma API-first, self-hosted, com foco inicial em ICP-Brasil e extensibilidade para outros países. O projeto deve funcionar independentemente de AthenaHealth, aClinic e CloudLaudos; esses sistemas serão consumidores e possíveis pilotos, nunca dependências do núcleo. O projeto não pretende emitir certificados nem substituir uma AC ou ACT. A conformidade é uma meta a ser demonstrada por testes; não anunciar certificação institucional pelo ITI sem evidência formal.

### 16.1 Princípios obrigatórios

- OSS-01 (P0): código-fonte do núcleo, extensão, host e SDKs disponível publicamente sob licença aprovada; instalação sem chave comercial do SignPort.
- OSS-02 (P0): nenhuma tarifa ou limite artificial de assinaturas imposto pelo software Community; limites de segurança, recursos e provedores são permitidos e configuráveis.
- OSS-03 (P0): assinatura local funciona sem conta ou serviço central do mantenedor; Bird ID é opcional, configurado pelo operador da instância.
- OSS-04 (P0): telemetria externa desativada por padrão; sem envio de PDFs, CPF ou certificados para serviços de análise do projeto.
- OSS-05 (P0): API, protocolos, formatos de exportação e procedimento de backup documentados e portáveis.
- OSS-06 (P0): nenhuma funcionalidade deve depender de segredo embutido na extensão ou binário distribuído.
- OSS-07 (P0): distribuir fontes e artefatos com metadados de licenças, SBOM e origem de build.
- OSS-08 (P1): documentação em português e inglês, exemplos reproduzíveis e ambiente de demonstração com dados sintéticos.

### 16.2 Modelo de sustentabilidade

| Community | Cloud (opcional, posterior ao MVP) |
|---|---|
| Self-hosted; núcleo completo, sem tarifa por assinatura do SignPort | Hospedagem gerenciada do mesmo núcleo |
| Suporte comunitário; operador responde por infraestrutura e atualizações | SLA, suporte, backups, monitoramento e atualizações contratados |
| Credenciais Bird ID e certificados fornecidos pelo operador/titular | Custos de provedores e armazenamento transparentes no contrato |

Modelos comerciais da Cloud (ADR-0020; preços e cotas não decididos): assinatura recorrente para usuários da plataforma e créditos pré-pagos de API para desenvolvedores, atrás de uma interface de entitlement (`SIGNPORT_DEPLOYMENT`); o self-hosted nunca depende deles. Faturamento fica fora do MVP.

Receitas possíveis: implantação, suporte, consultoria, hospedagem e integrações sob demanda. O modelo híbrido permite serviços concorrentes e uso comercial; modificações do núcleo AGPL acessadas remotamente devem oferecer o código-fonte correspondente aos usuários, nos termos da licença. SDKs Apache permitem integração proprietária independente. O diferencial comercial será qualidade, suporte, confiança e experiência. Não implantar faturamento no MVP.

## 17. Organização do monorepo e contratos

```text
signport/
  apps/
    hub/                  # Laravel + React/Inertia; adaptadores PHP
    engine/               # FastAPI + pyHanko
    desktop/              # .NET Native Host e instalador
    extension/            # WXT + Manifest V3
  packages/
    sdk-js/               # SDK TypeScript
    sdk-php/              # SDK da API REST (fase posterior)
    protocol/             # JSON Schema e OpenAPI; fixtures neutras
  providers/              # contratos, documentação e módulos opcionais
  infrastructure/         # compose, imagens, caddy (nginx alternativo), backups
  tests/                  # integração, criptografia e conformidade
  docs/                   # VitePress, pt-BR/en, ADRs
  .github/                # workflows, templates, CODEOWNERS
  compose.yml
  compose.dev.yml
  .env.example
  README.md
  README.pt-BR.md
  CONTRIBUTING.md
  CODE_OF_CONDUCT.md
  SECURITY.md
  GOVERNANCE.md
  ROADMAP.md
  CHANGELOG.md
  SPEC.md
  LICENSE                 # após aprovação
  NOTICE
  THIRD_PARTY_NOTICES.md
```

Módulos mantêm lockfiles próprios e testes independentes. Os provedores Laravel ficam no Hub enquanto não houver necessidade de publicação autônoma; a pasta `providers/` não deve duplicar implementação. Contratos OpenAPI 3.1 e JSON Schema são a fonte de verdade de DTOs, erros, algoritmos e versão do protocolo nativo. Gerar clientes ou validar contratos em CI. SDK browser não conhece credenciais de integração nem URL privada do Engine; SDK PHP atende integrações servidor-servidor.

| Componente | Distribuição proposta | Licença do código próprio (estratégia definida) |
|---|---|---|
| Hub | OCI/Docker | AGPL-3.0-or-later |
| Engine | OCI/Docker; PyPI se útil | AGPL-3.0-or-later |
| Extension | Chrome Web Store / Edge Add-ons | GPL-3.0-or-later |
| Desktop | Instalador Windows e fonte | GPL-3.0-or-later |
| SDK JS | npm | Apache-2.0 |
| SDK PHP | Packagist | Apache-2.0 |
| Protocolo e schemas | Código-fonte e pacotes | Apache-2.0 |
| Adaptador Bird ID integrado ao Hub | Código-fonte do Hub, se liberado | AGPL-3.0-or-later |
| Documentação | VitePress / site estático | CC BY 4.0, com escopo explícito; exemplos de código Apache-2.0 |

Repositório inicial no GitHub pessoal do fundador, `<github-user>/signport`; organização independente opcional em fase futura. Nomes e namespaces ainda não verificados. Monorepo não obriga versões idênticas de todos os componentes: manter matriz de compatibilidade Hub/SDK/Extension/Desktop e versão de protocolo. Separar repositórios apenas quando houver necessidade operacional.

### 17.1 Provedores extensíveis

Contrato PHP conceitual `CloudSignatureProvider`: `capabilities()`, `authorize(request)`, `getCertificates(session)`, `signHash(request)`, `revokeSession(sessionId)`. DTOs tipados e adaptadores de erro; validar algoritmo, padding, formato de digest, certificado escolhido e escopo. Capabilities declara assinatura individual/lote, OTP/push/OAuth, algoritmos e suporte a revogação. Nenhum adaptador pode ignorar consentimento, expiração ou validação. Implementações futuras VIDaaS e SafeID dependem de documentação e termos próprios. Plugins são instalados explicitamente pelo operador; não executar código de terceiros recebido via API.

### 17.2 Self-hosting e extensão em domínios independentes

A extensão pública única é a arquitetura alvo: onboarding explícito por origem HTTPS, permissões opcionais, content script limitado e chave confiável da instância provisionada no host nativo. Não presumir que `externally_connectable` é dinâmico. O fallback de build privado com origem fixa permanece permitido para laboratório ou distribuição empresarial; não substitui o gate público. Ver seção 27 para contratos, revogação e critérios de aceite.

## 18. Distribuição e experiência de instalação

Objetivo de experiência (comandos planejados; repositório ainda não criado):

```bash
git clone https://github.com/<github-user>/signport.git
cd signport
cp .env.example .env
# configurar domínio, TLS, storage e segredos únicos conforme guia
# executar bootstrap documentado e criar administrador inicial
docker compose up -d
```

Compose de referência: proxy, hub PHP/web (React compilado), workers Horizon, scheduler, Engine privado, PostgreSQL, cache/filas compatíveis com Redis e armazenamento. Preferir perfil mínimo sem dependência comercial. Adotar Valkey e filesystem privado como defaults permissivos, com S3/MinIO e Redis opcionais; compatibilidade Laravel/Horizon e acesso compartilhado do Engine ao storage devem ser testados. Não distribuir imagens ou binários de terceiros sem revisão de licença. Evitar tags `latest`; fixar versões/digests e documentar atualizações.

Guia de primeira execução: geração segura de segredos, migrations, health checks, criação do administrador sem senha padrão, HTTPS, registro de aplicação, instalação extensão/host, primeiro PDF sintético e validação. Guia operacional: volumes, backup consistente, restore, migrações, rollback, rotação de chaves, revogação e atualização de trust bundles. Não publicar portas do Engine, cache ou banco por padrão.

Host Windows: build x64 inicial, avaliar x86 conforme drivers; instalador assinado quando viável, manifesto registrado por usuário, desinstalação limpa, hashes SHA-256 de releases e atualização autenticada. Sem serviço permanente. Extensão: permissões mínimas, sem código remoto executável, política de privacidade e instruções de publicação. Distribuição por lojas depende de aprovação e termos respectivos; disponibilizar build de desenvolvimento e instruções para operadores enquanto isso. Chaves de assinatura de código não são incluídas no repositório.

## 19. Governança e comunidade

- Mantenedor inicial: Lucas Azevedo (founder-led); titularidade jurídica a confirmar separadamente. Publicar responsabilidades, processo de decisão e sucessão em GOVERNANCE.md.
- Mudanças de arquitetura/criptografia: ADR público e revisão por mantenedor; mudanças incompatíveis requerem migração documentada. Incidentes e vulnerabilidades ficam em canal privado até divulgação coordenada.
- CONTRIBUTING.md: setup, lint, testes, convenção de commits, descrição de PR, licenças e DCO `Signed-off-by` recomendado. DCO atesta direito de contribuição; não transfere titularidade. Avaliar CLA apenas se houver justificativa (por exemplo relicenciamento futuro), com revisão jurídica e transparência.
- CODE_OF_CONDUCT.md: código de conduta reconhecido com canal de denúncia e responsáveis. Issues públicas para bugs e features; não anexar exames, PDFs clínicos, tokens, PIN ou segredos.
- CODEOWNERS: revisão por áreas Hub, Engine, Desktop, Extension e segurança. Proteger branch principal, exigir CI e aprovação; limitar privilégios de publicação.
- Documentação bilíngue via VitePress: início rápido, integração API, modelos de segurança, matriz de tokens, instalação, arquitetura, troubleshooting, changelog e políticas de assinatura. README deve indicar estágio experimental até gates de produção.
- Marca e logotipo separados da licença de código; política de marca permite atribuição correta sem falsa afiliação. Domínios sugeridos `signport.dev` e `signport.org` sujeitos a disponibilidade e análise marcária.

## 20. Segurança de cadeia de fornecimento e qualidade pública

| Controle | Ferramenta proposta / evidência |
|---|---|
| Testes unitários | Pest/PHPUnit, pytest, xUnit, Vitest |
| E2E e contratos | Playwright, JSON Schema/OpenAPI, fixtures sintéticas e token real em laboratório |
| SAST | CodeQL e/ou Semgrep; revisão humana de criptografia |
| Dependências | Renovate/Dependabot, OSV ou scanner equivalente |
| Segredos | Gitleaks, varredura de histórico e revogação de credenciais expostas |
| Imagens | Trivy, execução não-root, versões fixadas |
| SBOM e licenças | CycloneDX/SPDX, ScanCode/ORT ou equivalente, revisão manual de exceções |
| Proveniência | GitHub Actions com ações fixadas por SHA, permissões mínimas, atestações e Cosign para OCI |
| Releases | checksums, notas de release, assinaturas verificáveis, arquivos de avisos e SBOM por artefato |
| Vulnerabilidades | SECURITY.md, reporte privado, triagem, correção e divulgação coordenada |
| Observabilidade | OpenTelemetry/Prometheus; sem telemetria central obrigatória |

CI de PR não recebe segredos de produção nem credenciais Bird ID; builds de release executados apenas em branches/tags protegidas. Testes reais com certificados e drivers ficam em ambiente isolado. Construções reproduzíveis são objetivo, não promessa até comprovação. Gerar inventário de componentes por versão, incluindo imagens-base, runtime .NET, pacotes transitivos, fontes, ícones e instalador. Não usar dados reais de pacientes em repositórios, logs, screenshots ou demos. Revisar política de LGPD do serviço Cloud separadamente.

## 21. Roadmap público e entregáveis

A versão da especificação (2.3.2) é independente das versões do software (§8.4). Estado em 09/12/2026: P0 e P1 implementadas e verificadas (ROADMAP.md); a release v0.1.0 foi publicada em 09/12/2026 como pré-release somente de código-fonte, sem artefatos anexos; nenhuma release posterior foi iniciada. Roadmap abaixo mapeia as fases do ROADMAP.md (seção 13) em releases; pode haver releases locais antes da integração cloud.

| Release | Entrega | Gate |
|---|---|---|
| v0.1.0 | P0 + P1: Protocol v1 e PoC Engine — assinatura externa RSA, CMS, PAdES e retomada | PDF de teste validado, digest correto, relatório de política e testes negativos |
| v0.2.0 | P1.5–P4: Authorization Foundation no Hub, Desktop, Extension e SDK JS | A1/A3 real, consentimento, replay bloqueado, Chrome/Edge e instância independente |
| v0.3.0 | P5: Hub completo — tenants, documentos, API, auditoria, webhooks | Isolamento, idempotência, restauração e integração ponta a ponta |
| v0.4.0 | P6: Bird ID opcional | Credenciais, termos comerciais, autorização e validação de PDF reais |
| v0.5.0 | P7: Developer Platform — SDK PHP, exemplos, docs, lotes | Contratos versionados e testes de integração externos |
| v0.9.0 | P8 + P9: Beta pública — Compose, instalador WiX, lojas, segurança | Instalação limpa, revisão de dependências, licenças e vulnerabilidades |
| v1.0.0 | Estável | Gates P0, homologação, operação e documentação atendidos; suporte publicado |

Gate anterior à primeira publicação pública: concluir a seção 23, remover segredos e dados privados, escolher titular e licença e publicar avisos aplicáveis. Não esperar v1.0.0 para revisar licenças. RT/carimbo de tempo fica após RB, salvo exigência normativa ou do tipo documental; CAdES/XAdES, múltiplos provedores, macOS/Linux/Firefox, CLI e eIDAS são backlog. Múltiplas assinaturas incrementais PAdES e lotes permanecem metas do MVP completo, sujeitas aos gates criptográficos e de segurança.

## 22. Política de licenciamento — decisão v2.1

### 22.1 ADR-0001 — modelo híbrido

**Status:** estratégia aprovada pelo solicitante em 26/11/2026. Em 09/12/2026 o mantenedor confirmou a titularidade do material original (Copyright (c) 2026 Lucas Azevedo) e formalizou as concessões conforme esta estratégia (LICENSE, NOTICE, REUSE.toml). O registro final é `docs/architecture/ADR-0001-license.md` (D-R01, D-R02, D-R03, D-R10, D-R11). Inventário por artefato (SBOM) continua pendente; a revisão jurídica profissional não foi realizada e foi adiada para a pré-release só de código-fonte v0.1.0 (D-R10), permanecendo exigida antes de distribuição de artefatos, distribuição comercial e produção. Substitui a proposta de Apache-2.0 uniforme. Motivação: reciprocidade nas melhorias do núcleo, inclusive em SaaS, com liberdade de integração comercial, inspirada no Orthanc.

| Escopo | SPDX | Regra |
|---|---|---|
| apps/hub, apps/engine, providers/birdid integrado ao Hub | AGPL-3.0-or-later | Núcleo e adaptadores integrantes da aplicação |
| apps/desktop, apps/extension | GPL-3.0-or-later | Clientes distribuídos aos usuários |
| packages/sdk-js, packages/sdk-php, packages/protocol | Apache-2.0 | Bibliotecas e contratos reutilizáveis independentemente |
| docs/ (prosa e diagramas próprios) | CC-BY-4.0 | Exemplos de código independentes Apache-2.0, explicitamente identificados |
| infrastructure/, tools/, tests/ compartilhados, .github/workflows/, .env.example e automação do núcleo | AGPL-3.0-or-later | Escopo confirmado em 09/12/2026 (D-R11) |
| Configuração genérica: .github/ (exceto workflows), .claude/, .editorconfig, .gitignore | Apache-2.0 | D-R11 |
| Documentos originais da raiz (README*, SPEC, ROADMAP, CHANGELOG, AGENTS, CLAUDE, CONTRIBUTING, GOVERNANCE, SECURITY, CODE_OF_CONDUCT, THIRD_PARTY_NOTICES, BRAND) | CC-BY-4.0 | D-R11; textos em LICENSES/, LICENSE e NOTICE mantêm seus próprios termos |
| Assets, fixtures e dependências | Conforme origem | Não relicenciar automaticamente |

AGPL §13: se o operador modificar o programa e usuários interagirem remotamente com essa versão, deve oferecer a esses usuários, de forma destacada, acesso gratuito pela rede ao código-fonte correspondente. A oferta não exige necessariamente publicação para todo o público. A distribuição de binários GPL/AGPL também impõe obrigações de fonte correspondente nos termos das respectivas licenças. Uso comercial, cobrança, forks e hospedagem continuam permitidos. Não exigir publicação de código de uma aplicação realmente independente apenas por usar REST; avaliar obras combinadas caso a caso. Apache-2.0 permite forks proprietários dos SDKs; preservar avisos e concessões aplicáveis. Não usar a marca SignPort para sugerir afiliação sem autorização.

Apache-2.0 pode integrar obras GPLv3/AGPLv3, preservando suas condições; isso não permite relicenciar código copyleft sob Apache. GPLv3 e AGPLv3 permitem combinação nos termos de suas seções 13. Manter SDKs e protocolo sem importações do núcleo copyleft, com contratos versionados e testes de independência. Adaptadores carregados dentro do Hub devem ser avaliados como parte da obra combinada; não prometer exceção para plugins proprietários. Não incluir SDK proprietário, binário ou código do fornecedor sem revisão específica.

**Implementação no monorepo:** README raiz com matriz de licenças; LICENSE raiz como índice inequívoco (não declarar licença única); `LICENSES/AGPL-3.0-or-later.txt`, `LICENSES/GPL-3.0-or-later.txt`, `LICENSES/Apache-2.0.txt`, `LICENSES/CC-BY-4.0.txt` com textos oficiais; LICENSE e metadados por pacote/artefato, cabeçalhos SPDX ou REUSE.toml por arquivo, titular e ano reais. Preservar NOTICE Apache e avisos de terceiros conforme aplicável. Gerar SBOM e mapa de licenças por release. DCO por PR, sem transferência automática de direitos; CLA somente após decisão específica. Nenhum segredo ou chave privada integra a fonte distribuída.

**Entrega de fonte correspondente:** para cada imagem, extensão e instalador registrar commit, tag, dependências, scripts necessários ao build e instalação e localização durável da fonte exata. Hub/Engine devem oferecer link de fonte correspondente à versão em execução, acessível a todos os usuários que interagem remotamente, inclusive via API (documentação e metadados de versão); operadores de forks devem poder configurar o link. Distribuir código conforme métodos previstos nas licenças, incluindo informações de instalação quando aplicáveis. Não confundir fonte correspondente com apenas um link ao upstream quando o artefato foi modificado. Não impor termos adicionais incompatíveis. Validar regras das lojas e assinatura de código sem restringir direitos concedidos pela GPL. Telemetria opcional; instalação autônoma sem conta central.

**Aceite:** testar que SDKs funcionam sem importar código AGPL; verificar oferta de fonte do build real e avisos em cada distribuição. Registrar decisão e alternativas em ADR; revisão de direitos antes da publicação. Este documento não constitui parecer jurídico.

### 22.2 Triagem inicial das dependências (não é auditoria final)

| Componente | Licença / situação indicativa | Ação |
|---|---|---|
| Laravel, React, FastAPI, pyHanko | MIT nos projetos principais | Confirmar versões e licenças transitivas; preservar avisos |
| PKCS11Interop | Apache-2.0 | Preservar LICENSE/NOTICE e revisar middleware externo |
| .NET / bibliotecas Windows | Runtime open source em grande parte MIT; distribuição depende do pacote | Revisar runtime, WPF, SDK, bibliotecas nativas e EULAs |
| WXT, TypeScript, VitePress, Shadcn, Tailwind | Licenças permissivas esperadas, a confirmar por pacote | Verificar fontes, templates, ícones e componentes incorporados |
| PostgreSQL | PostgreSQL License | Preservar avisos; checar extensões e imagem-base |
| Redis | Redis 8+ oferece AGPLv3, RSALv2 ou SSPLv1; versões anteriores variam | Fixar versão e escolha de licença; avaliar Valkey (BSD-3-Clause) |
| MinIO | Código comunitário AGPLv3; ofertas comerciais distintas | Não incluir por padrão sem revisão; avaliar storage local ou S3 externo |
| WiX Toolset/MSI | Ferramenta escolhida; termos variam conforme versão | Verificar licença, uso comercial e redistribuição do instalador gerado antes da P8; Inno Setup apenas contingencial |
| OpenSC, SoftHSM, OpenSSL e dependências nativas | Licenças diversas; verificar versões e linkage | Separar ferramentas de testes; revisar bibliotecas incluídas no binário |
| Drivers de tokens | Termos do fabricante, frequentemente proprietários | Preferir instalação pelo usuário via fonte oficial; não redistribuir sem permissão |
| Bird ID, ACT e lojas | Contratos de serviços, não licença do núcleo | Validar termos de integração, redistribuição, marcas e cobranças |
| Trust bundles ICP-Brasil, políticas, fontes e ícones | Direitos de redistribuição a verificar | Documentar origem, versão, integridade e autorização |

A presença de serviços AGPL independentes em um Compose não torna automaticamente todo o SignPort AGPL; a análise depende de combinação, modificações, distribuição e modo de interação. Distribuir o próprio serviço AGPL gera obrigações próprias, inclusive disponibilização de fonte correspondente quando aplicável; versões modificadas acessadas pela rede também podem gerar obrigações. Não assumir que separar por HTTP ou container resolve qualquer questão de copyleft. Preferir dependências permissivas no núcleo e tratar serviços com outras licenças como opcionais quando viável. GPLv2-only e Apache-2.0 apresentam incompatibilidade em obras combinadas; GPLv3/AGPLv3 exigem análise específica, não relicenciamento indiscriminado sob Apache. Revisar também imagens-base e SDKs compilados.

### 22.3 Referências de licenciamento e governança

- AGPLv3: https://www.gnu.org/licenses/agpl-3.0.html
- GPLv3: https://www.gnu.org/licenses/gpl-3.0.html
- Compatibilidade: https://www.gnu.org/licenses/license-compatibility.en.html
- FAQ GNU: https://www.gnu.org/licenses/gpl-faq.html
- Apache-2.0 (texto oficial): https://www.apache.org/licenses/LICENSE-2.0.html
- Aplicação da licença: https://www.apache.org/legal/apply-license
- FAQ ASF: https://www.apache.org/foundation/license-faq
- Redis: https://redis.io/legal/licenses/
- MinIO comunitário: https://github.com/minio/minio/blob/master/LICENSE
- MinIO termos comerciais: https://docs.min.io/license/
- pyHanko: https://github.com/MatthiasValvekens/pyHanko/blob/master/LICENSE
- PKCS11Interop: https://github.com/Pkcs11Interop/Pkcs11Interop
- Valkey: https://github.com/valkey-io/valkey
- DCO: https://developercertificate.org/
- SPDX: https://spdx.org/licenses/
- Creative Commons: https://creativecommons.org/licenses/by/4.0/

As referências orientam a análise. A v2.1 consultou a orientação GNU sobre compatibilidade e a documentação Bird ID; a triagem de dependências foi herdada da v2.0 e não constitui auditoria das versões finais. A lista não substitui os arquivos de licença das versões efetivamente fixadas nem parecer jurídico.

## 23. Checklist — formalização do licenciamento híbrido

Estado inicial: estratégia L02 definida pelo solicitante. Estado em 09/12/2026: L01, L02, L03 e L10 registrados; L08 concluído para a publicação só de código-fonte (varredura do histórico Git sem segredo genuíno); L04 e L11 parciais; L09 bloqueado por decisão do mantenedor (nome materialmente semelhante em uso); L12 com revisão jurídica profissional adiada para a pré-release só de código-fonte (D-R10); evidência em `docs/release-gates.md`; demais pendentes. Os itens L01–L12 são gate da primeira distribuição pública; L13–L15 são gates específicos de distribuição/produção conforme aplicabilidade. A decisão de licenciar o código próprio pode preceder alguns testes operacionais, mas não autoriza distribuir componentes de terceiros sem direitos.

- [x] **L01 — Titularidade:** decidir se o titular será pessoa física ou empresa; confirmar direitos patrimoniais sobre todo o código, inclusive contribuições de empregados, prestadores, código de projetos anteriores e materiais gerados com IA. Evidência: inventário de autoria, contratos e autorizações pertinentes. **Registro 09/12/2026:** titular pessoa física, Lucas Azevedo; o mantenedor declarou deter os direitos sobre suas contribuições originais; o histórico Git tem um único autor. Declaração do titular, não parecer jurídico.
- [x] **L02 — Estratégia:** adotar AGPL no núcleo, GPL nos clientes locais e Apache nos SDKs/protocolo; uso comercial permitido, reciprocidade conforme licença. Decisão do solicitante registrada nesta revisão; concessão formal pelo titular registrada em 09/12/2026 (LICENSE, NOTICE). A revisão jurídica de L12 continua pendente.
- [x] **L03 — Escopo:** definir licença de cada módulo, documentação, exemplos, assets e fixtures; confirmar se documentação CC BY 4.0 será adotada. Evidência: matriz de escopo e metadados por diretório/pacote. **Registro 09/12/2026 (D-R11):** matriz por caminho em LICENSE, REUSE.toml e ADR-0001, incluindo documentos da raiz e configuração do repositório; metadados dos pacotes existentes coerentes.
- [ ] **L04 — Inventário:** fixar versões de Composer, npm, Python, NuGet, ferramentas de build, imagens-base e bibliotecas nativas; gerar SBOM por artefato e registrar licenças diretas e transitivas. Evidência: lockfiles, SBOM e relatório de scanner revisado.
- [ ] **L05 — Compatibilidade:** analisar MIT/BSD/Apache, copyleft, licenças não identificadas, dual licensing e componentes modificados/incorporados; escolher licença aplicável e remover ou substituir itens incompatíveis. Evidência: matriz componente/versão/licença/uso/distribuição/obrigações e exceções justificadas.
- [ ] **L06 — Redis/MinIO:** decidir se serão opcionais, externos, redistribuídos ou substituídos; validar Valkey/Horizon e filesystem/S3 alternativo; cumprir obrigações da edição escolhida. Evidência: Compose revisado, resultados de testes e parecer sobre distribuição.
- [ ] **L07 — Drivers e instalador:** confirmar termos de middleware A3, SDKs, runtime .NET, WPF e ferramenta de instalação; não empacotar drivers proprietários sem autorização. Evidência: EULAs e manifesto de conteúdo do instalador.
- [ ] **L08 — Conteúdo e dados:** autorizar redistribuição de trust bundles, políticas, certificados de teste, fontes, logotipos, documentação e trechos externos; excluir dados clínicos e segredos. Evidência: registro de proveniência e scan do histórico Git. **Registro 09/12/2026:** histórico Git acessível varrido com Gitleaks (D-R12), sem segredo genuíno; redistribuição de trust bundles e artefatos normativos continua aberta (gate de funcionalidade).
- [ ] **L09 — Marca:** pesquisar disponibilidade de SignPort no INPI e mercados pretendidos, domínios, organização GitHub e namespaces npm/Packagist/PyPI; definir política de marca. Evidência: buscas e decisão de naming. Apache-2.0 não protege nem libera marcas de terceiros. **Registro 09/12/2026:** busca preliminar (D-R09) em `docs/brand/L09-preliminary-search.md` encontrou nome materialmente semelhante em uso para serviço de assinatura eletrônica; bases oficiais (INPI, WIPO, UKIPO) não consultadas por exigirem sessão interativa ou CAPTCHA; política em BRAND.md; **bloqueado por decisão do mantenedor**.
- [x] **L10 — Contribuições:** escolher DCO ou CLA, aprovar CONTRIBUTING, política de autoria e direitos de contribuições de terceiros; estabelecer processo de revisão. Evidência: documentos públicos e controle de PR. **Registro 09/12/2026:** DCO 1.1 sem CLA nem cessão (CONTRIBUTING.md, GOVERNANCE.md).
- [ ] **L11 — Avisos:** incluir textos oficiais e índice LICENSE, oferta de fonte correspondente, identificadores SPDX, titular/ano, NOTICE quando aplicável, avisos de terceiros e indicações de arquivos alterados; validar distribuição fonte/binário, SDKs, extensão e imagens. Evidência: artefatos de teste e checklist de release.
- [ ] **L12 — Revisão jurídica e decisão:** revisar patentes, obrigações de redistribuição, direitos de terceiros e responsabilidade com profissional habilitado quando necessário; aprovar ADR final, responsável e data. Não declarar auditoria concluída sem evidência. Evidência: registro formal da decisão e pendências resolvidas. **Registro 09/12/2026:** ADR-0001 final aprovado pelo mantenedor; revisão jurídica profissional **não realizada**, adiada explicitamente para a pré-release só de código-fonte v0.1.0 (D-R10) e exigida antes de distribuição de artefatos, distribuição comercial e produção.
- [ ] **L13 — Bird ID:** confirmar autocadastro, credenciais, termos de uso, cotas, custos, integração multi-tenant, uso em SaaS e direito de publicar adaptador/exemplos; segredos ficam fora do código. Bloqueia a oferta cloud se não resolvido, não necessariamente o núcleo local. Evidência: termos/aceite do provedor.
- [ ] **L14 — Distribuição:** validar regras Chrome Web Store/Edge Add-ons, assinatura de código, direitos de imagens e registries, atualizações e uso comercial de ferramentas. Evidência: aprovação das lojas quando aplicável e cadeia de release verificável.
- [ ] **L15 — Produção:** validar políticas PAdES ICP-Brasil vigentes, documentos no VALIDAR, tokens reais, LGPD, segurança, retenção, SLA e eventual ACT. Evidência: relatório de homologação técnica e aceite operacional; não confundir com aprovação da licença nem certificação institucional.

**Registro de decisão sugerido:** `ADR-0001-license.md`, com titular, escopo, licença, alternativas e justificativa do modelo híbrido, versões de dependências, riscos, exceções, responsáveis, evidências e data. Não incluir dados pessoais desnecessários nesse registro público.

**Conclusão:** o modelo híbrido é a escolha estratégica definida para o SignPort. Titularidade e concessão formal sobre o material original foram registradas em 09/12/2026; obrigações dos componentes efetivamente distribuídos dependem da análise por artefato. P0 e P1 estão implementadas e testadas; nenhum artefato binário foi distribuído, e não há auditoria jurídica nem homologação. Este documento é especificação técnica, não parecer jurídico.


## 24. Bird ID e open source — análise de viabilidade, 26/11/2026

### 24.1 Resultado da pesquisa documental

Não foi localizada proibição expressa nem autorização contratual explícita para publicação de um adaptador open source na documentação pública consultada. API pública não significa software livre, ausência de contrato ou serviço ilimitado. O adaptador próprio pode ser licenciado sob AGPL conforme direitos do autor, mas o acesso ao serviço externo continua sujeito aos termos do fornecedor. A pesquisa não abrange contratos privados, nem constitui aprovação do fornecedor. Não houve contato comercial ou teste autenticado nesta revisão.

| Evidência | Implicação para SignPort | Fonte |
|---|---|---|
| API pública para aplicações registradas e contas ativas | Integração independente tecnicamente prevista | B1 |
| Autocadastro JWS RS256 com certificado SSL ICP-Brasil e host vinculado | Operador pode investigar cadastro próprio; não presumir que TLS Let's Encrypt atende ao cadastro | B2 |
| Cadastro de aplicação com credenciais | Client ID/secret e callback por registro; validar fluxo operacional | B3 |
| Assinatura RAW e CMS, hashes hexadecimais | Usar RAW para assinatura dos atributos CMS preparados pelo Engine | B4 |
| OAuth Authorization Code | Autorização do titular na página do fornecedor | B5 |
| Push requer permissão específica | Fora do MVP até autorização | B6 |
| CESS possui licença própria | Não utilizar nem redistribuir CESS | B7 |
| Titular necessita de créditos ativos | Não anunciar assinatura Bird ID gratuita ou ilimitada | B8/B9 |

### 24.2 Modelo operacional decidido

- Provider opcional, desabilitado por padrão; instalação local e testes mock funcionam sem Bird ID. Nenhuma conta central do mantenedor obrigatória.
- BYOC (bring your own credentials): cada operador cadastra sua aplicação e configura credenciais próprias de homologação/produção. Em SignPort Cloud, credencial do operador do serviço somente se contrato permitir os tenants pretendidos; não compartilhar credenciais globais em forks ou instalações independentes.
- Cadastro guiado manual inicialmente; não automatizar cadastro em massa. A página de autocadastro exige certificado de equipamento SSL ICP-Brasil e informa vínculo dos redirects ao host apresentado. Confirmar certificado aceito, formato x5c (a documentação descreve PEM; validar interoperabilidade JWS), aud, endpoint efetivo, renovação e rotação. Certificado HTTPS usual da aplicação e certificado de autocadastro são requisitos distintos.
- Segredos em secret store ou configuração criptografada por operador, nunca no Git, extensão, imagem ou SDK. .env.example vazio. Separar ambientes e impedir que usuário/tenant forneça URL arbitrária para envio de segredos. Sem proxy central do projeto para autenticar usuários.
- Usar integração REST original, sem copiar SDK proprietário, documentação integral, logos, binários, CESS ou CEAS. Identificar Bird ID apenas para interoperabilidade, sem alegar parceria oficial. Mock e fixtures sintéticos no repositório; testes reais isolados.
- Publicação do adaptador de produção e exemplos específicos condicionada à verificação contratual; se houver restrição, manter interface e mock livres e não distribuir integração real até resolução. Não adicionar restrições contratuais ao código AGPL que contrariem a licença.

### 24.3 Contrato técnico e PoC

Homologação: `https://apihom.birdid.com.br`; produção: `https://api.birdid.com.br`. Usar OAuth Authorization Code, state vinculado à sessão e PKCE conforme suporte documentado/testado. Obter certificado público e alias do titular antes de preparar CMS. Validar cadeia, CPF, algoritmo e autorização. Para assinatura RAW, o digest deve ser SHA-256 dos atributos CMS DER definidos pelo Engine, não hash do PDF inteiro. Converter Base64 interno em hexadecimal para a API e verificar localmente a resposta RSA. Exemplo de contrato indicativo, com dados fictícios; não executável sem autorização válida:

```json
{
  "certificate_alias": "ALIAS_AUTORIZADO",
  "hashes": [{
    "id": "transaction-item-uuid",
    "alias": "Documento 001",
    "hash": "HEX_DO_DIGEST_SHA256_DOS_ATRIBUTOS_CMS",
    "hash_algorithm": "2.16.840.1.101.3.4.2.1",
    "signature_format": "RAW"
  }]
}
```

Enviar por POST `/v0/oauth/signature` com Bearer token de autorização do titular. Correlacionar `signatures[].id` e decodificar `raw_signature` Base64; verificar certificado/alias, assinatura e conjunto completo de IDs antes de finalizar. Não incluir nomes de pacientes ou CPF no alias exibido no histórico remoto. Validar esquema e formato efetivos na homologação; não reaplicar hash. Escopos single_signature, multi_signature e signature_session conforme necessidade e consentimento. Não repetir chamadas com resultado ambíguo sem reconciliar consumo e status; impedir duplicação de assinatura e cobrança. Revogar/descartar tokens quando possível, registrar apenas metadados mínimos. O PDF permanece na infraestrutura do operador; dados de identidade, digest e metadados necessários transitam pelo provedor.

### 24.4 Custos e experiência do usuário

O manual e FAQ Soluti descrevem créditos por autenticações e assinaturas. Não foi confirmada cobrança adicional de cadastro/API para o integrador, nem regra exata de consumo por hash, lote, erro, tentativa ou sessão. Exibir informação de dependência do plano antes da autorização; distinguir falta de créditos de falha técnica; nunca contornar limites. O SignPort não cobra por documento na edição Community, mas o fornecedor pode cobrar. Preço e saldo não devem ser inferidos sem endpoint ou informação oficial do plano.

### 24.5 Perguntas a encaminhar à Soluti/VaultID

1. É permitido publicar um cliente REST original sob AGPL-3.0-or-later, com exemplos próprios, em repositório público? Há termos específicos para open source ou atribuição de marca?
2. Instalações self-hosted independentes podem cadastrar aplicações próprias sem contrato central do mantenedor? Qual o procedimento e o tipo de certificado de equipamento aceito no autocadastro?
3. Existem tarifas de cadastro, homologação, acesso à API, mensalidade, franquias, limites ou taxas adicionais além dos créditos do titular? Como são consumidos créditos em single/multi/session, retries e falhas?
4. Uma aplicação registrada pode atender vários tenants e sistemas clientes? Há diferenças entre uso próprio, SaaS comercial e distribuição open source?
5. Quais permissões, scopes, limites de sessão, rate limits, endpoints de certificado/revogação e códigos de erro se aplicam? Há sandbox e certificados de teste?
6. O fluxo RAW sem CESS para PAdES gerado externamente é permitido em produção? Existe requisito de homologação formal, contrato de tratamento de dados ou SLA?
7. Há restrições à publicação de exemplos, nomes de endpoints e uso nominativo de Bird ID? Há programa de parceria para projetos livres?

**Modelo de mensagem:** Somos mantenedores do SignPort, projeto de assinatura digital open source e self-hosted. Pretendemos integrar a API pública Bird ID por meio de um adaptador REST original sob AGPLv3, sem redistribuir software proprietário ou CESS. Cada instalação utilizará credenciais próprias, e o titular autorizará a assinatura no provedor. Solicitamos esclarecimentos por escrito sobre permissões de publicação, cadastro independente, SaaS multi-tenant, condições comerciais e homologação RAW/PAdES. Agradecemos o envio dos termos aplicáveis e orientações para acesso ao ambiente de testes.

### 24.6 Referências públicas consultadas

- B1 — https://docs.vaultid.com.br/workspace
- B2 — https://docs.vaultid.com.br/workspace/cloud/api/manutencao/auto-cadastro-de-aplicacao
- B3 — https://docs.vaultid.com.br/workspace/cloud/api/manutencao/cadastro-de-aplicacao
- B4 — https://docs.vaultid.com.br/workspace/cloud/api/uso-de-certificado/assinatura-digital
- B5 — https://docs.vaultid.com.br/workspace/cloud/api/autenticacao-de-usuarios/autenticacao-em-sistemas-web
- B6 — https://docs.vaultid.com.br/workspace/cloud/api/uso-de-certificado/assinatura-via-push
- B7 — https://docs.vaultid.com.br/workspace/cess/licenca
- B8 — https://manuais.soluti.com.br/bird-id/recarga-bird-id/como-funciona
- B9 — https://soluti.com.br/produtos/recarga-bird-id/
- Canal de integração — https://idtech.soluti.com.br/portal-de-integracoes

### 24.7 Checklist final — gates de publicação e produção

- [ ] Identificar titular dos direitos e formalizar ADR híbrido; revisar escopo de scripts, assets e contribuições.
- [ ] Implementar matriz SPDX, licenças por pacote, avisos, fonte correspondente e teste de independência dos SDKs.
- [ ] Auditar dependências transitivas, drivers, instaladores, imagens e termos de lojas; gerar SBOM por artefato.
- [ ] Confirmar por escrito direitos de integração/publicação do adaptador Bird ID e exemplos; revisar termos, marca e LGPD.
- [ ] Confirmar autocadastro, credenciais por operador, certificado SSL ICP-Brasil e callbacks; obter sandbox.
- [ ] Confirmar tarifas, créditos, cotas e condições para SaaS multi-tenant e instalações independentes.
- [ ] Validar RAW, certificado, OAuth, revogação, consumo em lote, falhas e recuperação sem duplicidade.
- [ ] Validar PDF PAdES em ferramentas independentes e VALIDAR ITI, testar tokens reais e revisar segurança.

A aprovação Bird ID não bloqueia o desenvolvimento e a publicação do núcleo local após os respectivos gates de licença e segurança; bloqueia a oferta do adaptador real se os termos permanecerem inconclusivos. Não anunciar parceria, gratuidade cloud, certificação institucional ou homologação antes de evidência.


## 25. Catálogo tecnológico v2.2 — baseline por componente

As versões maiores abaixo são alvos de engenharia, não afirmações de que são as mais recentes ou de compatibilidade já demonstrada. Fixar versões menores, patches, imagens por digest e lockfiles após a PoC; manter matriz de suporte e calendário de atualizações de segurança. Licenciamento híbrido da seção 22 permanece obrigatório.

| Componente | Stack principal | Licença do código SignPort |
|---|---|---|
| Hub | PHP 8.4, Laravel 13, React 19, Inertia 2 | AGPL-3.0-or-later |
| Engine | Python 3.13, FastAPI, pyHanko | AGPL-3.0-or-later |
| Desktop | C# 14, .NET 10 LTS, Windows CNG/CAPI, PKCS11Interop | GPL-3.0-or-later |
| Extension | TypeScript, WXT, Manifest V3, React | GPL-3.0-or-later |
| SDK JS | TypeScript, Fetch, Zod | Apache-2.0 |
| SDK PHP | PHP 8.3+, PSR-18/17 | Apache-2.0 |
| Protocol | OpenAPI 3.1, JSON Schema 2020-12 | Apache-2.0 |
| Docs | VitePress, Markdown, Mermaid | CC-BY-4.0 para conteúdo próprio; código conforme escopo |
| Bird ID | Adaptador REST PHP, OAuth2, PKCE quando suportado | AGPL-3.0-or-later; serviço externo sujeito a termos |

### 25.1 Hub — monólito modular API-first

| Ferramenta | Uso | Prioridade |
|---|---|---|
| Sessão, Policies, Spatie Permission; credenciais de aplicação em tabela própria (ADR-0020, MD-06) | Auth, escopos, RBAC e tenant | P0 |
| Horizon, Scheduler, Valkey, PhpRedis | Jobs, locks, expiração | P0; compatibilidade testada |
| Flysystem | Storage privado, S3 opcional | P0 |
| Laravel HTTP Client / Saloon | Adaptadores externos; Saloon quando justificar abstração | P0 / opcional |
| Reverb | Atualização em tempo real; polling web como fallback | P1 |
| Pest, PHPStan/Larastan, Pint | Testes, análise estática, estilo | P0 |
| Scribe | Referência de API; não substituir contrato canônico | P1 |
| React, Inertia, TypeScript, Vite | Interface e build | P0 |
| Tailwind 4, Shadcn, Lucide | UI livre | P0 |
| PDF.js | Prévia, sem confiar nela para validação criptográfica | P0 |
| Zod, React Hook Form, TanStack Table | Contratos, formulários e listagens | P1 conforme necessidade |
| Vitest, Playwright | Testes frontend e E2E | P0 |

Organizar `app/Domain/{Identity,Tenancy,Documents,Signatures,Certificates,Providers,Applications,Webhooks,Audit}`, `Application/{Actions,DTOs,Contracts}`, `Infrastructure/{Engine,Providers,Storage,Cryptography}`, `Http/{Controllers,Requests,Resources,Middleware}`. Controller fino, regras e transições em ações de domínio; Eloquent e transações onde adequados. Evitar duplicação de modelos sem benefício comprovado. API externa com credenciais de integração server-side; nunca expor segredo de aplicação ao SDK browser. Usar outbox para webhooks, idempotência persistida e locks apenas como complemento a constraints/transações. Sem Flux Pro ou outros componentes comerciais obrigatórios.

### 25.2 Engine — Python

FastAPI/Pydantic para contratos, Uvicorn para ASGI, pyHanko para PDF/CMS, pyhanko-certvalidator para cadeia e revogação, cryptography e asn1crypto para operações e estruturas existentes. aiohttp (versão fixada; a mesma biblioteca já usada pelo pyhanko-certvalidator) para chamadas externas permitidas, exclusivamente por meio do cliente restrito do Engine (busca de revogação da E5c, desativada por padrão, com proteção contra SSRF e DNS rebinding; decisão D1 de 30/11/2026); uv e uv.lock para resolução; Ruff, Pyright, Pytest e Hypothesis para qualidade. Dependências devem ser auditadas e fixadas. Engine não contém RBAC de usuários nem OAuth Bird ID.

Organização: `src/signport_engine/{api,core,pdf,cms,cryptography,certificates,validation,timestamp,storage,policies/icp_brasil}`. API interna canônica (ADR-0014): `POST /v1/pdf/preparations`, `GET /v1/pdf/preparations/{id}`, `POST /v1/pdf/preparations/{id}/complete`, `DELETE /v1/pdf/preparations/{id}`, `POST /v1/pdf/validations`, `GET /v1/pdf/validations/{id}`, `POST /v1/certificates/inspect`, `POST /v1/certificates/validate`, `GET /v1/policies`, `GET /v1/capabilities`, `GET /health/live`, `GET /health/ready`. O OpenAPI em `packages/protocol/openapi/engine.v1.yaml` é a fonte canônica; não há aliases legados. Persistir estado recuperável, sem pickle. Separar jobs CPU-bound e I/O; limitar páginas, bytes, tempo, concorrência e consultas externas. Não permitir URLs arbitrárias de documentos ou revogação sem controles de SSRF. Verificar digest dos atributos CMS, não assinar simplesmente SHA-256 do PDF completo. PoC deve testar assinatura externa, validação e política ICP-Brasil; Java DSS é fallback caso pyHanko não satisfaça os critérios. Bouncy Castle e Rust não são primeira escolha para montar todo o motor.

### 25.3 Desktop — Windows

.NET 10 LTS e C# 14; `System.Security.Cryptography`, `X509Certificate2`, CurrentUser/My, CNG/CAPI como caminho primário, PKCS11Interop como fallback com módulos aprovados. `System.Text.Json`, `Microsoft.Extensions.Logging` (stderr/arquivo sanitizado), xUnit. Host console sob demanda; WPF mínimo para confirmação confiável, sem Electron, serviço residente ou porta local. Consentimento deve mostrar instância, finalidade, documento e certificado; não prometer prévia completa se não houver vínculo verificável com o documento preparado. WiX Toolset/MSI é a ferramenta escolhida para o instalador, condicionada à validação dos termos da versão utilizada (Inno Setup apenas contingencial); registrar manifestos Chrome e Edge e seus IDs, suportar desinstalação. Driver instalado a partir de fonte oficial, nunca redistribuído sem direito. Publicação self-contained versus framework-dependent decidida por tamanho, patching e termos. Testar x64 e fallback x86 isolado. Futuro: Avalonia e adaptadores macOS/Linux. Rust/Go/Java foram considerados; .NET reduz esforço Windows, não garante compatibilidade de todos os tokens.

### 25.4 Extension — WXT

TypeScript, WXT, Manifest V3, React para popup/options, Tailwind opcional, Zod, pnpm lockfile, Vitest e Playwright. `entrypoints/{background.ts,popup,options}`, `lib/{native-messaging,authorization,origin-validator,protocol}`, `tests`. O Chrome/Edge deve iniciar o host sob demanda. Testar suspensão do service worker, reconexão, cancelamento e resultados tardios; não repetir assinatura automaticamente. Plasmo ou Vite manual são alternativas, não dependências. Segurança multi-instância conforme seção 27.

### 25.5 SDKs e protocolo

SDK JS independente de framework, TypeScript + Fetch + Zod, tsup ou build equivalente a validar, Vitest; separar cliente API e bridge browser (`@signport/sdk`, `@signport/browser`, nomes provisórios). Credenciais privilegiadas exclusivamente no servidor. SDK PHP Composer, PHP 8.3+, PSR-18, PSR-17, PHPUnit, discovery de implementações PSR quando necessário. Sem dependência obrigatória de Laravel. Protocol: OpenAPI 3.1, JSON Schema 2020-12, Spectral/Redocly, OpenAPI Generator avaliado por linguagem; AsyncAPI somente se eventos justificarem. `packages/protocol/{openapi,schemas,examples,generated}`. Especificação canônica em Git; geração determinística, revisão de licença dos templates e testes de compatibilidade PHP/Python/TS/C#. Versionar envelopes e erros; campos desconhecidos conforme política explícita; breaking changes exigem nova versão e período de migração.

### 25.6 Persistência e infraestrutura

PostgreSQL 18 como alvo (17 alternativa suportada após testes); UUIDv7 gerado na aplicação quando versão do banco não oferecer função nativa, JSONB, constraints, locks de linha, migrações e backup. RLS como defesa adicional após testes de contexto em workers/pool; não substitui autorização tenant. Valkey BSD-3-Clause como padrão de cache/filas/sessões/locks; Redis opcional sujeito a licenciamento. PostgreSQL permanece fonte de verdade de transações. Filesystem privado com volume compartilhado de acesso mínimo no Compose inicial, nomes imutáveis e hashes; S3 opcional, MinIO/Garage/SeaweedFS não obrigatórios. Se usar objetos remotos, credenciais temporárias e escopo por objeto, sem confiar em URLs fornecidas pelo usuário. Caddy padrão, Nginx exemplo alternativo, Docker Engine/Moby + Compose, GHCR, Restic ou solução de backup equivalente; testar restauração. Engine privado, healthchecks, limites e usuários não-root quando possível. OpenTelemetry Collector, Prometheus, Grafana, Loki e Tempo como perfil opcional; nenhuma telemetria externa obrigatória. Não exigir Kubernetes, Kafka, RabbitMQ, Elasticsearch, MongoDB, GraphQL, Next.js, microfrontends ou service mesh antes de necessidade demonstrada.

### 25.7 Qualidade, segurança e docs

GitHub Actions: Pest/PHPUnit/Larastan, Pytest/Hypothesis/Pyright, xUnit, Vitest/Playwright, testes de contrato, Compose/Testcontainers, OpenSSL e SoftHSM2 para laboratório (não substituem hardware real). CodeQL/Semgrep, Gitleaks, Trivy, Dependabot/Renovate, CycloneDX SBOM, Cosign e REUSE/SPDX. OWASP ZAP em ambiente autorizado, com fixtures sintéticas. Separar certificados de teste e produção. VitePress + Markdown + Mermaid, Scalar ou Redoc para API, GitHub Pages como opção; documentação PT-BR/EN. Changesets para pacotes JS e Conventional Commits, releases coordenados pela matriz de compatibilidade. Revisar licenças de ferramentas e assets, inclusive binários redistribuídos. Referências: https://docs.pyhanko.eu/ ; https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/ ; https://laravel.com/docs ; https://wxt.dev/ ; https://valkey.io/ ; https://learn.microsoft.com/dotnet/ ; https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging ; https://reuse.software/ .

## 26. ADRs — decisões arquiteturais v2.2

ADR-0001 tem origem na seção 22 e registro final em `docs/architecture/ADR-0001-license.md`; ADR-0012 na seção 29; ADRs 0013 e 0014 na seção 30 e em `docs/architecture/`; ADR-0015 (registro de políticas ICP-Brasil) em `docs/architecture/`. Os ADRs seguintes são decisões de projeto aprovadas como baseline, com gates técnicos ainda abertos. Alterações exigem novo ADR, não edição silenciosa da decisão histórica.

| ADR | Contexto e decisão | Alternativas / consequência | Gate |
|---|---|---|---|
| 0002 | Hub Laravel + Inertia, monólito modular | NestJS, ASP.NET, Django; menor esforço inicial, disciplina de módulos necessária | API, tenant e filas em CI |
| 0003 | Engine Python/pyHanko isolado | Java DSS fallback; risco principal é política ICP-Brasil, não linguagem | PAdES externo com A3 real e VALIDAR |
| 0004 | Host .NET Windows + CNG/CAPI; PKCS#11 fallback | Rust, Go, Java; suporte inicial limitado ao Windows | Matriz de tokens e instalador |
| 0005 | WXT/MV3 + Native Messaging | Agente residente/localhost rejeitados; dois componentes a instalar | Chrome/Edge, desconexão e consentimento |
| 0006 | Extensão pública com onboarding multi-instância | Build fixo apenas fallback; exige confiança e revogação | Seção 27 e revisão das lojas |
| 0007 | OpenAPI/JSON Schema como fonte canônica | DTOs manuais sem contrato único rejeitados; manutenção de geração | Testes de contrato cross-language |
| 0008 | PostgreSQL + Valkey | Redis opcional; compatibilidade Horizon deve ser demonstrada | Jobs, retries, locks e sessões |
| 0009 | Filesystem privado default, S3 opcional | MinIO obrigatório rejeitado; volume local limita escala horizontal | Integridade, backup, acesso e restore |
| 0010 | Compose + Caddy, observabilidade opcional | Kubernetes prematuro; instalação simples e independente | Instalação limpa, TLS, upgrade e rollback |
| 0011 | SDKs leves Apache e adaptadores cloud no Hub AGPL | Acoplar SDK a framework ou Engine a OAuth rejeitado | Aplicação proprietária de exemplo via REST; Bird ID condicionado a termos |
| 0013 | Authorization Foundation (P1.5) no Hub e ROADMAP.md canônico | Microsserviço de autorização ou stub rejeitados (seção 30) | Concorrência e replay em CI |
| 0014 | API interna canônica do Engine | Rotas `/v1/preparations` e `/v1/pdf/prepare` descartadas sem alias (seção 30) | OpenAPI validado em CI |

## 27. Extensão multi-instância — modelo de confiança e requisitos

### 27.1 Onboarding e revogação

1. Usuário abre popup/options da extensão, informa origem HTTPS exata e confirma associação com instalação conhecida. Normalizar esquema/host/porta; bloquear credenciais na URL, redirecionamentos inesperados e curingas. Localhost apenas no build dev, com separação de confiança.
2. Em gesto explícito, extensão solicita permissão somente para origem escolhida (`chrome.permissions.request`); registra content script restrito à origem e frame principal. Negativa não habilita funcionalidade. Não usar permissão global concedida automaticamente.
3. Host nativo estabelece confiança na instalação por chave pública provisionada pelo operador ou fingerprint confirmado por canal independente. TLS sozinho autentica domínio, não autoriza assinatura; nunca aceitar chave fornecida apenas por página ou JWS não confiável. Persistir origem, instance_id, kid, chave e estado de revogação em armazenamento local protegido por ACL; considerar DPAPI para segredos, embora chaves públicas não sejam secretas.
4. Rotação exige cadeia de confiança validada ou novo consentimento explícito; revogação remove permissão, script registrado e confiança nativa, encerra operações pendentes e exige novo onboarding. A remoção da confiança nativa pelo navegador usa `removeTrust` do protocolo 2 (§8.4), com confirmação nativa; o efeito sobre operações pendentes é o P3-D2b ([ADR-0019](docs/architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md)): a remoção confirmada antes da decisão de liberar impede a liberação do resultado, e não revoga resultado já entregue nem cobre rollback malicioso do mesmo usuário. Não depender de servidor central do SignPort.

### 27.2 Ponte e autorização

Página e content script comunicam por envelope versionado com correlation ID (envelope de ponte versão 1, §8.3; a página não executa operações de confiança); `window.postMessage` apenas com targetOrigin exato e verificação de source/origin. A ponte não é fronteira criptográfica: XSS na página autorizada pode emitir mensagens. Service worker valida origem real obtida do navegador, tab/frame, schema e tamanho; host valida JWS independentemente e recusa comandos genéricos. Native manifest permite somente IDs oficiais ou builds privados autorizados. Identidade de origem recebida do browser não é prova suficiente isoladamente.

JWS deve vincular `iss/instance_id`, `aud`, `kid`, `jti`, `iat`, `exp`, `tenant_id`, `user_id`, `transaction_id`, `attempt_id`, origin, fingerprint SHA-256 do certificado, identificador/versão/hash do documento, digest a assinar, algoritmo e finalidade. Para lote, vincular lista ordenada de documentos/digests e limites; rejeitar itens fora dela. Algoritmos permitidos configurados no host, não derivados cegamente do cabeçalho. Consumo atômico no Hub via HTTPS autenticado por capacidade de uso único, antes da operação criptográfica após consentimento local; expiração, replay, cancelamento e falhas devem exigir nova tentativa. Se resposta de consumo for perdida, reconciliar estado; nunca repetir automaticamente. O host verifica assinatura e correspondência dos campos ao comando, apresenta consentimento nativo e só então acessa chave. O Hub/Engine verifica assinatura bruta e transação antes da finalização. Não enviar PDF pelo canal Native Messaging; se houver prévia nativa, obter apenas URL autorizada e verificar integridade vinculada à versão. Não confiar em texto visual vindo da página como única evidência do documento.

**Origem em `signHash` (revisão CA-1).** São três identidades distintas: a **identidade da extensão** (`chrome-extension://<id>/`), entregue pelo navegador como argumento de inicialização do host; a **origem web da página**, campo `origin` de `signHash`, que o service worker obtém das informações de remetente do navegador e nunca de dado fornecido pela página; e a **origem assinada**, claim `origin` do JWS. O host compara a origem web com a origem assinada e recusa divergência com `ORIGIN_DENIED`. O host **não autentica** a origem web: ela é uma afirmação da extensão, e uma extensão comprometida pode informar qualquer valor; a autorização assinada e o consentimento nativo continuam obrigatórios.

### 27.3 Requisitos e testes adicionais

| ID | Aceite obrigatório |
|---|---|
| EXT-05 | Duas instalações em origens distintas funcionam com a mesma extensão oficial, sem serviço central. |
| EXT-06 | Origem não aprovada, iframe, domínio semelhante, redirecionamento e permissão revogada são rejeitados. |
| DESK-08 | Chave desconhecida, JWS adulterado, algoritmo indevido, digest/certificado divergente, nonce repetido ou expirado são rejeitados antes de acessar token. |
| DESK-09 | Consentimento nativo identifica instalação e operação; cancelamento não gera assinatura; sem cache de PIN pelo SignPort. |
| HUB-13 | Consumo concorrente do mesmo jti permite no máximo uma tentativa autorizada; recuperação não libera resultado de tentativa cancelada. |
| SEC-01 | XSS simulado na origem aprovada não produz assinatura silenciosa; host exige autorização válida e consentimento. |
| EXT-07 | Suspensão do service worker, atualização, host ausente e revogação durante operação têm comportamento previsível. |
| REL-01 | Loja de extensões aceita permissões declaradas e documentação explica por que são necessárias; fallback privado não é considerado release público completo. |

## 28. Plano de execução e gates de fechamento

A numeração segue ROADMAP.md (P0–P9, incluindo P1.5).

| Ordem | Entrega | Evidência mínima |
|---|---|---|
| 1 | Protocol v1 | Schemas, fixtures, erros e contratos validados |
| 2 | Engine PoC | PDF externo com certificado de laboratório, verificação independente e relatório de política |
| 2.5 | Authorization Foundation (P1.5) | Hub mínimo: JWS, JWKS, consumo atômico, revogação, auditoria; testes de concorrência e replay |
| 3 | Desktop | Certificado A3 real, consentimento, assinatura de digest CMS e PDF aceito no VALIDAR; testar A1 também |
| 4 | Extension | Native Messaging e fluxo multi-instância em Chrome/Edge |
| 5 | SDK JS | Integração browser demonstrável sem segredos privilegiados |
| 6 | Hub | Expansão da P1.5: tenancy, API, documentos, fila e auditoria; testes de recuperação |
| 7 | Bird ID | OAuth e RAW em homologação, condições contratuais confirmadas |
| 8 | SDK PHP | Cliente PSR e exemplo externo |
| 9 | Infra | Compose em máquina limpa, backups/restauração, upgrade, SBOM |
| 10 | Docs e beta | Instalação, release verificável, matriz de suporte e política de vulnerabilidades |

### Checklist final v2.2

- [ ] Fixar versões e lockfiles de cada linguagem; executar matriz de CI e revisão de licenças transitivas (seção 23).
- [ ] Provar PAdES ICP-Brasil com pyHanko e A3 real; conferir política RB, RT quando exigida, múltiplas assinaturas e revogação. Se falhar, avaliar Java DSS antes de consolidar Engine.
- [ ] Validar Horizon/PhpRedis/Valkey, sem presumir certificação oficial; testar locks, retries, sessões, failover e idempotência.
- [ ] Validar storage local/volume privado, S3 opcional, concorrência, retenção, backup e restauração.
- [ ] Definir mecanismo de bootstrap confiável da chave de instância, testar onboarding, rotação, revogação e XSS; confirmar políticas Chrome/Edge.
- [ ] Testar CNG/CAPI e PKCS#11 com tokens reais, middleware x64/x86, PIN, cancelamento e remoção; validar termos da versão do WiX Toolset e distribuição do runtime.
- [ ] Confirmar termos Bird ID, BYOC, créditos, uso multi-tenant, autorização de publicação e homologação (seção 24); não bloquear core local por pendência cloud.
- [ ] Definir titularidade, arquivos de licença por componente, direitos de redistribuição, Corresponding Source e notices; revisão jurídica quando necessária.
- [ ] Revisar threat model, LGPD, confiança ICP-Brasil, segurança de artefatos e ausência de telemetria obrigatória.
- [ ] Publicar somente capacidades comprovadas; não declarar homologação institucional ou compatibilidade universal sem evidências.

**Estado (09/12/2026):** especificação arquitetural v2.3.2. P0 e P1 implementadas: contratos com testes de contrato em CI e Engine com suíte de runtime, verificação independente OpenSSL e amostra de interoperabilidade no VALIDAR (E8, não homologação); evidência em ROADMAP.md. Nenhum teste de hardware A3, auditoria jurídica ou homologação institucional foi executado; os itens do checklist acima seguem abertos salvo evidência registrada. O objetivo continua sendo uma plataforma aberta, sem tarifa de assinatura imposta pelo SignPort, com serviços externos opcionais sujeitos aos respectivos custos e contratos.


## 29. ADR-0012 — Identidade SignPort e governança inicial

**Estado:** decisão de projeto aprovada; disponibilidade de marca e titularidade pendentes.

- Marca oficial: SignPort; identificadores técnicos: `signport`, namespace .NET `SignPort`. O nome remete a uma porta de entrada e à arquitetura Ports & Adapters. Slogan: “One port. Any certificate.” (aspiração, não garantia de compatibilidade universal).
- Repositório inicial: GitHub pessoal de Lucas Azevedo, `signport`, branch `main`. Não presumir username nem URL existente. Organização própria somente quando houver necessidade de governança ou operação; preservar histórico e atualizar referências durante transferência.
- Founder-led: Lucas Azevedo como fundador e mantenedor inicial; revisão humana de ADRs, segurança, releases e licenças. Titularidade jurídica não decorre da hospedagem.
- Identificadores propostos: `@signport/sdk`, `@signport/browser`, `signport/sdk-php`, `signport-engine`, `SignPort.NativeHost`, `org.signport.nativehost` (validar colisões antes de fixar); imagens GHCR sob o owner efetivo. Nenhum namespace está reservado por esta especificação.
- Publicação inicial privada até o gate documental de direitos/licenças/marca; publicação pública pré-alpha permitida após esse gate, sem depender da homologação de produção. Gate de release funcional continua separado.
- Preservar licenciamento híbrido, stack, contratos e requisitos criptográficos da v2.2. Não introduzir mudança de arquitetura implícita pela marca.
- README EN/PT-BR deve distinguir objetivos de recursos implementados; não anunciar suporte ICP-Brasil homologado, disponibilidade Bird ID, ou instalação funcional antes da evidência.

## 30. ADR-0013 e ADR-0014 — sequenciamento e contratos do Engine

Registros completos em `docs/architecture/ADR-0013-authorization-foundation-and-sequencing.md` e `docs/architecture/ADR-0014-canonical-engine-api-contracts.md`.

**ADR-0013 — Authorization Foundation and implementation sequencing.** Estado: aprovado em 27/11/2026. ROADMAP.md é a referência canônica da ordem de implementação. Nova fase P1.5 entre P1 e P2, dentro de `apps/hub` (sem novo microsserviço): bootstrap Laravel, identidade da instalação, emissão e validação JWS, publicação JWKS, persistência das autorizações, consumo online atômico de uso único, expiração, revogação, vinculação a preparação, digest, algoritmo, certificado, usuário, tenant e tentativa, auditoria mínima e testes de concorrência e replay. Endpoints: `GET /.well-known/jwks.json`, `GET /api/v1/instance`, `POST /api/v1/local/authorizations`, `POST /api/v1/local/authorizations/consume`, `POST /api/v1/local/authorizations/{id}/revoke`. Emissão exige sessão autenticada e contexto autorizado; consumo ocorre após consentimento local e antes da operação criptográfica. A P5 expande o mesmo Hub. A release v0.2.0 inclui a P1.5. Nenhum stub retorna sucesso falso.

**ADR-0014 — Canonical Engine API contracts.** Estado: aprovado em 27/11/2026. A API interna do Engine é a listada na seção 25.2, especificada em `packages/protocol/openapi/engine.v1.yaml`, fonte canônica. As rotas propostas nas versões 2.2/2.3 (`/v1/preparations`, `/v1/pdf/prepare`, `/v1/pdf/complete`, `/v1/pdf/validate`, `/health`, `/ready`) são descartadas sem aliases, pois nenhuma API foi publicada. Campos de digest são nomeados por finalidade (`document_sha256`, `byte_range_digest_b64`, `signed_attributes_digest_b64`).
