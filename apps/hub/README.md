# apps/hub

Hub da fase P1.5 (ADR-0013). Estado: bootstrap (A1), núcleo criptográfico (A3a), identidade da instalação com keyring (A2a) persistência de domínio (A2b) e o cliente do Engine (A4a) e despacho durável de `StartAttempt` (A4b), aceitos após o CI pós-merge da PR #55 do plano `docs/plans/P1.5-authorization-foundation.md`. Sem autenticação: `GET /.well-known/jwks.json` e `GET /api/v1/instance`; as demais rotas (App, Console, API pública e assinaturas) estão descritas nas seções próprias. Os endpoints de autorização (emissão, consumo e revogação) estão descritos nas seções A5 e A6a; produção continua proibida. Licença: `AGPL-3.0-or-later`. Consulte AGENTS.md e SPEC.md na raiz.

## Runtime
Tudo roda na imagem derivada revisada (`docker/Dockerfile`: PHP 8.4.29, OpenSSL 3.5.10, `linux/amd64`, por digest de plataforma), com PostgreSQL 18.7. O PHP do host não é usado. A aceitação das imagens base (sem assinatura do publisher) vale somente para desenvolvimento e CI pré-alpha (M-A06).

```sh
docker build --platform linux/amd64 -t signport-hub-runtime:a1 apps/hub/docker
bash tools/ci/verify-composer.sh "$HOME/.cache/signport-composer"   # autentica o Composer 2.11.4 antes de usar
```
Dentro da imagem, em `apps/hub`: `COMPOSER_PHAR=<phar autenticado> sh tools/install-dependencies.sh` (instalação em estágios; sem `vendor/` prévio; com `--reuse-verified-vendor`, uma árvore já instalada é conferida com os dois manifestos e o `composer.lock` e usada sem reinstalar nem alterar), depois `php artisan package:discover`, `vendor/bin/pint --test`, `vendor/bin/phpstan analyse`, `vendor/bin/pest` (precisa de um PostgreSQL descartável: `DB_*` e `SIGNPORT_TEST_PG_EPHEMERAL=1`), `php tools/smoke.php`, `php tools/mutate.php`. O job reutilizável `hub` em `.github/workflows/scaffold.yml` é a sequência de referência. O [fluxo de validação por marco](../../docs/agent-workflow.md#development-efficiency-and-ci-validation) define quando usar cada nível e como selecionar testes e mutações.

Os testes entre linguagens (`tests/CrossLanguage`) exigem o Node 22.19.0 (`SIGNPORT_NODE`) e `pnpm install --frozen-lockfile` em `packages/protocol`; sem eles a suíte falha (não pula). `SIGNPORT_DIFF_SCALE=<n>` amplia os corpora (usar `php -d memory_limit=4G`). Com 10 (perfil de aceite) roda também o corpus JCS registrado (`JcsAcceptanceCorpusTest`) e o cenário de lease com os valores padrão do Engine.

## Desenvolvimento nativo no macOS (MVP-1)
Sem Docker, com Valet, PostgreSQL 18 isolado e Mailpit: [docs/development-macos.md](../../docs/development-macos.md). Início diário: `tools/dev/dev.sh up`. As superfícies web (App e Console, React + Inertia) vivem em `resources/js`; Aplicações e credenciais de sandbox (MVP-3) vivem em `app/Domain/Applications` (migrations 000020–000029): segredo só em SHA-256 e exibido uma vez por JSON, nunca em props Inertia; no máximo 2 credenciais usáveis; principal próprio de aplicação, que nunca alcança consentimento, tentativa, autorização local, Engine ou chaves. A API pública (`/api/v1`, só bearer) tem host próprio (`SIGNPORT_API_ORIGIN`) e limites por credencial e por tenant em `config/signport.php`. **Limites em produção:** o `CACHE_STORE` precisa ser compartilhado entre todos os processos e hosts e ter incremento atômico (`database` ou Redis/Valkey); o store `file`, padrão do desenvolvimento, é por host e não é atômico, então ali o limite é aproximado. Valkey não é exigido em desenvolvimento. O throttle é freio contra abuso, não barreira de autorização: toda recusa de acesso é decidida no banco, sob locks. Contrato: `packages/protocol/openapi/hub-public.v1.yaml`; comandos de frontend: `pnpm run typecheck|lint|test|build|check:artifacts`.

## Instalação e chaves (A2a)
Configuração em `.env.example`. `SIGNPORT_AUTHZ_KEYRING_DIR` e `SIGNPORT_RECOVERY_STATE_DIR` são caminhos absolutos, separados, fora do repositório e **fora dos backups do banco**, do usuário do Hub (`0700`/`0600`, sem links; os diretórios acima deles também não devem ser links que mudem de destino com o Hub em execução). Fora de loopback, `DB_SSLMODE=verify-full` é obrigatório.

| Comando | Efeito |
|---|---|
| `signport:installation:init` | cria identidade, keyring e journal uma única vez; repetível se interrompido |
| `signport:installation:show` | só leitura: `instance_id`, issuer, nome e, para exatamente as chaves do JWKS, `kid`, estado e thumbprint RFC 7638 (base64url), para conferência fora de banda no host nativo |
| `signport:readiness` | verificações de partida (§14.2) |
| `signport:keys:generate [--resume=<kid>]` | chave `pending`; `--resume` registra o arquivo de uma geração interrompida |
| `signport:keys:activate <kid>` / `rotate <kid>` | primeira chave ativa / troca, com `verify_only` por 360 s |
| `signport:keys:revoke <kid>` / `quarantine <kid>` | irreversíveis: pedem confirmação ou `--force` |
| `signport:keys:retire`, `reconcile`, `cleanup` | fim da janela, conciliação e limpeza, sempre no sentido de menos confiança |

Comandos que aumentam confiança exigem modo operacional utilizável; os que reduzem funcionam sempre. Depois de qualquer falha no meio de um comando, `signport:keys:reconcile`. Nada regenera chave perdida, reutiliza `kid` ou restabelece identidade automaticamente: perder o banco, o keyring ou o `.lock` exige recuperação (A6b), e `init` recusa arquivos de instalação anterior.

`generate --resume` aceita um arquivo sem entrada no manifesto, estado de uma geração morta logo após gravar o PEM (§14.3) ou de um órfão depois que `reconcile` reconstruiu o manifesto a partir do banco: quem executa o comando atesta a origem do arquivo, e a chave entra só como `pending`. `signport:readiness` acusa `generation` atrás do banco; nenhuma decisão é recusada só por isso, porque o mesmo estado segue uma rotação interrompida (a detecção não repara nada). `.lock` (F0) e `.turnstile` (dá passagem a um comando que espera, para que o tráfego público não adie uma revogação) são criados uma vez e nunca substituídos.

Quem decide sobre uma autorização (A5, A6a) trabalha dentro de `SigningKeyring::decide()`, que segura F0 compartilhado, **e só retorna dele depois de conhecido o resultado do banco** (§12.3). Um worker morto libera F0; o keyring precisa estar em filesystem local com `flock` confiável (um único host).

Limites conhecidos: o checksum dos arquivos detecta corrupção, não adulteração por quem já escreve no diretório; remover o PEM não é apagamento seguro; os testes matam processos e backends, o que **não** prova durabilidade contra perda de energia.

## Reconciliação (A7b)
`php artisan signport:reconcile` executa uma passagem limitada do catálogo do §15.4; agende a cada minuto. Ela só reutiliza os caminhos do domínio (mesmos locks e compare-and-set), então passagens simultâneas e workers vivos não precisam de coordenação, e nenhuma decisão depende de ela ter rodado. Exige modo operacional utilizável e a instalação em `serving`. Em ordem:

1. materializa holds de gerações de integridade antigas e a expiração de autorizações;
2. retoma criações interrompidas ou incertas, **um envio por passagem**, com a mesma chave de idempotência e dentro do horizonte; reservas históricas (restore) nunca são enviadas;
3. expira tentativas vencidas e as que perderam a preparação antes do consumo; uma tentativa consumida (`signing`) vencida vai para `reconciliation_required` (`result_deadline`), pois pode existir assinatura bruta; uma autorização consumida nunca é alterada, reassinada ou reenviada;
4. envia os `DELETE` pendentes (tentativa cancelada ou encerrada, resultado tardio), um envio por passagem; recusa ou conflito do Engine é definitivo;
5. observa toda preparação vinculada ainda viva (regressão, divergência e ausência viram incidentes);
6. remove o material de requisição de tentativas terminais 30 dias após o prazo da tentativa.

A saída traz contadores; `held` (tentativas em `reconciliation_required`) e `open_incidents` pedem decisão do operador, e `failed > 0` sai com código 1 (o log registra só etapa, id da tentativa e classe da exceção). `signport:reconcile --close=<attempt>` encerra como `failed` uma tentativa em `reconciliation_required`: o hold permanece, o `DELETE` no Engine é solicitado e nada volta a ser elegível. Incidentes continuam nos comandos `signport:engine:incident:*`.

Limites: `consume_outcome_unknown` é registrado (best-effort) pelo próprio consumo, não pelo reconciliador, que não tem evidência durável de um resultado nunca gravado (desvio do plano P1.5 §12.2/§15.4 aceito só para desenvolvimento e pre-alpha autorizada; obrigação aberta para produção, plano §32.2); `Retry-After` do Engine não atravessa passagens; cada etapa com Engine inicia chamadas por no máximo 20 s e adia o restante, mas uma chamada em curso vai até o seu próprio prazo: agende sem sobreposição (por exemplo, `flock -n`). Ainda não há rota nem comando que chame `StartAttempt` (P5).

## Domínio e auditoria (A2b)
Uma migration cria identidade e tenancy, documentos e versões, solicitações, tentativas, consentimentos, auditoria e **apenas os esquemas** de autorização, idempotência, despacho/observação do Engine e incidentes. As invariantes valem no banco (FKs compostas por tenant, unicidades, checks e triggers); a migration não é reversível. Não há rota HTTP, sessão, login, emissão, consumo, `StartAttempt` nem chamada ao Engine. As ações de domínio (`Documents`, `SigningWorkflow`, `Consents`) recebem um `Actor` já autenticado por quem as chamar, o que ainda não existe.

- Originais: `SIGNPORT_DOCUMENT_STORAGE_DIR`, absoluto e fora do repositório, `originals/<tenant>/<versão>.pdf`, publicados com `link(2)` (nunca substituídos), `0640` para o grupo do Engine, relidos com verificação de SHA-256. Uma falha entre o arquivo e a linha deixa um arquivo sem uso.
- Consentimento: o manifesto é montado só a partir de linhas persistidas, validado pelo schema, canonicalizado (RFC 8785), cifrado com `APP_KEY` (rotação por `APP_PREVIOUS_KEYS`) e auditado apenas pelo hash. Retirá-lo cancela a tentativa e revoga a autorização emitida na mesma transação.
- Limpeza: `signport_cleanup_manifest(attempt)` e `signport_cleanup_request_material(attempt)` só agem em tentativa terminal; `signport:reconcile` agenda a limpeza do material de requisição (30 dias), a do manifesto continua pendente.
- Chaves: `keys:retire` ignora chave com autorização `issued` (e o banco recusa); `keys:revoke` e `keys:reconcile` revogam essas autorizações em lotes repetíveis. `audit_events` substituiu as linhas de log `key.*` e `installation.provisioned`, na mesma transação da mudança.

### Retenção de auditoria
`audit_events` é somente inserção. Só o papel `signport_audit_retention` remove linhas, e só com mais de 90 dias (piso no banco). O operador cria o papel, preferencialmente antes das migrations:

```sql
CREATE ROLE signport_audit_retention LOGIN PASSWORD '<segredo>';
-- Só se as migrations já tiverem rodado:
GRANT USAGE ON SCHEMA public TO signport_audit_retention;
GRANT SELECT, INSERT, DELETE ON audit_events TO signport_audit_retention;
```
Depois, `DB_AUDIT_RETENTION_USERNAME`/`_PASSWORD` e `php artisan signport:audit:prune [--days=90]`; cada execução é auditada. Isso não protege contra o dono do banco ou um superusuário, que podem desabilitar triggers; hoje o usuário de runtime do Hub **é** o dono (é quem roda as migrations), então o `REVOKE` não é uma fronteira: separar os dois papéis fica pendente com D-A14. Não há encadeamento de hashes. O prazo de retenção (D-A14) segue pendente.

### Aceite condicional do A2b e gates adiados
Decisões do mantenedor ao aceitar o A2b (PR #54). **Aceite condicional, só para desenvolvimento e pré-alpha; não é aceite de produção, que segue proibida.**

- **Sequenciamento autorizado:** a página HTTP de consentimento, a autenticação e a sessão ficam para A5. O A2b entrega a base de domínio (`Documents::forAttempt`, `Consents`). **AC-39 e os requisitos do §18.1 não estão satisfeitos ponta a ponta** (o plano descreve a "consent view" na linha A2b, mas não a liga a um gate HTTP). Gate futuro, em A5: consentimento autenticado, PDF exato (SHA-256 relido, escopo de tenant, `Content-Disposition` controlado, `no-store`), vínculo ao manifesto e à identidade, segurança de sessão e fronteira de requisição.
- **D-A05 (modelo de contexto):** aceito o modelo interno de tenant, usuário e membership. Todo ponto de entrada HTTP deve derivar o ator de uma identidade autenticada e de uma membership validada no servidor; identificador de usuário ou tenant vindo do cliente nunca é prova.
- **F6 (permissões):** hoje qualquer membro ativo cria versões e solicitações, e essas ações não são auditadas. Limitação interna de desenvolvimento/pré-alpha, **não** a política final. Gate: antes de expor essas ações a usuários, definir e impor a política de papel ou capacidade e adicionar os eventos de auditoria; sem RBAC especulativo.
- **F7 e D-A14 (papéis de banco):** o papel de runtime do Hub é o dono do esquema; aceito só em desenvolvimento/pré-alpha. `REVOKE` e triggers **não** protegem contra o dono nem contra superusuário. Gate antes de autorizar produção: separar dono do esquema, migrations, runtime da aplicação e retenção de auditoria, de modo que o runtime não consiga desabilitar nem contornar as proteções de integridade e auditoria. A política de retenção de produção depende de requisitos operacionais e legais; o mínimo de 90 dias vale só para desenvolvimento/pré-alpha.
- **`document_type_labels`:** esclarecimento de esquema aprovado: complemento relacional por tenant exigido por `documents.type_label_id` e pelo §18.2.1 (não listado na tabela do §8.3).
- **Riscos residuais aceitos nos limites atuais:** original órfão após falha entre arquivo e linha, ausência de RLS (arquitetura aprovada) e a limitação dos testes de perda de energia. D-A15 segue pendente.
- Seguem valendo os adiamentos de A1, A2a e A3a descritos acima e nas notas abaixo.

## Documentos (MVP-2, parte A)
Entrada, armazenamento e leitura de documentos do App. Marco de desenvolvimento (ADR-0020), não aceite de fase. Dono: `app/Domain/Documents`, `OriginalStorage`, os limites de corpo e as migrations `000010`–`000019`.

### Serviço de ingestão (contrato para o MVP-3)
Classes em `App\Domain\Documents`, sem dependência de `Request`, sessão, Inertia ou usuário logado. Quem chama já autenticou o escritor e entrega **ou** um `Actor(tenantId, userId)` (pessoa no App) **ou** uma `ApplicationIdentity(tenantId, applicationId, credentialId)` (aplicação da API pública, pela credencial que a autenticou). Os dois são tipos distintos e fechados: uma aplicação não é um `Actor`, não tem `userId` e nunca é gravada como usuário. O serviço ainda confere, sob os locks da decisão: pessoa = administrador ativo do tenant para escrever, membro ativo para ler; aplicação = somente o que `ApplicationDocumentPolicy` permitir (negar por padrão). **Não chame o serviço com o `Actor` do titular de uma aplicação**: a aplicação não herda direitos do titular e a auditoria precisa distinguir as duas origens.

| Operação | Assinatura | Resultado |
|---|---|---|
| criar documento + versão 1 | `DocumentIntake::createDocument(Actor\|ApplicationIdentity, resource $stream, string $fileName, ?int $declaredBytes = null, ?string $typeLabelId = null): StoredVersion` | `documentId` e `ImmutableVersion` (`id`, `versionNumber`, `sha256`, `sizeBytes`) |
| nova versão | `DocumentIntake::addVersion(Actor\|ApplicationIdentity, string $documentId, resource $stream, ?int $declaredBytes = null): StoredVersion` | idem, número = maior + 1 (serializado pela linha do documento) |
| listar | `DocumentLibrary::list(Actor, bool $archived = false, ?string $search = null, ?string $cursor = null, int $limit = 20): DocumentPage` | itens por `id` decrescente; `nextCursor` nulo na última página; busca por parte do nome, sem diferenciar caixa |
| contar | `DocumentLibrary::counts(Actor): array{open, archived}` | contagem real |
| detalhe | `DocumentLibrary::find(Actor\|ApplicationIdentity, string $documentId): DocumentDetail` | documento, versões (mais nova primeiro) e solicitações registradas |
| bytes | `DocumentLibrary::content(Actor\|ApplicationIdentity, string $documentId, int $versionNumber, string $kind = 'download'): VersionContent` | bytes só depois de tamanho e SHA-256 conferirem; `kind` `download` ou `preview` |
| arquivar | `DocumentLibrary::archive(Actor, string $documentId): void` | uma vez; repetir não muda nada |

`Documents::addVersion(Actor, id, string $pdf)` continua existindo para bytes em memória e usa o mesmo caminho.

**Erros (todos sem conteúdo, nome ou caminho na mensagem).**
- `IntakeRefused` (`->problem`): `Empty`, `NotPdf` (cabeçalho `%PDF-` ausente no início), `TooLarge` (mais de `max_document_bytes`, 20 MiB), `Incomplete` (o fluxo falhou, parou antes do fim ou o tamanho declarado difere do recebido).
- `DomainRefused` (`->refusal`): `NotFound` (não existe **ou** é de outro tenant, inclusive identificador malformado), `Forbidden` (papel não administrador), `Conflict` (documento arquivado ou com solicitação aberta; cursor inválido).
- `StorageProblem`: o armazenamento não pode ser usado, ou o arquivo está ausente, alterado, truncado ou é um link. Nenhuma linha é gravada e nada é entregue.

**Garantias.** Memória limitada (blocos de 64 KiB); SHA-256 e tamanho calculados sobre os bytes lidos, nunca sobre o declarado; nada visível antes de o arquivo estar completo e durável (temporário privado, `fsync`, `link(2)`); as linhas e os eventos de auditoria entram em uma transação; falha antes do commit remove o arquivo, e resultado de commit incerto o mantém sem uso (nenhuma linha o referencia, logo nunca é servido). O serviço **não** afirma que o PDF é válido ou seguro: o Engine decide na preparação. O nome do arquivo é metadado privado (`FileName::clean`: sem diretório, controles, bidi, zero-width, UTF-8 NFC, no máximo 200 caracteres, termina em `.pdf`); não vai a log, auditoria, manifesto, autorização, caminho ou cabeçalho de resposta que não seja o do download do próprio dono.

### Identidade do escritor e política de aplicação (decisão do mantenedor, complementa o ADR-0020)
Uma aplicação autenticada por credencial tem identidade própria e age como aplicação. Ela nunca se passa pelo usuário titular, administrador ou criador, e não herda as permissões dele. A auditoria distingue as origens: `actor_type = user` (pessoa, `actor_id` = usuário) e `actor_type = application` (`actor_id` = aplicação); o tipo vem só do tipo do chamador (`DocumentAccess`), nunca de uma requisição.

- **Ponto de verificação:** `ApplicationDocumentPolicy::authorize(Connection, ApplicationIdentity, DocumentOperation, ?string $documentId)` roda dentro da transação de cada operação, depois do lock de decisão compartilhado, que sozinho não protege nenhuma linha da aplicação (`Create`, `AddVersion`, `Read`); `documentId` chega sempre em UUID minúsculo canônico (qualquer outra forma é `NotFound` antes da política); `created(...)` roda na mesma transação logo depois da linha do documento. O container usa `ApplicationDocumentAccess` (MVP-3): uma aplicação usa só os documentos que ela mesma criou (`application_documents`), com credencial ativa, escopo e proprietário conferidos sob lock na transação; documento de pessoa, de outra aplicação ou de outro tenant é `NotFound`. `DenyApplicationDocuments` continua disponível como recusa total. Chamada fora de transação é `LogicException`.
- **Contrato da política (MVP-3):** a política recebe a credencial e deve relê-la sob `FOR SHARE` (tenant, aplicação, credencial e vínculo, nessa ordem e antes da linha do documento): tenant ativo e apto à API; aplicação existente, do tenant e ativa; credencial da aplicação, ativa, não expirada nem revogada na hora da decisão, com os **próprios** escopos gravados (`documents:write` para `Create`/`AddVersion`, `documents:read` para `Read`; uma credencial só de leitura de uma aplicação que também tem credencial de escrita não escreve); toda condição que a autenticação da API já trata como negação (titular, acesso de desenvolvedor); membership ou estado do titular podem negar, nunca conceder; e, para `AddVersion` e `Read`, que a aplicação pode usar aquele documento. Documento de outro tenant, inexistente ou não disponível à aplicação é sempre `DomainRefused::notFound()`, indistinguível. Recusar é lançar; retornar significa permitir.
- **Propriedade por aplicação:** o vínculo aplicação↔documento fica numa tabela aditiva do MVP-3 (migration `000020`+), por exemplo `application_documents(tenant_id, application_id, document_id, created_at)` com chave primária `(application_id, document_id)` e chaves estrangeiras compostas `(tenant_id, application_id) → applications(tenant_id, id)` e `(tenant_id, document_id) → documents(tenant_id, id)`, escrita por `created()` na mesma transação. A migration `000010` do MVP-2 não depende de tabela do MVP-3 e nenhuma coluna de aplicação foi acrescentada a `documents`. Um documento enviado por uma pessoa no App não fica disponível a nenhuma aplicação. A aplicação nunca recebe administração da biblioteca pessoal. As pessoas do tenant (App) veem na biblioteca todos os documentos do tenant, inclusive os criados por aplicações, e um administrador pode arquivá-los (o próximo envio da aplicação recebe `Conflict`); um teste fixa essa regra. Restringir isso, ou dar a um usuário designado a gestão dos documentos de uma aplicação, é decisão futura e exige o vínculo do MVP-3; não está implícita aqui.
- **Fora desta interface:** `list`, `counts` e `archive` continuam só para pessoa (App). Uma listagem da API precisa de consulta própria que una a tabela de vínculo; o MVP-2 não a oferece.
- **Testes obrigatórios no MVP-3, parte B (com a política concreta):** aplicação inativa, desativada, de outro tenant ou com credencial revogada recusa; credencial sem `documents:write`/`documents:read` recusa; aplicação A não lê nem altera documento da aplicação B do mesmo tenant (`NotFound`); documento enviado por pessoa no App não é visível a aplicação alguma; criação grava o vínculo na mesma transação (falha do vínculo desfaz documento, versão, auditoria e arquivo); a auditoria do upload e da leitura tem `actor_type = application` e o `actor_id` da aplicação, nunca o do titular (decidir no MVP-3 se o id da credencial entra nos detalhes de auditoria, o que exige entrada aditiva na lista de detalhes); credencial só de leitura de aplicação que tem outra credencial de escrita não escreve; revogar a credencial ou desativar a aplicação ou suspender o tenant entre a autenticação e a transação recusa e não deixa arquivo (teste com barreira); o vínculo é desfeito se um passo posterior da mesma operação falha; titular administrador não ganha acesso por ser titular; `ApplicationIdentity` nunca é construída a partir de dado da requisição além da credencial já autenticada; rota pública não aceita `actor_type`.
- **Evidência já existente aqui** (`tests/Integration/DocumentApplicationAccessTest.php`, com uma política de teste que imita o MVP-3): recusa sem política; mesmos bytes, versão e armazenamento que o caminho da pessoa; auditoria como aplicação; política dentro da transação; isolamento entre aplicações e entre tenants; reversão total quando o vínculo falha; identidade de aplicação com o id de um administrador continua sendo aplicação; caminho humano e `requireAdministrator` inalterados.

### HTTP do App (sessão e CSRF; a Parte B acrescenta as páginas)
- `POST /documentos` e `POST /documentos/{id}/versoes`: o corpo é o PDF (`Content-Type: application/pdf`), o nome vai em `X-Nome-Do-Arquivo` (percent-encoded), resposta JSON `201 {document_id, version, url}` ou `{code}` com `empty` 422, `not_pdf` 422, `unsupported_type` 415, `too_large` 413, `incomplete` 400, `archived` 409, `forbidden` 403, `not_found` 404, `rate_limited` 429 (`signport.uploads_per_minute_per_user`, 30) e `storage_unavailable` 503. `multipart` é recusado (422).
- `GET /documentos/{id}/versoes/{n}/arquivo` e `/visualizar`: `attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store, private`, `Cross-Origin-Resource-Policy: same-origin`, nome seguro (`<nome>-v<n>.pdf`, com `filename*`). Cada requisição é autorizada e o SHA-256 é relido; não existe URL pública do arquivo. Arquivo ausente ou alterado responde 503 e nada é entregue.

### Limites de corpo
`LimitRequestBody` mantém 64 KiB em toda rota, exceto nas duas rotas de envio (`App\Http\UploadRoutes`, reconhecidas por método e caminho porque o limite roda antes do roteamento; um teste liga a lista às rotas registradas). Nelas o limite é `max_document_bytes` e o corpo **não** é lido pelo middleware: o serviço o lê em blocos e conta o que chega, então `Content-Length` ausente, menor ou falso não muda o resultado. `post_max_size` fica em `128K` na imagem (mais `file_uploads=Off`), então o PHP continua recusando formulário ou multipart grande antes de qualquer código; o corpo bruto `application/pdf` não é lido nem armazenado pelo PHP em `$_POST`. `ValidatePostSizeExceptUploads` mantém a checagem do Laravel em toda rota e a dispensa só nas duas de envio (o serviço conta os bytes lidos). `tools/check-runtime.php` confere os dois valores. Um proxy reverso precisa limitar o corpo a 64 KiB globalmente e permitir 20 MiB só nessas duas rotas. Exemplo mínimo para nginx:

```nginx
client_max_body_size 64k;
location = /documentos { client_max_body_size 20m; include signport-php.conf; }
location ~ "^/documentos/[0-9a-f-]{36}/versoes$" { client_max_body_size 20m; include signport-php.conf; }
location ^~ /pdfjs-worker/ { include signport-php.conf; }   # ^~: nenhuma regra por extensão vence; a CSP vem do Hub
```

**Gate de infraestrutura antes de qualquer implantação** (nada disto existe neste repositório nem foi medido em um proxy de produção): aplicar os limites, encaminhar `/pdfjs-worker/` ao Hub sem substituir cabeçalhos e conferir `curl -sSI https://<app>/pdfjs-worker/<versão>.js | grep -i content-security-policy` (espera um único cabeçalho `default-src 'none'; script-src <origem>/build/pdfjs/<versão>/; connect-src <origem>/build/pdfjs/<versão>/`, `Content-Type: text/javascript` e `X-Content-Type-Options: nosniff`; um CDN ou cache precisa preservá-los e convém limitar a taxa dessa rota pública). `signport-php.conf` é o bloco da instalação que entrega a requisição ao `public/index.php`; ele não faz parte deste repositório.

Em desenvolvimento local o Valet usa `512M` (nginx `client_max_body_size 512M`); uma instalação com proxy reverso precisa permitir pelo menos 20 MiB nessas duas rotas e só nelas.

### Banco
`000010` acrescenta a `documents`: `file_name` (privado), `created_by_user_id`, `created_at`, `archived_at`. Nome, criador e hora nunca mudam; `archived_at` é definido uma vez (sem desarquivar nesta versão); `documents` não admite `DELETE` nem `TRUNCATE`; uma versão nova em documento arquivado é recusada pelo banco (`restrict_violation`); as regras de imutabilidade de `document_versions` e o rótulo controlado do manifesto de consentimento não mudaram. Não há exclusão física (MD-10).

### Limites conhecidos
Um arquivo órfão (queda entre o arquivo e a linha, ou commit incerto) fica sem uso e sem limpeza automática; temporários `.tmp` deixados por uma morte do processo também. Não há cota por tenant. Não há validação estrutural do PDF antes do Engine. Falta de espaço em disco é tratada como `StorageProblem` (a falha de `write`), mas não foi provocada em teste com disco cheio real.

## Documentos (MVP-2, parte B)
Páginas do App sobre o serviço da parte A: início com documentos recentes e contagens reais, `Documentos` (lista, busca por nome, ativos e arquivados, paginação por cursor, envio com progresso real, cancelamento e bloqueio de envio duplicado), detalhe (visualizador, informações, histórico de versões, solicitações registradas, nova versão, baixar, arquivar com confirmação) e o botão "Assinar", que está desativado e diz que a assinatura ainda não existe (nenhuma solicitação é criada).

- Rotas: `GET /documentos`, `GET /documentos/{id}` (`?versao=n`), `POST /documentos/{id}/arquivar` (mesmo grupo de middleware da parte A; fixadas por teste de arquitetura).
- Visualizador (`resources/js/documents/pdf-engine.ts`): `pdfjs-dist` 6.5.438, carregado só na página do documento; dados próprios em `/build/pdfjs/<versão>/` e worker entregue pela rota `/pdfjs-worker/<versão>.js`, com CSP própria na resposta (a CSP de um worker não vem da página); sem CDN; desenho em canvas, uma página por vez, sem camada de texto nem de anotações (um link do PDF nunca é um link), sem script de documento, sem XFA, sem WebAssembly, sem `eval`; limites de tamanho do arquivo e de pixels por canvas; documento e canvas liberados ao sair; falha ou PDF protegido por senha mostram o download autorizado. A CSP não mudou. O PDF nunca é alterado.
- Envio: `XMLHttpRequest` com o corpo bruto, cabeçalho `X-XSRF-TOKEN` e progresso real; resposta que não é JSON é tratada como sessão expirada.
- Desenvolvimento: `vite build --watch` (o `dev.sh up` usa) copia os arquivos do visualizador a cada build. Dependência nova pendente de aprovação: `DEPENDENCIES.md`.

## API pública: documentos e solicitações (MVP-3, parte B)

Contrato: `packages/protocol/openapi/hub-public.v1.yaml`; guia: `docs/api/public-api-getting-started.md`; demonstração com dados sintéticos: `tools/dev/demo-api.sh`.

- **Camadas:** `Domain/PublicApi` sobre os serviços de documentos do MVP-2 (armazenamento, hash e versões são deles). A política `ApplicationDocumentAccess` e os serviços de solicitação conferem tenant, proprietário, `developer_access`, aplicação, credencial e escopo sob `FOR SHARE`, na transação da operação (`ApplicationAccess`).
- **Solicitação:** nasce em `awaiting_signer`, sem signatário. O e-mail pretendido fica cifrado e comparável por HMAC (ambos derivados de `APP_KEY`: trocar a chave torna os antigos ilegíveis). O link existe só na resposta que o emite; o banco guarda o SHA-256. Expiração é lida do relógio sob o lock da linha. Estado público em um único lugar (`RequestStatus`); nada é informado como `signed`.
- **Idempotência:** o registro (tenant, aplicação, operação, chave, HMAC do conteúdo, resposta estável sem link nem e-mail) é gravado na mesma transação do recurso, por 24 h. Chave em uso responde `409` na hora.
- **Upload pela API:** nenhuma transação nem lock de linha fica aberto enquanto o arquivo é gravado. Uma decisão curta autoriza e responde repetições; `DocumentIntake` grava o arquivo; a transação final dele autoriza de novo e, no gancho `$commit`, registra a chave junto com as linhas. O "em andamento" é um advisory lock de sessão (`pg_try_advisory_lock`): exige uma sessão PostgreSQL por requisição (sem pooler em modo transação). Se outra chamada registrar a chave antes, esta desfaz tudo, apaga só o próprio arquivo e responde como repetição. Queda entre a gravação e o commit deixa apenas um arquivo órfão.
- **Deployment (arquitetura §8.2):** `SIGNPORT_DEPLOYMENT=self_hosted|cloud`, sem padrão. `signport:installation:init` grava o valor; instalação anterior usa `signport:installation:record-deployment <valor>`. Ausente, desconhecido, não gravado ou diferente: toda requisição HTTP recebe `503`; migração, inicialização e recuperação são comandos e continuam. O registro não é alterado nem apagado.
- **Entitlement:** Self-hosted conta e não limita; Cloud exige provedor, e o único desta versão é o de desenvolvimento (créditos sintéticos, nunca em produção). Sem preço ou cobrança; nunca é barreira de segurança.
- **Revogação emergencial:** com o espaço suspenso, o proprietário ativo (com acesso de desenvolvedor) ainda revoga credenciais no Console, e só isso.
- **Arquivamento:** documento com solicitação aberta ou aguardando o signatário (não expirada) não é arquivado.
- **Limites de corpo:** as duas rotas de envio de PDF aceitam até 20 MiB (`UploadRoutes`); todas as outras continuam em 64 KiB.
- **Limites de requisições:** contam antes de comparar, o que só é atômico com cache de incremento atômico (Valkey/Redis previsto para produção); com cache em arquivo ou banco, chamadas simultâneas podem passar um pouco do limite. Nunca são barreira de autorização.
- **Não entregue:** webhooks. O aceite do convite e a página do link são do MVP-4a (abaixo).

## Núcleo criptográfico (A3a)

- `Json/StrictJson`: única leitura permitida de JSON de autorização (duplicatas após unescape, UTF-8/surrogates, BOM, números, limites). Perfil `authorization` (6144 bytes, profundidade 64, só inteiros literais seguros) ou `generic` com limite explícito. Objetos viram `JsonObject`, que preserva nomes (`"1"`, `""`).
- `Base64/StrictBase64Url`: uma única grafia aceita por sequência de bytes.
- `Jcs/Jcs`: RFC 8785 geral. Depende da conversão de ponto flutuante do PHP (`zend_dtoa`) com `serialize_precision=-1`; recusa qualquer outro valor e é verificada por `tools/check-runtime.php` (A0S-REV-02).
- `Jws/JwsSigner` e `Jws/JwsVerifier`: ES256 com R||S de 64 bytes; do `lcobucci/jwt` só o signer. `VerifiedJws` garante forma, assinatura e schema, **não** autorização: emissor, tempo, estado persistido e comparações de eco são do consumo (A6a).
- `Sealing/ResponseSealer`: envelope v1 (§15.1). Chaves de selagem são de A5; abrir o envelope não revalida o conteúdo (A5).
- `Contracts/SchemaValidator`: Opis sobre os schemas canônicos de `packages/protocol` (formato `uri` restrito a escapes percentuais válidos).

## Dependências
`composer.lock` é versionado. `vendor-manifest.sources.txt` e `vendor-manifest.generated.txt` registram a árvore revisada; qualquer mudança do lock exige revisar a árvore e regenerar os manifestos no mesmo PR (`php tools/vendor-manifest.php`). Um manifesto igual não prova autenticidade do publisher; a proveniência das dependências transitivas continua **pendente** (D-A15).

## Emissão de autorização (A5)

`GET /attempts/{attempt}` é a página de status do signatário (D-A10): somente leitura, mostra o estado da tentativa, o motivo e o estado da última autorização (vencida aparece como `expired` sem gravar); outro usuário recebe 404. Não é contrato de API.

`POST /api/v1/local/authorizations` recebe só `{"attempt_id"}`: sessão `signport_session` (Secure, HttpOnly, SameSite=Strict; a linha guarda só id, usuário, token CSRF e dados do framework, sem IP nem user agent) e `X-XSRF-TOKEN`. Telas mínimas em `/login` e `/consent/{attempt}`; o PDF exibido são os bytes exatos da versão imutável (AC-39). Antes de decidir, cada emissão e cada replay leem o Engine de novo; a decisão corre sob F0 e a ordem de locks do plano §12.3, com um único instante do relógio do PostgreSQL.

Validade: `SIGNPORT_AUTHORIZATION_TTL_SECONDS` (30–300, padrão 120), sempre limitada pela preparação (−30 s) e pela tentativa (−10 s); com menos de 30 s não há emissão. Emitir de novo substitui a autorização anterior na mesma transação.

Com `Idempotency-Key`, a resposta é guardada cifrada (XChaCha20-Poly1305) e o replay devolve os mesmos bytes por até a expiração, só enquanto uma emissão nova ainda seria permitida. Segredos ficam em `SIGNPORT_RESPONSE_SEALING_KEYRING_DIR` e `SIGNPORT_IDEMPOTENCY_HMAC_KEYRING_DIR`, fora do repositório:

```
php artisan signport:secrets:rotate sealing      # cria o primeiro ou rotaciona
php artisan signport:secrets:rotate hmac
php artisan signport:secrets:destroy sealing|hmac <id>   # só o que nada mais referencia
php artisan signport:secrets:compromise          # apaga registros e respostas cifradas e troca todos os segredos
php artisan signport:authorizations:expire       # a cada minuto: expira e apaga a resposta cifrada
php artisan signport:authority:suspend user|tenant|membership <id>
```

Apagar arquivo não é apagamento seguro; cópias históricas em WAL e backup permanecem. Produção segue proibida. D-A05, D-A06 e D-A07, e as partes de emissão e replay de D-A08 e D-A09, foram aceitas em 12/12/2026 (plano §23); D-A14 segue pendente.

Falha de consistência ou de contrato na construção dos claims responde 500 e grava `authorization.integrity_failed`. `revoked_at` e `expired_at` usam o instante amostrado da decisão.

Backlog aceito, sem bloquear: limite de login por conta (hoje por e-mail e endereço); CSRF só por cabeçalho na rota de API; na data desse aceite não havia rota HTTP para criar versões e solicitações (hoje há, no App e na API pública); `StartAttempt` aceita qualquer origem https e a divergência só é recusada na emissão.

## Consumo e revogação (A6a)

`POST /api/v1/local/authorizations/consume` é chamada pelo host nativo, sem sessão nem cookies: a credencial é o próprio JWS, repetido junto com `attempt_id`, fingerprint e digest. A identidade é o `jti` com o contexto persistido, nunca os bytes da assinatura (RS-08). A decisão corre sob F0 e a ordem de locks do plano §12.3, com um instante amostrado do PostgreSQL, e grava `consumed`, a tentativa `signing` e um evento `authorization.consumed` na mesma transação. A classificação segue o §12.1; todo erro do consumo sai com `retryable: false`.

Se o resultado do `COMMIT` for desconhecido, uma conexão nova trava a mesma linha e só confirma o sucesso quando o marcador é o da própria execução e a continuidade do banco (instalação, recuperação, época, cluster, timeline e servidor) é a mesma; caso contrário responde `REPLAY` ou 503, sem repetir o consumo. Resposta positiva depois do prazo (`signport.consume_response_deadline_seconds`, até 8 s) vira 503: a autorização fica consumida e o host não assina.

`POST /api/v1/local/authorizations/{id}/revoke` é do signatário (sessão e CSRF), com `Idempotency-Key` opcional; consumida responde 409. Limites: `signport.consumptions_per_minute_per_network` (60, por /24 ou /48) e `signport.revocations_per_minute_per_user` (30).

O consumidor de referência (`tests/CrossLanguage/reference-consumer.mjs`) é só de teste: assina uma única vez, depois de um 200 pontual, válido e correspondente, da releitura do fingerprint e das checagens temporais. O HUB-13 (`tests/Integration/ConsumeHub13Test.php`) usa 32 processos e 200 rodadas; `SIGNPORT_HUB13_ITERATIONS` reduz apenas execuções de desenvolvimento.

`tests/Integration/ConsumeHttpTest.php` repete a barreira sobre HTTP real, com 32 processos servidores, e cobre deadlock (`40P01`) e lock timeout durante o consumo: ROLLBACK e 503.

Limite conhecido: a espera da conexão de resolução é limitada pelos timeouts do servidor e pelo prazo de conexão; uma rede muda depois da conexão depende do timeout do worker.

## Modo operacional
`SIGNPORT_OPERATING_MODE` (`production`, `development`, `testing`, `prealpha`). Ausente ou desconhecido = fechado. Builds P1.5 recusam `production`; `testing` só vale com `APP_ENV=testing` (o `--env` da linha de comando não basta) e sem configuração em cache; `prealpha` não tem registro de aceite ainda, logo fica fechado. Toda ação de autorização, por HTTP (`signport.gate:<ação>`) ou console (`signport:gate:check <ação>`), passa por `OperatingMode::require`.

## Notas para etapas futuras
- **A4a/A5/A6a:** `StrictJsonException` não tem mapeamento HTTP global (também lê dados armazenados e do Engine). A fronteira que lê o corpo da requisição converte para `ValidationException` (422); a reabertura de resposta selada responde 409 e revoga (§15.1); resposta inválida do Engine, 503. `zend.exception_ignore_args` não está ligado na imagem: argumentos sensíveis usam `#[SensitiveParameter]`.
- **A4a:** a validação de schemas usa Opis com o formato `uri` restrito a escapes percentuais válidos (`app/Infrastructure/Contracts/SchemaValidator.php`); usar essa classe (AC-42). Guzzle 8 não aceita `CURLOPT_PROTOCOLS` em `curl`; usar a opção `protocols` (A0S-REV-04).
- **A5:** entregue (seção acima). Troca de método é recusada; `Domain/Documents` e `Domain/Signatures` exigem papel `admin` e são auditadas; A4R-04 resolvido: falha sem número do curl nunca conta como requisição não enviada. A criação de versões e solicitações por HTTP veio depois, no App e na API pública.
- **A4b:** o cancelamento só grava `cancel_requested_at`; o `DELETE` no Engine segue o protocolo de despacho. A sequência `engine_observation_seq` pertence a A7a e não existe ainda.
- **A6b:** comandos de recuperação, uso de `RecoveryJournal::append` e mudança de `service_state`; A2a só guarda o journal e fecha o gate se ele contradisser o banco. Também é A6b que garante "nunca confiar automaticamente" num keyring restaurado (§14.4, §14.6): hoje `generation` atrás do banco só aparece em `signport:readiness`. `installation:fork` conflita com o `instance_id` imutável e precisa de decisão própria.
- **A7a:** `OperatingMode` ainda não consulta o gate global de integridade.
- **A6a:** `pdo_pgsql` informa o timeout de transação (SQLSTATE `25P04`) como `HY000` com a conexão encerrada; tratar como conexão perdida (plano §12.2).
- **D-A15 (pendente):** proveniência dos publishers das dependências transitivas.
- Corpos `multipart` são recusados; a etapa que precisar deles deve rever o limite de corpo.

## Cliente do Engine e despacho durável (A4a, A4b)
**Estado: integrados e aceitos com a PR #55.** O gate de estágio continua só de teste: nenhuma rota HTTP nem comando expõe `StartAttempt`.

- **Configuração:** `ENGINE_BASE_URL` (origem sem credenciais; `http` só em desenvolvimento/teste para loopback ou IP privado), `ENGINE_SERVICE_TOKEN` (obrigatório, nunca em URL, log, erro ou dump), `ENGINE_CA_BUNDLE`, `ENGINE_CLIENT_CERTIFICATE`/`ENGINE_CLIENT_KEY` (mTLS), `ENGINE_OPERATION_DEADLINE_ASSUMED_SECONDS` (D, deve ser igual ao Engine; 120), `ENGINE_IDEMPOTENCY_RETENTION_ASSUMED_SECONDS` (R, ≥ 3600; 86400) e `SIGNPORT_PREPARATION_LIFETIME_SECONDS` (P, 120–900; 600). `EngineTiming` recusa a combinação inconsistente (`P + τ + 300 < R`, τ = D + 10). O Engine exige idempotency lease ≥ D + 10 s; o Hub não lê essas configurações do Engine, então D e R são suposições operacionais a conferir.
- **Fronteira entre transporte e orquestração:** o transporte e o cliente só classificam (`ReplyKind`, `TransportFailureKind`); o que cada resposta significa para uma chamada mutante é decisão do `EngineDispatcher` (tabela de desfechos do plano §15.3). `POST`/`DELETE` são enviados uma vez por despacho; só leituras seguras (GET, inspeção) repetem, no máximo 2 vezes.
- **Despacho (R4-05):** linha `engine_dispatches` ≠ requisição de rede ≠ preparação vinculada. Há no máximo uma linha `pending` por operação (índice parcial); **não** se afirma exclusão mútua de rede. A segurança repousa na chave de idempotência estável por tentativa, na incerteza nunca apagada (`unknown` é final) e no CAS de vínculo (`PreparationBinding`, três caminhos mutuamente exclusivos). Uma resposta tardia (cancelamento, expiração, restore, hold, incidente) só registra o id para limpeza e jamais reativa a tentativa.
- **Tempo:** decisões de validade usam o relógio do PostgreSQL, amostrado uma vez após os locks; o prazo da operação inteira (esperas e chamadas HTTP) é monotônico (`hrtime`) e criado uma vez. Horizonte `H = requested_expires_at − 60 s`; backoff 2, 4, 8, 16, 30, 30 s com jitter até +20 %; `Retry-After` honrado, nunca além de `H`.
- **R4-08:** `engine_preparations.request_material_enc` guarda o DER do certificado e da cadeia, cifrado com `APP_KEY`; o hash do corpo canônico é reconferido antes de cada envio. Rótulo do certificado: modelo controlado, sem texto de titular nem de emissor (lista de emissores é do operador, adiada).
- **Pendências herdadas, não resolvidas aqui:** lista de emissores do rótulo; incidentes globais e observações (A7a); enforcement de restore (A6b); tela de consentimento (A5); D-A15.
- **Testes:** o harness `tests/Support/engine_server.py` roda o `create_app` de produção do Engine (perfil de teste, PKI sintética). CI e execução local precisam de `SIGNPORT_ENGINE_PYTHON` e `SIGNPORT_ENGINE_ROOT`; ausência falha, não pula.

## Observações de integridade do Engine (A7a)

O Hub registra intervalos de requisição e resposta com uma sequência PostgreSQL `CACHE 1 NO CYCLE`. Uma observação precede outra somente quando termina antes do início da outra e ambas pertencem à mesma época de restore. Cada estado mantém a primeira resposta e a última requisição com suas testemunhas. Uma falha transitória fica registrada. Ausência e reaparecimento geram suspeitas na tentativa. Divergências imutáveis e regressões confirmadas seguem a classificação do plano §17.3. O gate global deriva de todos os incidentes ainda ativos, e uma geração antiga nunca recupera elegibilidade.

Use `signport:engine:incident:ack`, `investigate`, `resolve --resolution=...` e `clear` com o identificador do incidente e `--operator=<identificador>`. Use uma referência de evidência sem dados pessoais na resolução. Clearance global exige `--remediated`, após a remediação do Engine. `signport:engine:incident:materialize` aplica os holds e revogações pendentes aos registros de gerações antigas. A segurança do gate independe de executar este comando.

## Runbook de restore controlado (A6b)

Este procedimento é para instalações de desenvolvimento. O cluster de recuperação é isolado e usa um papel de runtime distinto do proprietário. Mantenha FPM, schedulers, workers e poolers parados até o fechamento do journal. Preserve `SIGNPORT_RECOVERY_STATE_DIR` fora dos snapshots. Configure os diretórios privados dos dois segredos da aplicação fora do conjunto de backup do banco.

1. Antes de tornar o snapshot alcançável, configure `listen_addresses = ''` e instale as duas regras abaixo na ordem mostrada. Em restore físico, substitua a configuração copiada **antes do primeiro start**. Aguarde pelo menos um segundo entre gravar o HBA e iniciar ou recarregar o servidor, pois o probe exige um timestamp de carga posterior à resolução de um segundo do PostgreSQL para o arquivo. Use o socket local controlado e mensagens do PostgreSQL em inglês (`lc_messages = 'C'`) para comprovar a recusa do perfil ativo. Preserve o banco de manutenção `postgres` para a prova de admissão, com acesso do proprietário por ACL.

   ```text
   local <banco_hub> signport_recovery,<proprietario> scram-sha-256
   local all all reject
   ```

2. Sob a admissão fechada, restaure e aplique as migrations como proprietário. Dê a `signport_recovery` acesso de leitura e escrita às tabelas do Hub em `public` e uso do schema e das sequências. O comando conecta como proprietário elevado via `DB_RECOVERY_SOCKET` e executa as transações do Hub com `SET LOCAL ROLE signport_recovery`. Deixe todos os demais escritores em `NOLOGIN`. Remova `CONNECT` do runtime, de `PUBLIC` e de qualquer outro papel com acesso direto ou indireto ao banco restaurado. Libere `CONNECT` somente para o proprietário e para `signport_recovery`. O probe drena conexões antigas e verifica o perfil carregado, os grants efetivos e a recusa de uma nova conexão pela configuração de runtime.
3. Com o `DB_PASSWORD` antigo ainda na configuração, gere uma nova senha aleatória ASCII e um verificador SCRAM-SHA-256 correspondente usando um cliente confiável de PostgreSQL (por exemplo, `psql \password` para um papel temporário num cluster descartável). Grave somente o verificador em um arquivo de modo `0600`. Preserve a nova senha no gerenciador de segredos. Execute `php artisan signport:recover-after-restore --begin --new --source=<snapshot> --runtime-verifier-file=<arquivo>`. Registre o UUID do journal. O padrão aposenta a confiança nas chaves do snapshot e ativa uma chave nova. Use `--preserved-keyring` somente quando os arquivos e tombstones permaneceram independentes e atuais. Reprovisione os hosts com a impressão digital nova quando houver troca.
4. Em caso de interrupção, use `--begin --resume=<uuid>` com o arquivo do verificador se a etapa de rotação ainda estiver pendente. Se você restaurou outro snapshot, declare `--new`, inclusive quando o snapshot foi capturado durante uma recuperação. Depois de `--finish=<uuid>`, o banco está em `serving` com admissão ainda fechada.
5. Execute `--reopen=<uuid>` sob o perfil fechado para restaurar `LOGIN` e `CONNECT` do runtime. O comando informa que a verificação ainda está pendente e deixa o journal aberto. Aplique o perfil normal do PostgreSQL com autenticação SCRAM nas rotas de runtime e disponibilize a nova credencial na configuração do Hub. Atualize também as credenciais e invalide o cache de autenticação de qualquer pooler antes de reiniciá-lo. Execute `--reopen=<uuid>` de novo. O journal fecha quando uma conexão nova com essa configuração comprova o mesmo UUID e a mesma época. Só então reinicie os processos. Uma interrupção entre esses passos é retomada por `--reopen=<uuid>`.

Os testes de restore usam um segundo PostgreSQL descartável, sem listener TCP, exposto por um socket Unix independente. A suíte exige `SIGNPORT_RECOVERY_TEST_SOCKET` e `SIGNPORT_RECOVERY_TEST_PASSWORD`, com o papel `signport_recovery_owner`. Ela cria, restaura e descarta bancos do fixture. A configuração do job `hub` no CI provisiona o cluster com a imagem fixada.

Backlog desta entrega: automatizar o inventário externo confiável de revogações, que permanece opcional no §14.6, e agendar retenção seletiva de observações fora do caminho de detecção. A política de chave nova é o padrão do restore.

## Assinaturas, convites e isolamento do signatário (MVP-4a)

- **Papéis.** `tenant_memberships.role = 'signer'` é um assento que só assina, não uma vaga no tenant. A biblioteca e os convites
  enviados exigem `TenantContext::requireLibraryAccess` (administrador) e respondem ao signatário como a um estranho.
- **Signatário.** `SignerAccess` é indexado pelo usuário da sessão e pelo id do pedido: mostra o pedido, entrega os bytes **da
  versão ligada** (só com o pedido aberto, no prazo e com usuário, tenant e membership ativos), a linha do tempo registrada e o
  cancelamento. Todo outro caso é "não encontrado".
- **Assinar o próprio documento.** `OwnSigning` reutiliza `SigningWorkflow::createRequest` e reserva o uso. O índice parcial da
  `000030` limita **só** os pedidos `self_requested` (um aberto por versão e signatário); pedidos da API e convites não são
  limitados por ele, então aceitar dois convites para a mesma versão e pessoa não colide.
- **Convidar pelo App.** `SentRequests` é o convite do MVP-3 com uma pessoa como origem (`000031`): mesmas tabelas, link,
  aceite, prazo e cancelamento. O link é criado só na entrega do e-mail (outbox `signing.invitation_email`); outbox e banco nunca
  guardam o token. Cada entrega substitui o link anterior, antes do envio: se o SMTP falhar num reenvio, o link antigo já não vale e o
  novo só chega na próxima tentativa da outbox.
- **Link hospedado** (`routes/sign.php`). `GET /sign/{id}` é uma página estática sem sessão (a chegada de outro site não leva o
  cookie `SameSite=Strict`, e criar sessão ali derrubaria o login). O script tira o fragmento da barra, obtém sessão e CSRF na
  mesma origem e envia o token por POST. O servidor guarda **só o SHA-256**, num cookie próprio cifrado `__Host-` (HttpOnly,
  Lax, 1 h), que sobrevive a cadastro, confirmação de e-mail e login.
- **Aceite** (`HostedInvitation::claim`). Exige conta ativa com o e-mail confirmado igual ao pretendido. Ordem de travas: tenant,
  usuário, membership, aplicação, pedido (`FOR NO KEY UPDATE`), documento, convite. Cria o assento `signer` só para quem não tem
  nenhum; papel existente é mantido e acesso revogado não é restaurado. Aceitar não é consentir nem autorizar.
- **Prazo.** O prazo do convite continua valendo depois do aceite e limita a expiração da tentativa (`StartAttempt`), sem mudar
  emissão ou consumo. Pedido vencido sem tentativa em andamento é mostrado como encerrado.
- **Cancelamento e uso.** O banco data o cancelamento, encerra o link e libera o uso reservado, uma vez
  (gatilho `signing_requests_cancelled`); o domínio só muda o estado e audita `signing_request.cancelled`. A expiração é liberada
  por `Entitlements::releaseExpired`, chamado a cada passada de `signport:outbox:work`; nada é liberado enquanto houver tentativa
  não encerrada, e o signatário não cancela um pedido em reconciliação com autorização consumida.
- **Jornada no servidor.** P1.5 sem mudanças: `StartAttempt` → despacho → consentimento (`/consent/{tentativa}`) → emissão →
  consumo. O certificado vem do dispositivo da pessoa; a seleção pelo navegador existe só em desenvolvimento e testes (MVP-4b) e a assinatura não: a página informa que o ambiente de
  assinatura está indisponível.
- **Admissão do resultado** (`ResultAdmission`, `000032`). Serviço interno, **sem rota**: aceita uma vez os bytes brutos (entrada
  não confiável) só de tentativa `signing` com autorização consumida e ainda elegível. É um recibo: não verifica a assinatura,
  não conclui, não valida e não publica (MVP-5). Exercitado apenas pelos testes, com bytes sintéticos.

## Seleção de certificado pela página (ADR-0022)

Desligada por padrão. Só existe com `SIGNPORT_BROWSER_SELECTION=true` e modo `development` ou `testing`; fora disso as rotas
respondem como inexistentes. **Somente dados sintéticos:** nenhuma política de titular (H-1) é aplicada e nada verifica que o
certificado é sintético, então não ligue onde houver contas ou certificados reais.

A tela do signatário (`/assinaturas/{id}`) usa estas rotas quando a seleção está aberta e a Console está em outro host, em HTTPS.

| Rota (superfície App, sessão e CSRF do signatário) | Efeito |
|---|---|
| `GET /assinaturas/{id}/selecao` | `{"state":"accepted"\|"clear"}` |
| `POST /assinaturas/{id}/selecao` | `{"authorization","jti"}`, assinada com a chave ES256 da instalação; substitui a pendente |
| `POST /assinaturas/{id}/selecao/certificado` | corpo fechado `{"jti","certificateDerB64","chainDerB64"}`; guarda só o SHA-256 |

Limite de 10 emissões e 10 recibos por minuto por pessoa; corpo de no máximo 64 KiB. Nenhuma preparação ou assinatura começa aqui.

**Chave e revogação.** A seleção emitida pela tela guarda a chave e o `kid` (o recibo repete o `kid`). O recibo só é
aceito enquanto o Hub ainda verificaria um token daquele `kid`, a mesma regra do consumo: chave `active`, ou
`verify_only` dentro da janela, e sem tombstone. Chave revogada, aposentada ou com janela vencida recusa com 409, antes
de qualquer chamada ao Engine. `StartAttempt` recusa o pedido cuja seleção aceita foi emitida sob chave revogada,
aposentada ou com tombstone: uma chave aposentada já não pode ser revogada. A chave apenas superada (`verify_only`) não
desfaz o que já foi aceito; depois de `signport:keys:retire`, invalide a seleção e peça outra. Seleções anteriores a estas migrations
não têm `kid`: não são aceitas pela tela e, fora do modo `testing` (laboratório), não iniciam tentativa.

**Revogação de chave.** `signport:keys:revoke` (e o `keys:reconcile`, que termina uma revogação interrompida) também
retira as seleções aceitas sob a chave (motivo `key_revoked`). Uma tentativa do pedido que ainda não consumiu autorização
é cancelada antes, com `selection_key_revoked`, e a autorização emitida é revogada. Tentativa já consumida fica como está,
com a seleção: a operação de chave pode ter ocorrido e o banco não retira seleção sob tentativa. O consumo confere também a
chave da seleção aceita, e recusa a revogada ou aposentada mesmo que a revogação tenha sido interrompida.

**Invalidação.** `php artisan signport:selection:invalidate <pedido> --reason=wrong_certificate|security|restore|operator`
(`--force` sem confirmação) retira a seleção pendente ou aceita do pedido, e o signatário pode selecionar de novo. Nada é
apagado: o registro passa a `revoked` com instante e motivo, e o recibo permanece. Repetir não muda nem registra nada.
Com `--jti=<jti>` (o da auditoria) só retira se aquela ainda for a
seleção viva do pedido: repetir o comando não retira uma seleção feita depois.
Com tentativa em andamento o comando recusa: cancele o pedido ou a tentativa antes. Só reduz confiança, então funciona em
qualquer modo operacional.

**Auditoria.** `selection.issued`, `superseded`, `accepted`, `receipt_refused` (motivo `unknown_jti`, `superseded`,
`already_used`, `revoked`, `binding_changed`, `expired` ou `key_untrusted`), `invalidated` e `use_refused` (`StartAttempt`
recusado: `not_accepted`, `invalidated`, `selection_mismatch` ou `key_untrusted`), na transação da decisão, com
pedido, `jti`, `kid` e motivo; o SHA-256 do certificado fica só em `selection_receipts`. Recusas anteriores à
identificação do signatário e do pedido elegível não são auditadas. Não há alerta.

Limites conhecidos, a resolver antes de sair de desenvolvimento:

- Não existe estado de "instância revogada" no Hub: retirar a confiança nos tokens já emitidos é revogar as chaves
  (`signport:keys:revoke`).
- Uma preparação sem resposta do Engine deixa a tentativa em `preparing` até o `signport:reconcile`.
- Depois de restauração ou troca de origem, a seleção aceita não vale e precisa ser invalidada.
- Expiração de uma seleção pendente não vira evento: a emissão seguinte a substitui.

## Tentativa e assinatura pela página (ADR-0023)

Mesma chave da seleção: fora de `development`/`testing` ou desligada, as duas rotas respondem como inexistentes. Sessão e
CSRF do signatário. Nada aqui assina: a assinatura vem do host nativo, fechado pelo gate operacional.

| Rota | Efeito |
|---|---|
| `POST /api/v1/local/signing-requests/{id}/attempts` | exige seleção aceita; corpo `{"certificate_der_b64","chain_der_b64"}`; 201 `{"attempt_id"}` |
| `POST /api/v1/local/attempts/{id}/signature` | depois do consumo; corpo `{"certificate_sha256","signature_algorithm","signature_b64"}`; 200 `{"attempt_id","repeated"}` |

Ao iniciar a tentativa o Hub faz um envio da preparação ao Engine; o que ficar sem resposta segue com o `signport:reconcile`.
Na tela da solicitação, "Preparar assinatura" usa o certificado recebido naquela visita (a página não o guarda: depois de
recarregar não há como preparar), e "Assinar" aparece depois do consentimento. A extensão ainda não repassa `signHash`.

O 200 da assinatura é um recibo, não uma validação. A emissão (`POST /api/v1/local/authorizations`) passa a devolver também
o digest, os algoritmos e a impressão do certificado, iguais às claims do JWS. Limite de 10 por minuto por pessoa em cada rota.

Pedido de uma aplicação desativada não inicia tentativa (404, antes do Engine receber o documento) nem tem autorização
consumida. Na revogação de chave o arquivo privado é apagado antes de retirar as seleções.
