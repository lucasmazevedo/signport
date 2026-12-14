# apps/engine — SignPort Engine

Licença: `AGPL-3.0-or-later`. Serviço privado (SPEC §7, ADR-0014). Consulte AGENTS.md e SPEC.md na raiz.

**Estado: P1 concluída (E0–E10), versão `0.1.0` — publicada em 09/12/2026 na pré-release v0.1.0, somente de código-fonte.** Assinatura PAdES interrompida com assinante externo, persistente e recuperável (E0–E4); relatórios de validação cifrados com cadeia, revogação offline/online controlada (E5) e assinaturas incrementais (E6); geração e avaliação normativa AD-RB 1.3 (E7); interoperabilidade real aprovada pelo VALIDAR nas amostras da E8 (evidência de amostra); API HTTP das 12 rotas da ADR-0014 (E9); isolamento por worker de uso único com limites de CPU, memória e prazo e EKU do signatário (E10). Ainda **não** há confiança temporal (carimbos), LTV nem A3. Não é declarada conformidade nem homologação ICP-Brasil, e a plataforma SignPort completa não está pronta para produção; os pré-requisitos de implantação do Engine estão abaixo e em `docs/architecture/notes/P1-E10-security-hardening.md` §15.

O bundle de confiança `icp-brasil` é montado pelo operador, sem rede, a partir dos certificados AC Raiz obtidos no canal oficial do ITI; somente âncoras fixadas no build são aceitas e os arquivos oficiais não entram no Git:

```bash
uv run --locked python -m signport_engine.policies.icp_brasil.trust_bundle --out /abs/dir --version AAAA.MM raiz-v5.crt raiz-v12.crt
# imprime o SHA-256 do manifesto para ENGINE_TRUST_BUNDLE_SHA256; ENGINE_TRUST_BUNDLE_DIR=/abs/dir
```

```bash
uv sync --locked
SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra
```

## API HTTP local (E9, ambiente isolado de desenvolvimento)

As 12 rotas da ADR-0014 (`packages/protocol/openapi/engine.v1.yaml`). O perfil padrão é `production`, que exige TLS (ou proxies confiáveis explícitos) e recusa subir sem isso. Para desenvolvimento local em rede isolada:

```bash
export ENGINE_PROFILE=development                       # HTTP apenas em dev/test isolados (EXC-01)
export ENGINE_SERVICE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"  # nunca reutilizar
export ENGINE_DATA_DIR=/abs/engine-data ENGINE_STORAGE_DIR=/abs/shared-storage    # diretórios distintos
export ENGINE_INSTANCE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
export ENGINE_STATE_KEY_FILE=/abs/keys/engine.keys      # fora do ENGINE_DATA_DIR (ver AGENTS.md)
export ENGINE_TRUST_BUNDLE_DIR=/abs/trust ENGINE_TRUST_BUNDLE_SHA256=<sha do manifesto>
export ENGINE_POLICY_BUNDLE_DIR=/abs/policies ENGINE_POLICY_BUNDLE_SHA256=<sha do manifesto>
uv run --locked python -m signport_engine.api            # 127.0.0.1:8080 (ENGINE_HTTP_HOST/PORT)
curl -s http://127.0.0.1:8080/health/ready
curl -s -H "Authorization: Bearer $ENGINE_SERVICE_TOKEN" http://127.0.0.1:8080/v1/capabilities
```

A aceitação da LPA continua sendo manutenção do operador (`accept_policy_lpa`), fora da API. Em produção: `ENGINE_TLS_CERT_FILE`/`ENGINE_TLS_KEY_FILE` (mTLS opcional com `ENGINE_TLS_CLIENT_CA_FILE`) ou `ENGINE_TRUSTED_PROXIES` com os IPs exatos do proxy que termina TLS. Em produção, todas as rotas exigem HTTPS, inclusive `/health/*` (probes por HTTPS; EXC-01). Engine e Hub devem rodar com usuários distintos: o namespace `artifacts/` do storage compartilhado pertence ao Engine e o Hub apenas lê.

## Isolamento e limites (E10)

Toda operação que interpreta PDF, certificado ou CMS roda num **worker de uso único** (um processo por operação, sessão própria, ambiente mínimo: só `PATH`), com limites aplicados antes de qualquer entrada não confiável:

| Variável | Padrão | Efeito |
|---|---|---|
| `ENGINE_ISOLATION` | `process` | `inline` (threads, sem limites) só em `test`/`development` |
| `ENGINE_OPERATION_DEADLINE_SECONDS` | 120 | deadline de relógio desde a admissão (fila incluída); deadline + 10 s ≤ `ENGINE_IDEMPOTENCY_LEASE_SECONDS` e deadline > `ENGINE_VALIDATION_TIMEOUT_SECONDS` |
| `ENGINE_WORKER_CPU_SECONDS` | 60 | `RLIMIT_CPU` por worker |
| `ENGINE_WORKER_MAX_ADDRESS_SPACE_MB` | 4096 (mínimo 1024) | `RLIMIT_AS` (Linux) |
| `ENGINE_WORKER_MAX_RSS_MB` | 1024 | watchdog de memória residente (amostrado a cada 50 ms) |
| `ENGINE_SHUTDOWN_GRACE_SECONDS` | 30 | graça no desligamento; depois o grupo de processos de cada worker recebe SIGKILL e o filho direto é colhido |

Pré-requisitos de produção: Linux (o `RLIMIT_AS` só é aplicado pelo kernel Linux; produção recusa subir em outra plataforma); proxy reverso com timeouts de cabeçalho e corpo; limites agregados do serviço (cgroups/systemd `MemoryMax`, `KillMode=control-group`) são da implantação. O isolamento contém CPU, memória, travamentos e crashes **por worker**; não limita o consumo agregado do serviço (isso é do cgroup/implantação) e **não** é sandbox contra execução arbitrária (o worker tem o UID e o keyring do Engine). Detalhes: `docs/architecture/notes/P1-E10-security-hardening.md`.
