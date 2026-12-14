# SignPort

**Uma interface. Diferentes certificados.**

Infraestrutura aberta e self-hosted para assinaturas digitais, voltada a desenvolvedores.

[English](README.md) · [Especificação](SPEC.md) · [Roadmap](ROADMAP.md) · [Contribuição](CONTRIBUTING.md) · [Segurança](SECURITY.md)

> **Pré-alpha — a [v0.1.0](https://github.com/lucasmazevedo/signport/releases/tag/v0.1.0) (Protocol Foundation & Engine Cryptographic Core) está publicada como pré-release somente de código-fonte.** Os contratos do protocolo (P0) e o Engine privado de assinatura (P1) estão implementados e testados. A plataforma para o usuário final — Hub, agente Desktop, extensão de navegador, SDKs e instaladores — está planejada, não construída. Nada aqui está pronto para produção, homologado pelo ITI ou garante compatibilidade universal de certificados; o slogan expressa o objetivo do projeto.

## O que é e o que resolve?

O SignPort pretende reduzir a dependência de motores proprietários, tarifas por documento e integrações fragmentadas de certificados digitais. A proposta é disponibilizar uma API unificada, com adaptadores para certificados locais e em nuvem, mantendo documentos sob controle do operador. O nome remete a uma porta de entrada e à arquitetura Ports & Adapters.

## O que já funciona (P0 + P1)

- **Contratos do protocolo:** OpenAPI 3.1 e JSON Schema 2020-12 para a API do Engine, o protocolo 1 de Native Messaging e a autorização local, com taxonomia canônica de erros e fixtures sintéticas ([packages/protocol](packages/protocol/)).
- **API HTTP privada do Engine:** as 12 rotas canônicas (ADR-0014), com token de serviço, HTTPS em produção, validação de contrato e idempotência persistente ([apps/engine](apps/engine/)).
- **Assinatura externa:** preparação e finalização de assinaturas PAdES em que a chave privada fica com o assinante externo. Os atributos assinados do CMS são congelados na preparação; o hash do documento, o digest do ByteRange e o digest dos atributos assinados são distintos, e só o último é assinado.
- **Verificação da assinatura RSA bruta** antes da montagem do CMS (sem hash duplo) e assinatura PAdES incremental que preserva as anteriores.
- **Validação** de certificados e PDFs assinados com dimensões separadas e revogação estrita; modificações após a assinatura são detectadas.
- **Persistência durável, autenticada e cifrada**, com recuperação após falha, idempotência e entrega de artefatos segura contra quedas.
- **ICP-Brasil AD-RB 1.3:** geração e validação normativa dentro do escopo implementado (ainda sem carimbo de tempo, LTV ou A3).
- **Amostra de interoperabilidade:** dois PDFs sintéticos assinados com certificado A1 ICP-Brasil real foram aprovados por OpenSSL, pelo Engine e pelo VALIDAR do ITI (evidência de amostra, não homologação institucional).
- **Isolamento de processos e contenção de recursos:** cada operação não confiável roda num worker de uso único com limites de CPU, memória e prazo (contenção, não sandbox).

## Recursos planejados

- Authorization Foundation (P1.5, próxima): identidade da instalação, emissão de autorizações JWS e consumo único no Hub.
- Agente Desktop para A1 instalado, tokens A3 USB e smart cards (Windows inicialmente).
- Extensão de navegador (Chrome/Edge, Native Messaging) e SDK JavaScript.
- Hub completo: tenants, documentos, workflow, auditoria, lotes e múltiplos signatários, API REST.
- Bird ID opcional, sujeito às condições do fornecedor.
- SDK PHP, distribuição e implantação self-hosted de produção (Compose, instalador, artefatos assinados, SBOM).

## Arquitetura

```mermaid
flowchart TD
    Client[Aplicações externas] -->|API REST / SDKs| Hub[SignPort Hub — planejado]
    Hub <-->|API privada| Engine[SignPort Engine — implementado]
    Hub <-->|Fluxo no navegador| Ext[SignPort Extension — planejada]
    Ext <-->|Native Messaging| Host[SignPort Desktop — planejado]
    Host --> Local[Certificados A1 / A3]
    Hub <-->|Adaptador REST opcional| Cloud[Bird ID — planejado]
    Hub --> Storage[Storage privado / PostgreSQL / Valkey]
    Protocol[Contratos do protocolo — implementados] -.-> Hub
    Protocol -.-> Engine
    Protocol -.-> Host
```

O diagrama mostra a arquitetura completa pretendida. Implementados na v0.1.0: Protocol e Engine. O restante está planejado.

| Componente | Tecnologia | Estado | Licença definida como estratégia |
|---|---|---|---|
| [Hub](apps/hub/) | Laravel, React, Inertia | Planejado (P1.5, P5) | AGPL-3.0-or-later |
| [Engine](apps/engine/) | Python, FastAPI, pyHanko | Implementado (P1) | AGPL-3.0-or-later |
| [Desktop](apps/desktop/) | C#, .NET, CNG, PKCS#11 | Planejado (P2) | GPL-3.0-or-later |
| [Extension](apps/extension/) | TypeScript, WXT, MV3 | Planejada (P3) | GPL-3.0-or-later |
| [SDKs](packages/) e protocolo | PHP, TypeScript, OpenAPI, JSON Schema | Protocolo implementado (P0); SDKs planejados (P4, P7) | Apache-2.0 |
| [Bird ID](providers/birdid/) | PHP, OAuth2, REST | Planejado (P6) | AGPL-3.0-or-later |
| [Documentação](docs/) | Markdown, VitePress (planejado) | Em andamento | CC-BY-4.0 |

## Como começar

Ainda não há instalação para o usuário final. Desenvolvedores podem rodar as verificações de contrato e a suíte do Engine (e a API HTTP do Engine em ambiente de desenvolvimento isolado):

```bash
# Contratos do protocolo (Node.js >= 22.12, pnpm fixado em packageManager)
cd packages/protocol && pnpm install --frozen-lockfile && pnpm run check

# Engine (uv 0.13.10, Python 3.13.18 gerenciado, dependências travadas)
cd apps/engine && uv sync --locked && SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra
```

Consulte [apps/engine/README.md](apps/engine/README.md) para a API HTTP de desenvolvimento e os pré-requisitos de produção (Linux, isolamento por processo, TLS ou proxy reverso confiável, usuários distintos para Engine e Hub, limites de recursos e supervisão na implantação). Leia [SPEC.md](SPEC.md) v2.3.2, [AGENTS.md](AGENTS.md) e [ROADMAP.md](ROADMAP.md), referência canônica da ordem de implementação. Rascunho das notas de release: [docs/releases/v0.1.0.pt-BR.md](docs/releases/v0.1.0.pt-BR.md); [CHANGELOG.md](CHANGELOG.md); [gates de release](docs/release-gates.md).

## Segurança e governança

Chaves privadas e PIN não devem ser enviados ao backend: o Engine recebe só a assinatura bruta sobre o digest dos atributos assinados e a verifica antes da montagem. Autorizações devem ser vinculadas ao documento e certificado; essa camada (P1.5) ainda não foi construída. Sem telemetria obrigatória ou servidor central do mantenedor. Serviços externos e infraestrutura podem ter custos próprios.

Fundador e mantenedor inicial: Lucas Azevedo. Repositório pessoal inicialmente, com possibilidade de organização futura. Consulte [GOVERNANCE.md](GOVERNANCE.md). Copyright (c) 2026 Lucas Azevedo sobre o material original do SignPort, licenciado por caminho conforme [LICENSE](LICENSE): Engine, Hub, adaptador Bird ID e infraestrutura do núcleo AGPL-3.0-or-later; Desktop e Extension GPL-3.0-or-later; Protocol e SDKs Apache-2.0; documentação CC-BY-4.0. Textos oficiais em [LICENSES](LICENSES/); material de terceiros mantém seus próprios termos ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). Documentos da raiz são CC-BY-4.0 e a configuração genérica do repositório Apache-2.0; o [REUSE.toml](REUSE.toml) mapeia cada caminho e o registro da decisão é o [ADR-0001](docs/architecture/ADR-0001-license.md). Ainda não houve revisão jurídica profissional. SignPort não é marca registrada; veja [BRAND.md](BRAND.md) sobre como se referir ao projeto. O projeto não afirma homologação pelo ITI.

Contribuições pelo Developer Certificate of Origin (`git commit -s`, sem CLA); veja [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilidades devem ser relatadas em privado pelo [reporte privado do GitHub](https://github.com/lucasmazevedo/signport/security/advisories/new), conforme [SECURITY.md](SECURITY.md), nunca em issues públicas.
