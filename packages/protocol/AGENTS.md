# packages/protocol

Leia ../../AGENTS.md quando estiver dois níveis abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `Apache-2.0`.

OpenAPI 3.1 / JSON Schema 2020-12. Fonte canônica de DTOs, erros e mensagens Native Messaging. Versionar incompatibilidades; fixtures sintéticas e testes cross-language. Não inventar contrato Bird ID.

Estado: P0 em revisão. Comandos (Node.js >= 22.12, pnpm):

- `pnpm install --frozen-lockfile`
- `pnpm run check` — Redocly lint e testes de contrato Vitest
- `pnpm run fixtures:crypto` — regenera vetores sintéticos (chaves efêmeras, nunca gravadas)

Regras: schemas fechados (`additionalProperties: false`); todo caso negativo tem `reason`; nenhum dado real; não renomear campos de digest; mudanças incompatíveis exigem nova versão (ver README).

API pública do Hub (MVP-3): `openapi/hub-public.v1.yaml` e `schemas/v1/hub/` com fixtures em `fixtures/v1/hub/`; só credencial bearer, sem cookie nem CORS; operações ainda não implementadas ficam marcadas `planned-part-b`; nenhum exemplo contém credencial funcional ou parecida. `tests/hub-public.test.mjs` fixa rotas, escopos e erros.

Protocolo 2 e ponte de página (P3-D2): arquivos novos em `schemas/v1/native/protocol-2/` e `schemas/v1/bridge/`; os arquivos do protocolo 1 não mudam (`tests/protocol-2.test.mjs` fixa o hash normalizado de cada um). `getVersion` existe só no protocolo 1; o protocolo 2 não cria código de erro. Operações de confiança nunca entram no envelope da página.
