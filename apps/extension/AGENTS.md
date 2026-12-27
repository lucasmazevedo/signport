# apps/extension

Leia ../../AGENTS.md quando estiver dois níveis abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `GPL-3.0-or-later`.

TypeScript / WXT / Manifest V3 / React opcional (não usado em D1). Permissões mínimas, instâncias confiáveis, ponte por origem autorizada, permissões opcionais e revogação. Não confiar em payload da página. Não expor signHash genérico. Vitest / Playwright. Testar Chrome e Edge e políticas das lojas.

Mensagens conforme `packages/protocol/schemas/v1/native/` (protocolo 1). Negociar com `getVersion` antes de outros comandos e reportar `VERSION_UNSUPPORTED` com as listas de versões; nunca falhar silenciosamente (SPEC §8.4).

## P3-D5

`signHash` é repassado só pela ponte de página, preso à autorização do Hub e à origem do navegador (ADR-0023); o worker não lê, não guarda e não reenvia. Nada de assinatura fora disso.

## P3-D3

Estado: conexão, diagnóstico e confiança (plano P3 §7, D3). Página de opções em português; aprovação por origem exata (`src/lib/origin.ts`, P3-Q13); o worker é o único dono do estado (`src/lib/manager.ts`) e do transporte nativo; a página de opções só pergunta (mensagens aceitas apenas dela, `managementOperation`). Protocolo 2 só para `getTrustStatus` e `removeTrust`; o diagnóstico do popup continua no protocolo 1. Nunca adicionar confiança, migrar, recuperar ou registrar host a partir da extensão; o script de conteúdo é só a ponte de página da D4 etapa 4 (transporta, não decide, não lê a página). Qualquer permissão nova, listener externo, `host_permissions` ou ampliação de operações exige autorização da etapa. Antes de entregar: `pnpm run mutate` além dos comandos do D1.

## P3-D1

Estado: fundação (plano P3 §7). Somente `getVersion` e `getCapabilities`; permissão única `nativeMessaging`. Ampliar operações, permissões, listeners externos ou content scripts exige autorização da etapa correspondente.

Comandos e isolamento: README.md. Antes de entregar: `pnpm run deps:check`, `typecheck`, `lint`, `test`, `evidence`, `check:artifacts`. Nunca registrar o host sintético fora do user-data-dir temporário, usar o host SignPort real em testes de D1, baixar navegador sem aprovação ou editar `packages/protocol`, `apps/desktop` e Hub/Engine a partir desta área. UI em HTML simples; React não está aprovado.
