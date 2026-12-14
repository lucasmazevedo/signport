# apps/extension

Extensão SignPort para Chrome e Edge (WXT, Manifest V3, TypeScript). Licença: `GPL-3.0-or-later`. Plano: [P3](../../docs/plans/P3-browser-extension.md). Consulte AGENTS.md e SPEC.md na raiz.

## Estado (P3-D1)

Fundação apenas: service worker, popup de diagnóstico e transporte Native Messaging com `getVersion` e `getCapabilities` (protocolo 1). Não há content script, ponte de página, permissão de host, acesso a certificados, assinatura, confiança de instância nem publicação em loja. O manifesto pede só `nativeMessaging`.

Execução em navegador real **não realizada**: o Chrome for Testing para macOS arm64 foi reprovado na verificação de assinatura e o binário Linux não tem aprovação (P3-Q10, ver DEPENDENCIES.md). D1 não está totalmente validada. Edge real não foi testado. Compatibilidade com Chromium 111 é declarada no manifesto e nos alvos de build, sem verificação empírica.

## Pré-requisitos e comandos

Node 22.19.0 (distribuição oficial verificada) e pnpm 12.4.2. Nenhum script de ciclo de vida de dependência é executado.

```sh
pnpm install --frozen-lockfile
pnpm run deps:check      # inventário de dependências e licenças igual ao lockfile (offline)
pnpm run typecheck
pnpm run lint
pnpm test                # Vitest: transporte, fronteira interna, fixtures e golden do protocolo, host sintético
pnpm run build           # artefatos candidate (.output/candidate)
pnpm run evidence        # oito builds: determinismo, equivalência candidate/synthetic, pacotes embutidos
pnpm run check:artifacts # depois de evidence: verificações e controles negativos nos quatro artefatos
```

Quando dependências mudarem, `node scripts/dependencies.mjs write` (usa rede) regenera o inventário.

## Modos de artefato

| Modo | Host nativo | Uso |
|---|---|---|
| `candidate` | `org.signport.nativehost` | artefato candidato; sem código de teste |
| `synthetic` | `org.signport.extensiontest` | só testes; nunca distribuído |

`SIGNPORT_ARTIFACT` escolhe o modo. A diferença permitida entre os dois é o nome do host. Só o build de desenvolvimento (`wxt build --mode development`) inclui a chave pública de identidade do P2-D10.

Os validadores são gerados dos schemas de `packages/protocol` em `src/generated/` (não versionado). O protocolo não é alterado aqui.

## Teste em navegador (não executado)

`pnpm run test:browser` exige `SIGNPORT_BROWSER_PATH` com um executável **já verificado** da revisão que o `playwright-core` fixa (Chrome for Testing 156.0.8078.4). Nada é baixado. Sem a variável, o comando termina com código 2.

Isolamento: o host sintético é registrado apenas em `<user-data-dir temporário>/NativeMessagingHosts`. O runner recusa começar se `org.signport.extensiontest` já existir em algum diretório de registro e compara esses diretórios antes e depois. Perfil temporário sozinho não prova isolamento: a prova é a própria execução, ainda pendente em macOS e Linux.

## Limites

- Uma troca nativa por operação; chamadas concorrentes compartilham o resultado. Sem fila, repetição ou persistência.
- Prazo de 10 s por requisição; mensagem de até 262144 bytes.
- Textos de erro do navegador e do host nunca chegam à interface; só código do registro e mensagem fixa.

## CI

Job `extension` de `scaffold.yml`: Quick CI quando mudam `apps/extension/`, `packages/protocol/`, `apps/desktop/tests/golden/`, `tools/ci/` ou workflows; ou Targeted CI com escopo `extension` (só depois que o workflow estiver em `main`). Fora do Full Milestone CI. A execução em navegador aparece como aviso `NOT RUN`.
