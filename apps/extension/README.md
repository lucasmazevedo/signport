# apps/extension

Extensão SignPort para Chrome e Edge (WXT, Manifest V3, TypeScript). Licença: `GPL-3.0-or-later`. Plano: [P3](../../docs/plans/P3-browser-extension.md). Consulte AGENTS.md e SPEC.md na raiz.

## Estado (P3-D1)

Fundação apenas: service worker, popup de diagnóstico e transporte Native Messaging com `getVersion` e `getCapabilities` (protocolo 1). Não há content script, ponte de página, permissão de host, acesso a certificados, assinatura, confiança de instância nem publicação em loja. O manifesto pede só `nativeMessaging`.

Execução em navegador real **não realizada**: o Chrome for Testing para macOS arm64 foi reprovado na verificação de assinatura e o binário Linux não tem aprovação (P3-Q10, ver DEPENDENCIES.md). D1 não está totalmente validada. Edge real não foi testado. Compatibilidade com Chromium 111 é declarada no manifesto e nos alvos de build, sem verificação empírica.

## Pré-requisitos e comandos

Node 22.19.0 (distribuição oficial verificada) e pnpm 12.4.2. Nenhum script de ciclo de vida de dependência é executado.

```sh
pnpm install --frozen-lockfile
pnpm run deps:check      # consistência OFFLINE: lockfile, inventário registrado, package.json, política e grafo aprovado (não reverifica assinaturas)
pnpm run typecheck
pnpm run lint
pnpm test                # Vitest: transporte, fronteira interna, fixtures e golden, host sintético, runner (sem navegador), gate de dependências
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

## Teste em navegador (NÃO EXECUTADO)

`pnpm run test:browser` não executa nada sem uma identidade de navegador aprovada. Estado atual: **nenhuma** (`tests/browser/approved-browser.json` está vazio de propósito); o runner termina com 2 (não executado) ou 3 (bloqueado) e nunca inicia um navegador. Nenhum navegador foi baixado nem executado nesta etapa, e nenhum cenário de navegador conta como aprovado.

Antes do primeiro launch o runner exige, tudo falhando fechado: entrada aprovada completa (plataforma, versão, revisão, SHA-256 do arquivo, tamanho, digest da árvore extraída, executável), árvore extraída com digest igual ao aprovado (todos os arquivos, não só o executável; só arquivos regulares), `SIGNPORT_BROWSER_PATH` dentro dessa árvore e os artefatos sintéticos com o digest do `pnpm run evidence`. Os artefatos são verificados de novo depois da última execução. Um digest vindo de um primeiro download é fixação de identidade, não autenticação do publicador.

Cenários: 5 básicos mais os cenários dos fixtures canônicos (`tests/browser/fixtures.mjs`, matriz de aplicabilidade em `buildScenarios().matrix`) por alvo de build. Cobertura em Node desses mesmos cenários: `tests/unit/fixture-replay.test.ts`. Cobertura em navegador: zero até a execução autorizada. Os rótulos são "artefato com alvo Chrome (ou Edge) executado no Chrome for Testing": não são aceitação de Chrome nem de Edge de marca.

Isolamento de descoberta: dois perfis temporários independentes e simultâneos, o mesmo nome de host de teste, registro só em um; o outro deve dar `HOST_MISSING` e o host registrado não pode ser tocado. Isso mostra apenas essa propriedade, não é fronteira de segurança do sistema operacional: essa fronteira vem da máquina efêmera. O runner lista (somente leitura) os diretórios de registro dos navegadores instalados antes e depois. Limpeza: idempotente e limitada em tempo, também em SIGINT e SIGTERM; não há garantia após SIGKILL ou queda da máquina, que uma máquina efêmera cobre. Evidência: `.output/browser-evidence.json` (plataforma, versão, digests, argumentos de launch, resultados, isolamento, limpeza, contagens de passou, falhou, ignorado e bloqueado).

O launch usa `chromiumSandbox: true`; `--no-sandbox` é condição de parada. O ambiente do navegador é só `HOME`, `PATH` e `TMPDIR`.

## Limites

- Só `diagnose` e `capabilities` (sem parâmetros) compartilham uma troca em andamento: até 4 chamadores por operação, o excedente recebe `RATE_LIMITED` interno; sem fila, repetição, cache ou reuso de resultado já entregue. Remetente validado antes de entrar. Uma chamada `sendNativeMessage` que passa do prazo não é cancelável: novas chamadas únicas são recusadas até ela terminar de fato (o prazo libera o chamador, não o processo do host). Limite do D6: o worker pode ser reiniciado e perde essa memória.
- Prazo de 10 s por requisição. O limite de 262144 bytes mede a mensagem **re-serializada** entregue pelo navegador (a API não expõe o tamanho do quadro nativo) e roda antes de qualquer validador; valor que não serializa é tratado como grande demais.
- Textos de erro do navegador e do host nunca chegam à interface; só código do registro e mensagem fixa.

## CI

Job `extension` de `scaffold.yml`: Quick CI quando mudam `apps/extension/`, `packages/protocol/`, `apps/desktop/tests/golden/`, `tools/ci/` ou workflows; ou Targeted CI com escopo `extension` (só depois que o workflow estiver em `main`). Fora do Full Milestone CI. O step de navegador roda `tests/browser/run.mjs` sem navegador e exige o código 2 (NOT RUN): CI verde significa verificações estáticas, nunca validação de D1. A classificação do Quick CI falha fechada (`tools/ci/classify-diff.sh`). Execução em navegador numa máquina efêmera: ver DEPENDENCIES.md (proposta, não habilitada).
