# apps/extension

Extensão SignPort para Chrome e Edge (WXT, Manifest V3, TypeScript). Licença: `GPL-3.0-or-later`. Plano: [P3](../../docs/plans/P3-browser-extension.md). Consulte AGENTS.md e SPEC.md na raiz.

## Estado (P3-D5, repasse de `signHash`)

A ponte repassa `signHash` ao host (ADR-0023), no protocolo 2: a origem é a do navegador, os demais campos e a autorização seguem sem ser lidos ou guardados. Valem os mesmos limites da seleção (uma janela nativa por aba e origem, seleção ou assinatura; 5 s de espera também após PIN cancelado; revogar o site fecha a porta). O worker só entrega a assinatura da mesma tentativa, certificado e algoritmo pedidos, e nunca reenvia: `TIMEOUT` ou desconexão deixam o resultado desconhecido. A recusa em outra aba não interrompe uma assinatura já pedida ao host. Limite conhecido: a espera é de 360 s e a digitação do PIN não tem prazo; além disso a porta fecha com a autorização possivelmente já consumida e sem assinatura. Quem decide é o host. O produto continua com o gate de assinatura fechado e responde `DRIVER_UNAVAILABLE`; o host sintético de aceitação ainda não existe. Não exercitado com o Desktop real nem em navegador real.

## Estado (P3-D4, etapa 4)

Ponte de página para origem aprovada: `detect` e `selectCertificate` (`src/lib/carrier.ts` na página, `src/lib/bridge.ts` no worker). O script registrado por origem passa a ser `bridge.js`; o que a seção P3-D3 diz sobre script inerte e ausência de ponte vale só até essa etapa. A origem vem do navegador; a autorização do Hub segue para o host sem ser lida. Uma seleção por aba e origem, 5 s de espera por origem após recusa ou timeout, no máximo 8 pedidos (4 por origem), sem fila nem repetição. Revogar o site fecha a porta e cancela a janela. Nesta etapa `signHash` ainda não era oferecido. O Desktop atende `selectCertificate` desde o #113 quando as ações de confiança existem; um host sem o serviço responde `DRIVER_UNAVAILABLE`. A comunicação com o Desktop real ainda não foi exercitada. Sem campanha em navegador real para esta etapa.

## Estado (P3-D3)

**P3-D3 (conexão, diagnóstico e confiança; em desenvolvimento, validação sintética em nível Node; sem aceite formal).** Além do diagnóstico do D1, a extensão tem uma **página de opções em português** (`options.html`, em aba) onde uma pessoa: vê se o SignPort Desktop está instalado, disponível e compatível; informa o endereço exato de um site (HTTPS, sem curingas, credenciais, caminho, endereço IP; porta faz parte da identidade); verifica se o Desktop reconhece o site; **libera o acesso do navegador a esse único site, em um clique separado** (só um gesto do usuário pode pedir a permissão); lista os sites conectados; e desconecta um site, com remoção da confiança no Desktop mediante a **janela de confirmação nativa** do próprio Desktop.

Limites que não mudam: a extensão **nunca adiciona confiança**, nunca executa `trust add`/`add-key`/`migrate`/`recover`, nunca registra o host e nunca escolhe o issuer por conta própria (a inscrição de uma instalação continua sendo do operador, pela linha de comando). Não há ponte de página, certificados nem assinatura (D4 e D5). O script de conteúdo registrado por origem aprovada é **inerte**: não escuta, não envia e não lê nada. O manifesto passa a pedir `storage`, `scripting` e `optional_host_permissions: ["https://*/*"]` (nada é concedido na instalação); nada além disso.

- **P3-Q13:** só nomes DNS são aceitos em qualquer artefato construído (`candidate` e `synthetic`, que diferem apenas no nome do host); `localhost` só numa execução de desenvolvimento da ferramenta (`wxt`); nenhum build aceita endereço IP nem outros nomes de loopback. A verificação de artefatos exige que os dois artefatos carreguem a política que recusa `localhost`.
- **Revogação** (ordem do plano P3 §6): para novas requisições (apaga a aprovação), encerra portas pendentes, desregistra o script e remove a permissão, e só então pede ao Desktop que remova o registro dele. O lado da extensão fica revogado qualquer que seja a resposta; se o Desktop não for alcançado ou a pessoa recusar, a tela diz que o registro nativo continua. A mensagem sobre a garantia segue o ADR-0019: a remoção vale para as próximas operações e não desfaz assinaturas já feitas ou entregues.
- **Reconciliação** (instalação, atualização, início, mudança de permissão): uma permissão removida fora da extensão apaga a aprovação (conceder de novo no navegador não a revive), registros órfãos saem, registros ausentes de aprovações íntegras são refeitos, e um estado ilegível remove todos os registros.
- Nenhuma capacidade de D4 ou D5 foi antecipada. **Experimentos de concessão em Chrome e Edge** (porta, subdomínios, reinício, atualização, `sender.origin`) **não foram executados**: dependem do ambiente protegido `browser-runtime`; se uma concessão se mostrar mais ampla que a porta pedida, o estágio para (plano P3 §4).

## Estado (P3-D1)

Fundação apenas: service worker, popup de diagnóstico e transporte Native Messaging com `getVersion` e `getCapabilities` (protocolo 1). Não há content script, ponte de página, permissão de host, acesso a certificados, assinatura, confiança de instância nem publicação em loja. O manifesto pede só `nativeMessaging`.

Contrato de erro do popup: cada falha mostra o código do registro, a mensagem fixa e a **origem** (`host` ou `extension`). A origem é derivada só na fronteira confiável do transporte (resposta do host que passou no schema e na correlação de `requestId`); nunca vem de campo enviado pelo host ou pela página. `RATE_LIMITED` e o `INTERNAL_ERROR` local são resultados locais popup↔worker: não são `NativeError` canônicos, não são encaminhados a nenhuma página e a decisão de como o D2 os exporia ainda não foi tomada.

Validação sintética de desenvolvimento **aceita** (P3-D1, 16/12/2026): campanha Chromium real em runner efêmera, smoke 3/3 e 146 de 146 cenários, no Chrome for Testing 156.0.8078.4 (linux64, revisão Playwright 1248). Os alvos Edge rodam como artefato com alvo Edge **no Chrome for Testing**: Edge de marca não foi exercitado e Compatibilidade com Chromium 111 continua declarada no manifesto sem verificação empírica. A identidade é fixada por hash (identity pinning), não é autenticação do publicador. Isto não é aceitação formal do P3 (bloqueada até o P2), nem aceitação operacional, nem autorização de produção.

## Pré-requisitos e comandos

Node 22.19.0 (distribuição oficial verificada) e pnpm 12.4.2. Nenhum script de ciclo de vida de dependência é executado.

```sh
pnpm install --frozen-lockfile
pnpm run deps:check      # consistência OFFLINE: lockfile, inventário registrado, package.json, política e grafo aprovado (não reverifica assinaturas)
pnpm run typecheck
pnpm run lint
pnpm test                # Vitest: transporte, fronteira interna, fixtures e golden, host sintético, runner (sem navegador), gate de dependências
pnpm run build           # artefatos candidate (.output/candidate)
pnpm run evidence        # oito builds: determinismo, equivalência candidate/synthetic, pacotes embutidos; deixa só .output/evidence-pending.json
pnpm run mutate         # mutações das verificações do D3 (cada mutante deve derrubar seus testes; fontes restauradas); --check só confere as âncoras
pnpm run check:artifacts # depois de evidence: verificações e controles negativos nos quatro artefatos; só se tudo passar publica .output/evidence.json
```

Quando dependências mudarem, `node scripts/dependencies.mjs write` (usa rede) regenera o inventário.

## Modos de artefato

| Modo | Host nativo | Uso |
|---|---|---|
| `candidate` | `org.signport.nativehost` | artefato candidato; sem código de teste |
| `synthetic` | `org.signport.extensiontest` | só testes; nunca distribuído |

`SIGNPORT_ARTIFACT` escolhe o modo. A diferença permitida entre os dois é o nome do host. Só o build de desenvolvimento (`wxt build --mode development`) inclui a chave pública de identidade do P2-D10.

Os validadores são gerados dos schemas de `packages/protocol` em `src/generated/` (não versionado). O protocolo não é alterado aqui.

### Host sintético de aceitação (ADR-0023)

Só no servidor de desenvolvimento (`wxt`; `wxt build` e `wxt zip`, em qualquer modo, ignoram a variável), `SIGNPORT_ACCEPTANCE_HOST=1` faz a extensão falar com `org.signport.syntheticacceptance`, o executável de teste de `apps/desktop/tests/SignPort.AcceptanceHost`.

## Teste em navegador (campanha sintética, só em CI)

`pnpm run test:browser` não executa nada sem uma identidade de navegador aprovada e sem o ambiente isolado da campanha. `tests/browser/approved-browser.json` contém exatamente uma entrada: Chrome for Testing 156.0.8078.4 linux64, revisão 1248, SHA-256 do arquivo `43fd31766c7533a02dda2ded5ad50c2f861cd5400be7509c0abad71129f79d79`, 200345244 bytes, digest da árvore `802495a348194f4f20253153737c702171749ebbd94f01b1b5e7f858fc44bafb` (301 arquivos). Localmente (macOS, sem navegador) o runner termina com 2 (não executado) ou 3 (bloqueado) e nunca inicia um navegador. A execução real acontece só no workflow `Browser campaign`, em runner efêmera, sob supervisor root; o trabalho de execução fica atrás do ambiente protegido `browser-runtime` (revisor obrigatório: o mantenedor).

Antes do primeiro launch o runner exige, tudo falhando fechado: entrada aprovada completa (plataforma, versão, revisão, SHA-256 do arquivo, tamanho, digest da árvore extraída, executável), árvore extraída com digest igual ao aprovado (todos os arquivos, não só o executável; só arquivos regulares), `SIGNPORT_BROWSER_PATH` dentro dessa árvore e os artefatos sintéticos com o digest do `pnpm run evidence`. Os artefatos são verificados de novo depois da última execução. Um digest vindo de um primeiro download é fixação de identidade, não autenticação do publicador.

Política de configuração: sem nenhuma variável de navegador o runner termina com 2 (NÃO EXECUTADO); qualquer configuração parcial (só `SIGNPORT_BROWSER_PATH`, só `SIGNPORT_BROWSER_DIR`, valor vazio, só `SIGNPORT_BROWSER_ARCHIVE`) é uma execução pedida que não pode começar: termina com 3 (BLOQUEADO), nunca como pulo intencional. O cenário `timeout` deixa uma chamada nativa sem resolução no worker (o transporte então recusa diagnósticos com `RATE_LIMITED`); por isso roda por último, sozinho, em perfil próprio que é fechado depois. O driver desliga os manipuladores de sinal do Playwright (`handleSIGINT/SIGTERM/SIGHUP: false`): quem trata sinais e a limpeza é o runner, que registra o descarte do navegador antes de aguardar o launch (um navegador que termina de subir depois de uma interrupção é fechado antes de remover o diretório; se não terminar no prazo, a falha é reportada). A versão vem de `context.browser()?.version()`. A árvore do navegador é verificada de novo depois da execução; mudança invalida a evidência. O trace do host sintético registra, por requisição, só ação, `requestId` e `valid` (passou no schema de requisição); `valid` diferente de `true` reprova o cenário.

Contagem: 68 cenários Node (fixtures) e 66 linhas de matriz (28 aplicáveis, 38 excluídas); por alvo 5 básicos + 68 = 73; 146 cenários de navegador (2 alvos × 73). Resultado registrado (execução 49720209115, repetida no head final em 49720963876): **146 passaram, 0 falharam, 0 ignorados, 0 bloqueados**; smoke 3 de 3.

Cenários: 5 básicos mais os cenários dos fixtures canônicos (`tests/browser/fixtures.mjs`, matriz de aplicabilidade em `buildScenarios().matrix`) por alvo de build. Cobertura em Node desses mesmos cenários: `tests/unit/fixture-replay.test.ts`. Cobertura em navegador: 146 de 146 na campanha sintética. Os rótulos são "artefato com alvo Chrome (ou Edge) executado no Chrome for Testing": não são aceitação de Chrome nem de Edge de marca.

Isolamento de descoberta: dois perfis temporários independentes e simultâneos, o mesmo nome de host de teste, registro só em um; o outro deve dar `HOST_MISSING` e o host registrado não pode ser tocado. Isso mostra apenas essa propriedade, não é fronteira de segurança do sistema operacional: essa fronteira vem da máquina efêmera. O runner lista (somente leitura) os diretórios de registro dos navegadores instalados antes e depois. Limpeza: idempotente e limitada em tempo, também em SIGINT e SIGTERM; não há garantia após SIGKILL ou queda da máquina, que uma máquina efêmera cobre. Evidência: `.output/browser-evidence.json` (plataforma, versão, digests, argumentos de launch, resultados, isolamento, limpeza, contagens de passou, falhou, ignorado e bloqueado).

O launch usa `chromiumSandbox: true`; `--no-sandbox` é condição de parada. O ambiente do navegador é só `HOME`, `PATH` e `TMPDIR`.

## Verificação de artefatos

`check:artifacts` aplica 81 controles negativos por artefato (53 + 22 + 6 desta rodada). Além das listas anteriores, recusa `sendBeacon`, `EventSource`, `WebTransport`, `RTCPeerConnection`, `Image`, elementos de rede por `createElement`, `window.open`, atribuição a `location`, `Function` por `constructor`, e cadeias de texto em temporizadores via `call`/`apply`/`Reflect.apply`. Verifica os **pontos de chamada**: o primeiro argumento de `connectNative`/`sendNativeMessage` deve ser o nome aprovado do artefato (candidate `org.signport.nativehost`, synthetic `org.signport.extensiontest`) ou um identificador repassado; literal diferente, valor calculado ou ausente reprova; a API nativa referenciada sem chamada direta reprova; a opção `host` do transporte deve ser a única constante aprovada. Um argumento identificador só é aceito se resolver (escopo de função e de bloco, com sombreamento) para a constante do host aprovado, para a opção `host` do transporte ou para o primeiro parâmetro do adaptador `connectNative`/`sendNativeMessage`; um `const h = "com.evil"`, um parâmetro qualquer ou um global não resolvido reprovam. Uma propriedade `host` ao lado de `...spread`, ou com texto literal, reprova. Não é analisador de fluxo de dados. Limite: análise estática é tripwire, não prova; nomes montados em tempo de execução ou código ofuscado não são reconhecidos. A barreira real é a CSP do MV3, o manifesto restrito e a lista de arquivos.

## Evidência de build

`evidence.json` só existe depois de campanha de build completa **e** verificação de artefatos aprovada (`status: "complete"`, com `artifactChecks` por artefato). Uma campanha ou verificação que falha (ou que cai) remove `evidence.json` e `evidence-pending.json`; evidência de execução anterior nunca sobrevive. O runner de navegador só usa um registro completo e válido; qualquer outro é tratado como ausente (todos os digests de artefato aparecem como divergentes). O digest sozinho não prova que a campanha terminou: o registro como um todo é validado (`scripts/evidence.mjs`). Os testes de ciclo que dependem de `.output` são ignorados quando ele não existe (por exemplo no CI antes do `pnpm run evidence`).

## Limites

- Só `diagnose` e `capabilities` (sem parâmetros) compartilham uma troca em andamento: até 4 chamadores por operação, o excedente recebe `RATE_LIMITED` interno; sem fila, repetição, cache ou reuso de resultado já entregue. Remetente validado antes de entrar. Uma chamada `sendNativeMessage` que passa do prazo não é cancelável: novas chamadas únicas são recusadas até ela terminar de fato (o prazo libera o chamador, não o processo do host). Limite do D6: o worker pode ser reiniciado e perde essa memória.
- Prazo de 10 s por requisição. O limite de 262144 bytes mede a mensagem **re-serializada** entregue pelo navegador (a API não expõe o tamanho do quadro nativo) e roda antes de qualquer validador; valor que não serializa é tratado como grande demais.
- Textos de erro do navegador e do host nunca chegam à interface; só código do registro e mensagem fixa.

## CI

Job `extension` de `scaffold.yml`: Quick CI quando mudam `apps/extension/`, `packages/protocol/`, `apps/desktop/tests/golden/`, `tools/ci/` ou workflows; ou Targeted CI com escopo `extension` (só depois que o workflow estiver em `main`). Fora do Full Milestone CI. O step `deps:check` exige o código de saída 0 **e** a linha de conclusão exata (`tools/ci/require-completion.sh`): protege só contra um gate que sai 0 sem executar; não autentica nada. O step de navegador roda `tests/browser/run.mjs` sem navegador e exige o código 2 (NOT RUN): CI verde significa verificações estáticas, nunca validação de D1. A classificação do Quick CI falha fechada (`tools/ci/classify-diff.sh`). Execução em navegador numa máquina efêmera: ver DEPENDENCIES.md (proposta, não habilitada).

## P3-D3 browser scenarios (not yet executed)

`tests/browser/d3-scenarios.mjs` holds the options-page scenarios (26 automatic and 13 that need a browser-granted permission, per target), counted apart from the 146 D1 regression scenarios and reported by suite (`d3-permissions`, `d3-onboarding`, `d3-revocation`, `d3-reconciliation`). The granted tier runs only if the browser is observed to grant the access request; otherwise it is listed as unavailable and the campaign is reported incomplete. Seven properties need a person in a branded browser and are listed, never executed. See `docs/plans/P3-D3-browser-validation.md`. Zero of these scenarios have run in a browser so far.
