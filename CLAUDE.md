# Claude Code
@AGENTS.md

Leia SPEC.md e ROADMAP.md. Antes de editar um componente, leia seu AGENTS.md. As mesmas regras valem para subagentes. Não delegue publicação, ações destrutivas ou acesso a produção sem autorização.

## Orquestração de subagentes (específico do Claude Code)

AGENTS.md é a fonte canônica das regras; este bloco só cobre a delegação. Detalhes, garantias efetivas e limitações em `docs/agent-workflow.md` (decisões AW-D01..AW-D12). Agentes em `.claude/agents/`:

| Agente | Modelo | Uso | Ferramentas |
|---|---|---|---|
| `repository-scout` | haiku | localizar arquivos, símbolos, testes e contratos | Read, Glob, Grep |
| `normative-analyst` | sonnet | requisitos ICP-Brasil, RFC, ETSI, PAdES, CMS, X.509 e semântica temporal | + WebFetch, WebSearch |
| `signport-architect` | opus | fronteiras de etapa, transações PostgreSQL, locks, fencing, máquinas de estado, isolamento de tenant | Read, Glob, Grep |
| `signport-supply-chain` | sonnet | lockfiles, licenças, proveniência, atestações e insumos de imagem (só inspeção) | + WebFetch |
| `security-reviewer` | opus | revisão independente do diff ou desenho consolidado (sem editar nem executar) | Read, Glob, Grep |
| `test-engineer` | sonnet | desenho e escrita de testes atribuídos, desenho de mutações, diagnóstico | + Edit/Write só em raízes de teste |

- O agente principal (orquestrador) é dono de arquitetura, código de produção, integração, documentação, Git e publicação. Só ele executa comandos, faz commit, push e operações de PR, e somente com autorização explícita. Recomendação ou consenso de subagentes não é aprovação nem evidência.
- Toda delegação leva o envelope de `docs/agent-workflow.md` §3: tarefa, papel, SHA de base, etapa atual e concluídas, autorização vigente, escopo e arquivos, referências, operações permitidas e proibidas, evidência esperada e retorno no formato da skill `signport-handback`. Não enviar o histórico nem pedir releitura integral de SPEC, ROADMAP, ADRs ou do plano.
- Delegar apenas tarefas independentes com ganho real. Nada de subagente para uma leitura ou um comando, nem a mesma investigação para dois agentes.
- No máximo 3 subagentes simultâneos (2 com testes intensivos de CPU) e nenhum aninhamento. Sem Agent Teams, forks, agentes de plugin ou agentes embutidos genéricos (negados em `.claude/settings.json`), sem memória persistente de agente.
- Imposição efetiva: listas `tools`, guard `.claude/hooks/subagent-guard.sh` (subagentes sem shell, MCP ou delegação; `test-engineer` grava só arquivos comuns em `apps/engine/tests/`, `packages/protocol/tests/` e `tests/`, sem symlinks, e nunca em bootstrap, configuração ou instruções de teste) e regras `permissions` do projeto. Regras de Bash cobrem só as formas listadas; a proteção de branch e a política de autorização continuam sendo a fronteira real. Testes escritos por agentes executam código quando o orquestrador os roda: revisar o diff antes de executar. Se o guard ficar indisponível, toda ferramenta é bloqueada; recuperar pelo terminal conforme `docs/agent-workflow.md` §4, sem desativar o hook.
- Logs grandes ficam em arquivo; o retorno traz resumo, falhas e referências. Reutilizar resultados enquanto o SHA de base não mudar.
- Testes: direcionados durante o desenvolvimento; gate completo uma vez ao estabilizar (com `SIGNPORT_REQUIRE_OPENSSL=1` e `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`); Protocol só se contratos mudarem; só mutações novas ou afetadas. Guard: `python3 -I -m unittest discover -s .claude/hooks/tests -v` (também no job `check` da CI).
- A ordem numérica das etapas do plano P1.5 (§19) é a autoridade; cada etapa exige autorização própria. Status no plano é histórico.
- Esta configuração é de desenvolvimento e nunca dependência operacional do Engine.
