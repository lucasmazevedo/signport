# Claude Code
@AGENTS.md

Leia SPEC.md e ROADMAP.md. Antes de editar um componente, leia seu AGENTS.md. As mesmas regras valem para subagentes. Não delegue publicação, ações destrutivas ou acesso a produção sem autorização.

## Orquestração de subagentes (específico do Claude Code)

AGENTS.md é a fonte canônica das regras; este bloco só cobre a delegação. Agentes em `.claude/agents/`:

| Agente | Uso |
|---|---|
| `repository-scout` | localizar arquivos, símbolos, testes e contratos (somente leitura) |
| `normative-analyst` | requisitos ICP-Brasil, RFC, ETSI, PAdES, CMS, X.509 e semântica temporal |
| `security-reviewer` | revisão de segurança do diff consolidado (sem editar) |
| `test-engineer` | testes direcionados, regressões e mutações em worktrees isolados |

- O agente principal é dono de arquitetura, código de produção, integração, documentação, Git e publicação. Só ele faz commit, push e operações de PR.
- Delegar apenas tarefas independentes com ganho real. Nada de subagente para uma leitura ou um comando, nem a mesma investigação para dois agentes.
- No máximo 3 subagentes simultâneos (2 com testes intensivos de CPU) e nenhum aninhamento (`.claude/settings.json`). Sem Agent Teams.
- Cada delegação leva só objetivo, arquivos, restrições, critérios de aceite e formato de retorno, mais as regras de segurança aplicáveis. Não enviar o histórico nem pedir releitura integral de SPEC, ROADMAP ou ADRs.
- Logs grandes ficam em arquivo; o retorno traz resumo, falhas e referências. Reutilizar resultados enquanto o código correspondente não mudar.
- Testes: direcionados durante o desenvolvimento; gate completo uma vez ao estabilizar (com `SIGNPORT_REQUIRE_OPENSSL=1` e `SIGNPORT_REQUIRE_LEGACY_ENGINE=1`); Protocol só se contratos mudarem; só mutações novas ou afetadas.
- Esta configuração é de desenvolvimento e nunca dependência operacional do Engine.
