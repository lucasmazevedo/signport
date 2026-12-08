# apps/engine — SignPort Engine

Licença planejada: `AGPL-3.0-or-later`. Serviço privado (SPEC §7, ADR-0014). Consulte AGENTS.md e SPEC.md na raiz.

**Estado: P1 E0–E7b concluídas; E7c (validação normativa ICP-Brasil) em desenvolvimento.** Assinatura PAdES interrompida com assinante externo, persistente e recuperável (E0–E4); relatórios de validação cifrados com cadeia, revogação offline/online controlada (E5) e assinaturas incrementais (E6); fundação de políticas ICP-Brasil e geração AD-RB 1.3 (E7a/E7b); avaliação normativa AD-RB 1.3 por assinatura e identificação estrutural do titular PF (E7c, plano em `docs/plans/P1-E7c-normative-validation.md`). Ainda **não** há confiança temporal (carimbos), interoperabilidade externa (E8) nem API HTTP (E9). Não usar em produção; nenhuma conformidade ou homologação ICP-Brasil é declarada.

O bundle de confiança `icp-brasil` é montado pelo operador, sem rede, a partir dos certificados AC Raiz obtidos no canal oficial do ITI; somente âncoras fixadas no build são aceitas e os arquivos oficiais não entram no Git:

```bash
uv run --locked python -m signport_engine.policies.icp_brasil.trust_bundle --out /abs/dir --version AAAA.MM raiz-v5.crt raiz-v12.crt
# imprime o SHA-256 do manifesto para ENGINE_TRUST_BUNDLE_SHA256; ENGINE_TRUST_BUNDLE_DIR=/abs/dir
```

```bash
uv sync --locked
SIGNPORT_REQUIRE_OPENSSL=1 uv run --locked pytest -ra
```
