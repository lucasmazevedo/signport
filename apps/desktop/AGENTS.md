# apps/desktop

Leia ../../AGENTS.md quando estiver dois níveis abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `GPL-3.0-or-later`.

.NET 10 LTS / C# / Windows CNG/CAPI / PKCS11Interop fallback / WPF consentimento. Native Messaging stdio, limites de mensagem, logs stderr. Validar JWS e consumir nonce atomicamente antes de assinar; sem listener localhost. xUnit, SoftHSM e hardware real; não armazenar PIN.

Mensagens conforme `packages/protocol/schemas/v1/native/`; autorização conforme `schemas/v1/authorization/` e consumo em `POST /api/v1/local/authorizations/consume` (P1.5). Ordem obrigatória em `claims.schema.json`: rejeitar membros JSON duplicados, ES256/R||S apenas, chave do armazenamento local vinculada à instalação, hash JCS do manifesto antes de exibir consentimento, exibir exatamente o manifesto assinado, consumo online confirmado antes da chave (`AUTHORIZATION_CONSUME_FAILED` aborta sem assinar), `SignHash()` e nunca `SignData()`. Vetores em `fixtures/v1/crypto/`. Negociação via `getVersion` (SPEC §8.4). Instalador: WiX Toolset/MSI, sujeito à validação dos termos da versão.

Estado: D5 aceita em evidência automatizada; D3, D4 e D6 integradas e não aceitas; a lista de módulos PKCS#11 do produto é vazia; `StageGates.OperationalSigning = false` e o host não compõe assinador (falta evidência A1/A3 real e de foco/PIN no Windows 11). Não abrir o gate sem decisão do mantenedor. Comandos em `README.md`; SDK fixado por `tools/ci/install-dotnet.sh`, sempre com `. eng/env.sh`. Restore em modo bloqueado; única dependência NuGet de produto: `Pkcs11Interop`; qualquer pacote novo exige aprovação e registro em `DEPENDENCIES.md`. Não desligar a verificação de assinatura do NuGet. Só `SigningKeys.cs` e `Pkcs11Keys.cs` abrem chave privada; nenhum `SignData`, export, PIN (o único `C_Login` leva PIN nulo) ou retry.

Ações de confiança do navegador (P3-D2, protocolo 2; exceção do plano P3 §6.3 autorizada em 18/12/2026): `TrustActions` só consulta (`getTrustStatus`) e remove uma instalação inteira (`removeTrust`) com janela nativa, sem bloqueio durante a janela e com nova correspondência exata do registro sob o bloqueio de escrita. O caminho do navegador nunca referencia `TrustProvisioner`, `TrustCommandLine`, rede nem impressões digitais (`ArchitectureTests`); só `TrustProvisioner` e `TrustActions` gravam o armazenamento. Mudar isso exige autorização própria (D2b trata a revogação de operações em andamento).
