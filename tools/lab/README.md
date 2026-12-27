<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# D5-LAB no Windows 11

Uma assinatura de ponta a ponta pelo navegador com dados sintéticos (ADR-0024). **Ainda não executado em Windows.**
Nunca use certificado, documento ou conta reais.

## Uma vez no computador
Git, Docker Desktop (contêineres Linux), Node 22, pnpm 12, Chrome ou Edge e o SDK .NET do projeto em
`apps\desktop\.dotnet` (o `check` informa a versão). Portas 443, 8880 e 8025 livres. Sem privilégio de administrador.

## Execução (PowerShell, dentro de `tools\lab`)
```powershell
.\lab.ps1 check        # pré-requisitos
.\lab.ps1 up           # serviços, instalação, chaves e PKI sintética (baixa imagens e dependências)
.\lab.ps1 accounts     # você digita a senha das duas contas
.\lab.ps1 desktop      # você digita CONFIAR e confirma o aviso do Windows
.\lab.ps1 health       # todos os componentes respondem
.\lab.ps1 extension    # deixe aberto; carregue a extensão num perfil novo do navegador
.\lab.ps1 collect -Pdf <PDF baixado>   # em outro terminal
.\lab.ps1 down         # remove registro, certificados, chave, confiança e contêineres
```
Na extensão, adicione a origem `https://localhost` e conceda o acesso pedido. Siga `etapas.md`.

## O que muda no Windows, só para o seu usuário, até `down`
- Uma autoridade TLS de laboratório em `CurrentUser\Root`. A chave dela nunca é gravada: só valida o certificado de
  `localhost` emitido na criação. O Windows pede confirmação; o script não a contorna.
- Raiz e intermediária sintéticas em `CurrentUser\CA` (não dão confiança) e um certificado de assinatura com chave não
  exportável em `CurrentUser\My`.
- O registro do host de aceitação (ADR-0023), válido por 12 horas.

## Limites
O marcador `OU=SIGNPORT-SYNTHETIC` evita engano, não é controle: quem emite certificados consegue marcá-los. O
isolamento vem da PKI própria do laboratório, do host fixado num certificado e do emissor `https://localhost`. O
resultado vale sob a PKI sintética do laboratório; não é conformidade ICP-Brasil nem validade legal.
