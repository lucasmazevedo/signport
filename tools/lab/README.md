<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# D5-LAB no Windows 11

Uma assinatura de ponta a ponta pelo navegador, só com dados sintéticos (ADR-0024). **A jornada ainda não foi executada
em Windows.** Nunca use certificado, documento ou conta reais.

## 1. Pré-requisitos (uma vez)
| Item | Versão |
|---|---|
| Windows 11 x64, PowerShell 5.1 (já vem) | |
| Git | atual |
| Docker Desktop, contêineres Linux | atual |
| Node | 22 |
| pnpm | 12.4.2 |
| Chrome ou Edge | atual |
| SDK .NET do projeto em `apps\desktop\.dotnet` | a de `apps\desktop\global.json` |

Portas 443, 8880 e 8025 livres. Os passos abaixo não pedem administrador (a instalação do Docker Desktop pede).

SDK, em um PowerShell **na raiz do clone** (o instalador fica fora do clone, que precisa continuar limpo):
```powershell
Set-ExecutionPolicy -Scope Process Bypass
Invoke-WebRequest https://dot.net/v1/dotnet-install.ps1 -OutFile "$env:TEMP\dotnet-install.ps1"
& "$env:TEMP\dotnet-install.ps1" -Version 10.0.116 -InstallDir "$PWD\apps\desktop\.dotnet"
```

## 2. Instalação e inicialização (PowerShell, em `tools\lab`)
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\lab.ps1 check       # pré-requisitos
.\lab.ps1 up          # serviços, instalação, chaves e PKI sintética; baixa imagens e dependências
.\lab.ps1 accounts    # cria as duas contas e mostra as senhas geradas
.\lab.ps1 desktop     # digite CONFIAR e confirme o aviso do Windows
.\lab.ps1 health      # todos os componentes respondem
.\lab.ps1 extension   # deixe esta janela aberta
```

## 3. Contas e endereços
| Conta | Papel |
|---|---|
| `remetente@signport.test` | envia o documento |
| `signatario@signport.test` | assina |

Senhas: geradas a cada laboratório, em `%USERPROFILE%\signport-lab\credenciais.txt`; somem no `down`.

| Endereço | O que é |
|---|---|
| https://localhost/entrar | aplicação |
| http://127.0.0.1:8025 | caixa de e-mail do laboratório |

## 4. Roteiro da assinatura
1. No navegador, **crie um perfil novo**. Em `chrome://extensions` (ou `edge://extensions`), ligue o modo de
   desenvolvedor, "Carregar sem compactação", escolha a pasta `...-dev` que o `extension` mostrou.
2. Nas opções da extensão, adicione a origem `https://localhost` e conceda o acesso pedido.
3. Entre como remetente, envie `%USERPROFILE%\signport-lab\documentos\documento-sintetico.pdf` e peça a assinatura de
   `signatario@signport.test`.
4. Abra o convite na caixa de e-mail, saia do remetente e entre como signatário.
5. "Selecionar certificado": na janela do SignPort, escolha **TITULAR SINTETICO DE TESTE**.
6. Assine e aprove a janela de consentimento.
7. Aguarde "assinado", visualize e baixe o PDF.
8. Em outro PowerShell, em `tools\lab`:
   `Set-ExecutionPolicy -Scope Process Bypass; .\lab.ps1 collect -Pdf <caminho do PDF baixado>`.

Anote cada etapa em `etapas.md` (cópia na pasta de evidências).

## 5. Diagnóstico
`.\lab.ps1 diagnose` mostra contêineres, portas, certificados do laboratório e as últimas linhas dos serviços. As linhas
não devem ter segredos, mas confira antes de compartilhar.

## 6. Erros prováveis
| Sintoma | O que fazer |
|---|---|
| `port 443 is in use` | feche o programa que usa a porta (IIS, outro servidor) |
| Docker não responde | abra o Docker Desktop e espere; confirme contêineres Linux |
| Tela branca em `https://localhost` | rode `health`: ele confere os arquivos da página e desenha a tela num navegador sem janela |
| `up` para no download | repita `.\lab.ps1 down` e `.\lab.ps1 up` |
| Navegador avisa certificado inválido | o `desktop` não terminou; feche o navegador e rode `health` |
| "Selecionar certificado" não aparece | a origem `https://localhost` não foi adicionada na extensão |
| Janela sem certificado | registro expirou (12 h) ou `desktop` falhou: `down` e de novo |
| Extensão não fala com o aplicativo | o ID carregado difere de `apps\desktop\dev\extension-id.txt`: use a pasta `-dev` |
| Fica em processamento | `diagnose`: veja `worker` |

## 7. Evidências e limpeza
`collect` grava em `%USERPROFILE%\signport-lab\evidencias\<data>`: revalidação pelo Engine, estados do banco, log do
host, versões, SHAs e `etapas.md`.

`.\lab.ps1 down` remove registro, certificados, chave, confiança e contêineres. Se a execução foi interrompida e o
`down` não basta, `.\lab.ps1 recover` procura o que o laboratório pode ter deixado e pergunta item por item.
O Windows também pede confirmação para remover a autoridade de `Root`; se você responder Não, o `down` avisa `LEFT`
e pode ser repetido.

## O que muda no Windows, só para o seu usuário, até `down`
- Uma autoridade TLS de laboratório em `CurrentUser\Root`, com nome único por laboratório. A chave dela nunca é gravada:
  só valida o certificado de `localhost` emitido na criação. O Windows pede confirmação; o script não a contorna.
- Raiz e intermediária sintéticas em `CurrentUser\CA` (não dão confiança) e um certificado de assinatura com chave não
  exportável em `CurrentUser\My`.
- O registro do host de aceitação (ADR-0023), válido por 12 horas.

## Limites
O marcador `OU=SIGNPORT-SYNTHETIC` evita engano, não é controle: quem emite certificados consegue marcá-los. O
isolamento vem da PKI própria, do host fixado num certificado e do emissor `https://localhost`. O resultado vale sob a
PKI sintética; não é conformidade ICP-Brasil nem validade legal.
