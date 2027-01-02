<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Piloto de homologação no Windows 11 (ADR-0025)

Ensaio com **certificado, documento e contas sintéticos**. Com a trava vazia, como nesta versão, nenhum comando aqui usa um
certificado real: isso exige autorização própria, a base oficial e outra revisão. Em 01/01/2027, no Windows 11 do mantenedor,
o ensaio sintético final passou e, com uma autorização de uso único já encerrada, um A1 real assinou o PDF de teste.

Pré-requisitos: os mesmos do D5-LAB (`tools/lab/README.md`, seção 1), incluindo o SDK .NET em `apps\desktop\.dotnet`,
com o laboratório parado (portas 443, 8880 e 8025 livres).

## Comandos (PowerShell, em `tools\pilot`)
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\pilot.ps1 eligibility                      # diagnóstico do seu A1, sem abrir a chave
.\pilot.ps1 start                            # tudo até a extensão; deixe a janela aberta
.\pilot.ps1 status                           # em outra janela: sessão, registro, serviços
.\pilot.ps1 collect                          # revalida o PDF baixado, guarda evidências e a cópia protegida
.\pilot.ps1 stop                             # remove tudo e confere item por item
```

## O que o `start` pede a você
1. `CONFIAR` e o aviso do Windows para a autoridade TLS descartável de `localhost`.
2. `APROVAR`, depois de ler o que a assinatura acrescenta ao documento de teste: um campo de assinatura invisível,
   a política (OID `2.999.…`, sintética) e os dois SHA-256. Nada além disso deve aparecer.
3. Na janela do navegador que abre (perfil descartável): `chrome://extensions`, modo de desenvolvedor, "Carregar sem
   compactação", a pasta `...-dev` indicada; nas opções da extensão, adicione a origem `https://localhost`.

## Chave CNG ou CAPI
Um A1 importado costuma ficar num provedor CAPI legado, o "Microsoft Enhanced Cryptographic Provider v1.0" (tipo 1), que
sozinho não faz SHA-256. O Desktop não o usa assim: pede a chave ao Windows, que atende pelo CNG. Para ensaiar esse
caminho com certificado sintético: `.\pilot.ps1 start -SignerKey capi`. Sem a opção, a chave sintética é CNG. Nenhuma das
duas toca nos seus certificados.

## Jornada
Entre como `remetente@signport.test`, envie `%USERPROFILE%\signport-pilot\documentos\documento-sintetico.pdf`, peça a
assinatura de `signatario@signport.test`, entre como signatário pelo convite (http://127.0.0.1:8025), selecione o
**TITULAR SINTETICO DE TESTE**, assine, aprove a janela de consentimento, baixe o PDF. Depois `collect` e `stop`.

## Negativos a conferir
| Situação | Esperado |
|---|---|
| Recusar a janela de consentimento | nada assinado |
| Enviar outro PDF e tentar assinar | recusado antes da janela; `host.log`: `DOCUMENT_NOT_AUTHORIZED` |
| `status` depois do prazo | `EXPIRED`; o host recusa |
| Depois do `stop`, recarregar a extensão | o host não responde |

## Ficam no computador depois do `stop`
`%USERPROFILE%\signport-pilot-preservado\` (PDF assinado e SHA-256, só para o seu usuário),
`%USERPROFILE%\signport-pilot\evidencias\` e `%LOCALAPPDATA%\SignPort-Pilot\host.log`. O PDF baixado pelo navegador
é seu para apagar. A pasta da extensão em `apps\extension\.output` é artefato de desenvolvimento, sem segredos.

## Base oficial ICP-Brasil (preparação)
`.\pilot.ps1 basis` baixa os artefatos oficiais, confere os SHA-256 de `docs/references/icp-brasil/sources.json` e
provisiona um Engine descartável. Não usa certificado. Com os pins novos, só pode dar certo a partir de
31/12/2026 21:00 (America/Fortaleza), quando a LPA do ciclo seguinte passa a ser aceita. Nenhum comando mexe no relógio
nem dispensa verificação.

`-Basis official` provisiona a mesma base dentro do volume do piloto e troca o Engine para ela. Sem certificado, serve só
ao `rehearse` e ao `services`, sem Windows: o Engine tem de ficar pronto e recusar um certificado sintético. A CI roda os dois
passos à mão, num ramo que tenha os pins vigentes: *Laboratory verification*, "Run workflow". O botão só existe depois que esse disparo
estiver em `main`.

## Certificado já instalado (bloqueado)
`.\pilot.ps1 start -Basis official -Hours 1` usa um certificado que já está no Windows. **Esta versão recusa qualquer um**, no
script e no host: `PilotGate.AuthorizedCommitment` está vazio. Para um uso autorizado pelo mantenedor (ADR-0025):

1. `.\pilot.ps1 eligibility` numera os certificados. `.\pilot.ps1 authorize -Certificate N` pede `AUTORIZAR`, guarda um segredo
   aleatório neste Windows, protegido por DPAPI, e mostra duas linhas públicas. Não abre a chave nem assina.
2. As duas linhas entram em `PilotRestrictions.cs`, num commit revisado e integrado em `main`. São um HMAC-SHA-256 e um prazo de até
   72 horas: sem o segredo, não dizem de quem é o certificado, nem a quem tenha o certificado.
3. O `start` só aceita um commit que esteja em `main`, com o mesmo piloto que `main` tem agora. Outro certificado, outra máquina,
   segredo ausente ou trocado, prazo vencido ou uma segunda assinatura: recusado.
4. Depois do uso, um commit devolve as linhas a vazias. Com as evidências guardadas e conferidas, `.\pilot.ps1 conclude` apaga o
   segredo. Daí em diante ninguém consegue mostrar qual certificado foi autorizado.

O ensaio sintético já percorre esse caminho: depois de emitido, o certificado é procurado no Windows pela impressão digital
e os emissores saem dos repositórios do Windows (`Export-Chain`), escolhidos pelo identificador de chave.

- Uma sessão, um certificado, um documento. O Engine confere cadeia, política e revogação antes do `APROVAR`; sem resposta
  de revogação, recusa. Depois de assinar, só publica um resultado `valid`.
- A revogação é conferida ao abrir a sessão e de novo no PDF assinado. Entre as duas, no máximo uma hora: se o certificado
  for revogado nesse intervalo, a chave é usada, mas nada é publicado.
- O `collect` só aceita um PDF com uma única assinatura, a do certificado da sessão, e não grava a impressão digital dele.
- O `stop` remove só o que o piloto criou. Um certificado sem a marca nunca é removido, e a limpeza confere se todos os que
  havia antes continuam lá, com a mesma referência de chave.
- O `stop` fecha o navegador do piloto pela pasta de perfil. Outro navegador aberto não é tocado. Pode ser repetido.

### Conferência do PDF no VALIDAR (para a assinatura real, depois de autorizada)
Confira antes o SHA-256 do arquivo com o `.sha256` ao lado. Envie a cópia de `signport-pilot-preservado` em
https://validar.iti.gov.br e anote situação da assinatura, política,
cadeia e revogação. O envio entrega o documento e os dados do titular ao ITI: use só o PDF de teste.

## Limites
A chave do Hub fica em um volume do Docker, acessível a quem controla o seu Docker, e some no `stop`. O resultado vale
sob a PKI sintética: não é conformidade ICP-Brasil. Se o `stop` disser `LEFT`, feche o navegador do piloto e repita;
`..\lab\lab.ps1 recover` procura sobras de certificados sintéticos, mas **também remove o D5-LAB**.
