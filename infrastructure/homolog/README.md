# Homologação sintética remota

Imagens e composição do [ADR-0026](../../docs/architecture/ADR-0026-remote-synthetic-homologation.md). **Nenhum servidor roda isto.** Só a CI sobe a composição, numa máquina descartável, com segredos gerados na hora, no mesmo modo `staging` de um servidor: contas, documentos sintéticos, solicitações e seleção de certificado. Nada é assinado.

| Arquivo | Papel |
|---|---|
| `bases.env` | imagens-base por digest |
| `hub.Dockerfile` | `hub` (PHP-FPM e worker) e `web` (Nginx) |
| `mail.Dockerfile` | só o programa do Mailpit, sem sistema em volta; as mensagens somem a cada troca de versão |
| `engine.Dockerfile` | Engine com o lançador de teste e a PKI do laboratório; nunca produção |
| `compose.yaml` | serviços, limites para 6 GB, redes; banco sem rede, por socket Unix |
| `web.conf`, `web-php.conf` | limites de corpo do Hub e FastCGI por socket Unix |
| `init-hub.sh` | migrações a cada versão; identidade e chaves só na primeira vez |
| `issuer.sh` | tira a chave emissora sintética do Engine, cifrada, e emite um certificado sintético quando preciso |
| `build.sh` | constrói as quatro imagens de um commit, com o SHA como tag, e a base da construção das páginas, sem `npm`, só para a varredura |
| `backup.sh`, `restore.sh`, `fingerprint.sql` | cópia de banco, volumes e configuração, restaurada num banco descartável e comparada antes de ser cifrada com `age`; sem espaço livre com folga (`BACKUP_RESERVE_BYTES`), recusa antes de parar serviço e sem apagar cópia; a volta em volumes vazios confere cada arquivo e cada linha antes de subir os serviços |
| `keep.sh`, `keep-test.sh` | cópias guardadas no servidor: 7 diárias, 4 semanais, 3 de antes de versão nova, limite de 20 GB; confere cada uma pelo SHA-256 e nunca apaga a mais nova íntegra |
| `package.sh`, `transport-test.sh` | imagens de um commit num pacote cifrado, sem registro; o teste importa num Docker real, recusa pacote adulterado e volta de versão |
| `log-test.sh` | marcadores sintéticos em cada volume, no banco e na configuração; procura-os nos logs do Docker, no journal e na saída dos scripts depois de backup, backup que falha, falta de espaço e volta; antes, prova que acusa o defeito conhecido |
| `release.sh`, `release-test.sh` | troca de versão: tudo o que pode recusar vem antes de parar um serviço, com backup antes da versão nova; o teste recusa, quebra e mata a troca no meio, num Docker real, e volta com um comando; se a versão nova já mudou o banco, volta pela cópia feita antes dela. Também faz a primeira instalação e, com `recover`, a volta sozinha depois de uma queda |
| `volume-test.sh` | tempo, processador, memória e disco de cópia e de volta completa com 2.000 documentos de 500 kB e um milhão de linhas |
| `check-images.sh` | segredos e vulnerabilidades conhecidas das cinco imagens e da base da construção das páginas, e as versões das bibliotecas embutidas em pacotes, que o scanner não vê |
| `smoke.sh` | sobe tudo na CI, confere páginas, portas e isolamento, aplica carga pequena, migra para uma versão nova e volta à anterior pelo backup |

## Build e versão
`.github/workflows/homolog-images.yml` constrói, sobe, faz e desfaz uma cópia, procura segredos e vulnerabilidades (também na imagem do PostgreSQL, usada como publicada, e na base da construção das páginas, antes do pnpm e das dependências) e leva as imagens pelo transporte. **Não publica.** Falha se uma vulnerabilidade crítica tiver correção; mostra todas as críticas, altas e médias. `.github/workflows/homolog-package.yml` gera o pacote cifrado com atestado de procedência: só à mão, só em `main`, só com aprovação do ambiente `homologation`. A imagem do Hub sai sem compilador, `make`, `curl` nem pacotes de desenvolvimento. As dependências vêm dos lockfiles, o pnpm é conferido por SHA-512 antes de rodar, o Debian de um snapshot datado e o Composer do verificador do repositório. Duas construções do mesmo commit têm o mesmo conteúdo de dependências, mas não são idênticas byte a byte. Exceção: as correções da `zlib` e do BusyBox vêm do repositório vivo do Alpine, em versão exata; se ele as trocar, a construção falha.

## Antes de abrir o servidor
A chave emissora sintética não pode estar no volume do Engine (ADR-0026). Nesta ordem, uma vez:
1. `issuer.sh seal issuer.age` cifra a chave para a chave pública do mantenedor. O original continua lá.
2. O mantenedor, na máquina dele: `age -d -i CHAVE issuer.age | openssl pkey -pubout`. Só essa chave pública volta. Tirá-la do certificado não prova que a cópia abre.
3. `issuer.sh remove`, com ela na entrada padrão, apaga o original.
4. `issuer.sh check` tem de passar. Enquanto falhar, o proxy público não aponta para a aplicação.

## Texto claro durante uma cópia
Enquanto a cópia é feita e provada, banco, volumes e configuração existem em claro numa pasta do dono, com permissão 700, e num banco descartável sem rede. Somem no fim, também quando algo falha. Depois de uma queda de energia, a cópia seguinte os apaga antes de começar. Nenhum contêiner da aplicação monta essa pasta, e a chave que abre as cópias nunca está no servidor.

## Cópias locais
Risco aceito só nesta homologação sintética: as cópias ficam no próprio servidor, e a perda total dele pode levá-las junto. Um destino externo e independente é requisito para produção. A cópia já sai cifrada de `backup.sh`; um destino externo só precisa receber o arquivo. A chave privada nunca fica no servidor, então a prova de que uma cópia guardada abre é do mantenedor, fora dele.

## Medidas de backup e volta
Feitas na CI (GitHub Actions, executor de 4 processadores), nunca no servidor. Uma execução de cada: 2.000 documentos de 500 kB e um banco de 1 milhão de linhas. Servem para comparar e dimensionar, não para prometer.

| | Antes (`09c29b87`, execução 52415729469) | Depois (`963a42dd`, execução 52495058970) | Em `main` (`fcc155f2`, execução 52633005705) |
|---|---|---|---|
| Disco a mais durante o backup | 4.876 MiB | 2.185 MiB | 2.185 MiB |
| Serviços parados | 42 s | 20 s | 19 s |
| Backup inteiro | 51 s | 31 s | 30 s |
| Volta, da cópia cifrada aos serviços no ar | 40 s | 44 s | 42 s |

A diferença é uma falha corrigida, não uma otimização: o conteúdo dos volumes, chaves inclusive, ia também para o log do Docker, aberto. `log-test.sh` existe para que não volte. O objetivo de volta é de 2 horas; no servidor, falta medir. Cópias mais rápidas e sem parada são requisito para produção, não daqui.

## Depois de uma queda
`release.sh recover`, chamado no boot pelo servidor, termina de voltar de uma troca interrompida ou sobe o que ficou parado. Recusa, e espera uma pessoa, em dois casos: a versão nova já mudou o banco, ou uma volta por cópia não terminou (`restore-unfinished`). Nos dois o caminho é `empty` e `restore`; antes de apagar, rode `restore` uma vez: ele tem de recusar só por haver dados. Enquanto uma troca não termina, nenhuma cópia nova é feita: ela guardaria um banco já mudado com o nome da versão antiga.

## Primeira inicialização interrompida
Cortada durante a criação da PKI sintética, a primeira subida não continua: `release.sh empty unfinished` apaga o que ninguém usou, e `up` começa de novo. Só vale enquanto nenhuma versão chegou a subir.

`init-hub.sh` retoma do passo que faltou. Se a queda ocorrer entre um passo e o registro dele, a repetição para com "already initialized" ou por já haver chave ativa. Nesse caso confira com `php artisan signport:installation:show` e crie, no volume de chaves, só o registro que falta: `/signport/steps/identity` ou `/signport/steps/key`.
