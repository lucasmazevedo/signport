# Homologação sintética remota

Imagens e composição do [ADR-0026](../../docs/architecture/ADR-0026-remote-synthetic-homologation.md). **Nenhum servidor roda isto.** Só a CI sobe a composição, numa máquina descartável, com segredos gerados na hora, no mesmo modo `staging` de um servidor: contas, documentos sintéticos, solicitações e seleção de certificado. Nada é assinado.

| Arquivo | Papel |
|---|---|
| `bases.env` | imagens-base por digest |
| `hub.Dockerfile` | `hub` (PHP-FPM e worker) e `web` (Nginx) |
| `engine.Dockerfile` | Engine com o lançador de teste e a PKI do laboratório; nunca produção |
| `compose.yaml` | serviços, limites para 6 GB, redes; banco sem rede, por socket Unix |
| `web.conf`, `web-php.conf` | limites de corpo do Hub e FastCGI por socket Unix |
| `init-hub.sh` | migrações a cada versão; identidade e chaves só na primeira vez |
| `issuer.sh` | tira a chave emissora sintética do Engine, cifrada, e emite um certificado sintético quando preciso |
| `build.sh` | constrói as três imagens de um commit, com o SHA como tag |
| `backup.sh`, `restore.sh`, `fingerprint.sql` | cópia de banco, volumes e configuração, restaurada num banco descartável e comparada antes de ser cifrada com `age`; a volta em volumes vazios confere cada arquivo e cada linha antes de subir os serviços |
| `keep.sh`, `keep-test.sh` | cópias guardadas no servidor: 7 diárias, 4 semanais, 3 de antes de versão nova, limite de 20 GB; confere cada uma pelo SHA-256 e nunca apaga a mais nova íntegra |
| `package.sh`, `transport-test.sh` | imagens de um commit num pacote cifrado, sem registro; o teste importa num Docker real, recusa pacote adulterado e volta de versão |
| `check-images.sh` | segredos e vulnerabilidades conhecidas das cinco imagens |
| `smoke.sh` | sobe tudo na CI, confere páginas, portas e isolamento, aplica carga pequena, migra para uma versão nova e volta à anterior pelo backup |

## Build e versão
`.github/workflows/homolog-images.yml` constrói, sobe, faz e desfaz uma cópia, procura segredos e vulnerabilidades (também nas imagens do PostgreSQL e do Mailpit, usadas como publicadas) e leva as imagens pelo transporte. **Não publica.** Falha se uma vulnerabilidade crítica tiver correção; mostra todas as críticas, altas e médias. `.github/workflows/homolog-package.yml` gera o pacote cifrado com atestado de procedência: só à mão, só em `main`, só com aprovação do ambiente `homologation`. A imagem do Hub sai sem compilador, `make`, `curl` nem pacotes de desenvolvimento. As dependências vêm dos lockfiles, o Debian de um snapshot datado e o Composer do verificador do repositório. Duas construções do mesmo commit têm o mesmo conteúdo de dependências, mas não são idênticas byte a byte. Exceção: as correções da `zlib` e do BusyBox vêm do repositório vivo do Alpine, em versão exata; se ele as trocar, a construção falha.

## Antes de abrir o servidor
A chave emissora sintética não pode estar no volume do Engine (ADR-0026). Nesta ordem, uma vez:
1. `issuer.sh seal issuer.age` cifra a chave para a chave pública do mantenedor. O original continua lá.
2. O mantenedor, na máquina dele: `age -d -i CHAVE issuer.age | openssl pkey -pubout`. Só essa chave pública volta. Tirá-la do certificado não prova que a cópia abre.
3. `issuer.sh remove`, com ela na entrada padrão, apaga o original.
4. `issuer.sh check` tem de passar. Enquanto falhar, o proxy público não aponta para a aplicação.

## Cópias locais
Risco aceito só nesta homologação sintética: as cópias ficam no próprio servidor, e a perda total dele pode levá-las junto. Um destino externo e independente é requisito para produção. A cópia já sai cifrada de `backup.sh`; um destino externo só precisa receber o arquivo. A chave privada nunca fica no servidor, então a prova de que uma cópia guardada abre é do mantenedor, fora dele.

## Primeira inicialização interrompida
`init-hub.sh` retoma do passo que faltou. Se a queda ocorrer entre um passo e o registro dele, a repetição para com "already initialized" ou por já haver chave ativa. Nesse caso confira com `php artisan signport:installation:show` e crie, no volume de chaves, só o registro que falta: `/signport/steps/identity` ou `/signport/steps/key`.
