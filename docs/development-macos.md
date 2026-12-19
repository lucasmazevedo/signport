<!--
SPDX-License-Identifier: CC-BY-4.0
SPDX-FileCopyrightText: 2026 Lucas Azevedo
-->
# Desenvolvimento nativo no macOS (Hub MVP-1)

Ambiente de **desenvolvimento** do Hub (App e Console) em Mac com Apple silicon, sem Docker. O CI e as instalações auto-hospedadas continuam usando Docker (`apps/hub/docker`); este caminho não é uma dependência operacional e nunca serve a produção. Dados sempre sintéticos: nenhum certificado, PDF clínico ou credencial real.

Pilha: PHP 8.4, Laravel Valet (nginx + dnsmasq, domínio `.test`), PostgreSQL 18 isolado, Mailpit, Node 22 com pnpm 12, uv (Engine). O Redis não é necessário no MVP-1 (fila no PostgreSQL, cache em arquivo).

## 1. Pré-requisitos (Homebrew)
```sh
brew install php@8.4 composer mailpit libpq node@22 pnpm uv     # libpq só fornece o psql
composer global require laravel/valet && valet install           # pede a senha de administrador uma vez
```
O Valet reconfigura o nginx e o dnsmasq da máquina; faça isso você mesmo. Nada neste repositório altera configuração global, o DBngin ou qualquer outro projeto.

## 2. PostgreSQL 18 exclusivo
```sh
tools/dev/pg18.sh setup      # baixa o jar (SHA-256 fixado), inicializa e cria signport_dev e signport_test
tools/dev/pg18.sh env        # imprime os valores DB_* para o .env
```
Porta `5418` (mude com `SIGNPORT_DEV_PG_PORT`), dados em `~/.local/share/signport-dev/pg18` (mude com `SIGNPORT_DEV_HOME`), usuário `signport_hub`, senha aleatória em `pg18/pw` (modo 0600). O DBngin (PG17) e outros bancos não são tocados. `pg18.sh start|stop|status|psql` completam o ciclo.

## 3. Dependências do Hub
```sh
cd apps/hub
bash ../../tools/ci/verify-composer.sh "$HOME/.cache/signport-composer"       # autentica o Composer 2.11.4 pinado
COMPOSER_PHAR="$HOME/.cache/signport-composer/composer.phar" sh tools/install-dependencies.sh
pnpm install --frozen-lockfile
```
No macOS falta o `sha256sum` do GNU; se o script reclamar, coloque um atalho `sha256sum` equivalente (`shasum -a 256`) no `PATH` só para esta sessão. A instalação é em estágios e confere o vendor com os manifestos revisados.

## 4. Configuração (`apps/hub/.env`)
```sh
cp .env.example .env && php artisan key:generate
```
Valores de desenvolvimento (sem segredos reais; o `.env` está no `.gitignore`):

| Variável | Valor | Observação |
|---|---|---|
| `SIGNPORT_OPERATING_MODE` | `development` | `production` é recusado pela fase P1.5 |
| `SIGNPORT_ISSUER_ORIGIN` | `https://app.signport.test` | origem do App e da assinatura |
| `SIGNPORT_CONSOLE_ORIGIN` | `https://console.signport.test` | vazio = Console em `/console` do mesmo host |
| `SIGNPORT_API_ORIGIN` | `https://api.signport.test` | sem rotas até o MVP-3 |
| `SIGNPORT_REGISTRATION` | `open` | `closed` (padrão) ou `open` |
| `SIGNPORT_DEVELOPMENT_NOTICE` | `true` | faixa "Ambiente de desenvolvimento" |
| `DB_*` | saída de `pg18.sh env` | |
| `MAIL_HOST` / `MAIL_PORT` | `127.0.0.1` / `1025` | Mailpit |
| `SIGNPORT_AUTHZ_KEYRING_DIR`, `…RECOVERY_STATE_DIR`, `…RESPONSE_SEALING_KEYRING_DIR`, `…IDEMPOTENCY_HMAC_KEYRING_DIR`, `…DOCUMENT_STORAGE_DIR` | diretórios absolutos `0700` em `~/.local/share/signport-dev/` | fora do repositório |

```sh
mkdir -p -m 700 ~/.local/share/signport-dev/{keyring,recovery,sealing,hmac,documents}
php artisan migrate && php artisan signport:installation:init
```

## 5. Domínios (Valet)
```sh
cd apps/hub && valet link signport && valet isolate php@8.4 --site=signport && valet secure signport
```
O site `signport.test` responde também em `app.signport.test`, `console.signport.test` e `api.signport.test` (subdomínios curinga do Valet). O Hub escolhe a superfície pelo `Host`; o mesmo caminho (por exemplo `/entrar`) existe no App e no Console, cada um no seu domínio. Para um domínio único, deixe `SIGNPORT_CONSOLE_ORIGIN` vazio: o Console passa a viver em `https://app.signport.test/console`. Confiar no certificado local pode pedir a senha de administrador (ação sua).

## 6. Início diário
```sh
tools/dev/dev.sh up          # PostgreSQL, Mailpit, migrações, build contínuo dos assets e o worker do outbox
tools/dev/dev.sh up --hmr    # idem, com o servidor do Vite (recarga a quente) no lugar do build contínuo
tools/dev/dev.sh status      # o que está no ar e o código HTTP de cada host
tools/dev/dev.sh down        # encerra o `up` em execução (assets e worker), depois PostgreSQL e Mailpit iniciados por este script
```
Ctrl-C encerra só o que a execução iniciou (assets e worker). App: `https://app.signport.test`; Console: `https://console.signport.test`; e-mails: `http://127.0.0.1:8025`.

Conta de demonstração: `tools/dev/dev.sh account demo@signport.test "Demo Sintético"` (a senha é pedida no terminal; nunca vai em argumento). O cadastro pela tela envia o e-mail de confirmação ao Mailpit pelo worker do outbox; abra o link, clique em **Confirmar e-mail** e entre.

## 7. Testes
```sh
cd apps/hub
pnpm run typecheck && pnpm run lint && pnpm test && pnpm run build && pnpm run check:artifacts   # frontend

export DB_HOST=127.0.0.1 DB_PORT=5418 DB_DATABASE=signport_test DB_USERNAME=signport_hub DB_PASSWORD="$(cat ~/.local/share/signport-dev/pg18/pw)" SIGNPORT_TEST_PG_EPHEMERAL=1
export SIGNPORT_ENGINE_ROOT="$PWD/../engine" SIGNPORT_ENGINE_PYTHON="$PWD/../engine/.venv/bin/python"   # uv sync --frozen em apps/engine
vendor/bin/pest tests/Integration/AccountsHttpTest.php tests/Unit      # direcionado
vendor/bin/pest                                                       # completo
vendor/bin/pint --test && vendor/bin/phpstan analyse
```
O banco `signport_test` é descartável: os testes o recriam. Para a suíte completa faltam dois pré-requisitos, os mesmos do CI:

```sh
(cd ../../packages/protocol && pnpm install --frozen-lockfile)     # testes entre linguagens (CrossLanguage)
(cd ../engine && uv sync --frozen)
../../tools/dev/pg18.sh recovery-start                            # RestoreRecoveryTest
eval "$(../../tools/dev/pg18.sh recovery-env)"
vendor/bin/pest
../../tools/dev/pg18.sh recovery-stop
```
O cluster de recuperação é separado, descartável (recriado a cada `recovery-start`), sem porta TCP e com o seu próprio papel dono; nenhum papel do banco de desenvolvimento ganha privilégio. O CI usa o Node 22.19.0 exato nos testes entre linguagens.

## 8. Captura de e-mail
O Mailpit recebe o SMTP em `127.0.0.1:1025` e mostra a caixa em `http://127.0.0.1:8025`. Os tokens vão só no corpo do e-mail; o outbox guarda apenas o necessário para gerar a mensagem e o token é criado no envio.

## 9. Problemas comuns
| Sintoma | Causa provável |
|---|---|
| `app.signport.test` não resolve | dnsmasq do Valet parado: `valet restart` |
| aviso de certificado | `valet secure signport` e confiar na CA local do Valet (senha de administrador, por você) |
| 404 JSON `NOT_FOUND` em `/entrar` | `Host` fora de `app`/`console`; confira `SIGNPORT_ISSUER_ORIGIN` e `SIGNPORT_CONSOLE_ORIGIN` |
| 502 do nginx | PHP-FPM do Valet: `valet restart`, `valet isolate php@8.4 --site=signport` |
| página em branco e erro de CSP | assets antigos: rode `pnpm run build` (ou `dev.sh up`); em `--hmr` o arquivo `public/hot` deve existir |
| e-mails não chegam | worker parado (`dev.sh up` o inicia) ou Mailpit parado (`dev.sh status`) |
| `could not connect` ao banco | `tools/dev/pg18.sh status`; porta diferente de `DB_PORT` |
| `sha256sum: command not found` ao instalar | ver o passo 3 |

## 10. Limpeza segura
```sh
tools/dev/dev.sh down                                  # para os serviços deste projeto
valet unlink signport && valet unsecure signport       # remove só este site do Valet
rm -rf ~/.local/share/signport-dev                     # APAGA bancos, chaves e e-mails de desenvolvimento
```
Nunca use `FLUSHALL`, `docker system prune` ou comandos que alcancem outros projetos. Nada aqui apaga o repositório, o DBngin ou outros sites do Valet.
