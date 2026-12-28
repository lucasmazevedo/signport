# Homologação sintética remota

Imagens e composição propostas no [ADR-0026](../../docs/architecture/ADR-0026-remote-synthetic-homologation.md). **Nenhum servidor roda isto.** O modo `staging` ainda não existe; até lá só a CI sobe a composição, numa máquina descartável, em modo `development` e com segredos gerados na hora.

| Arquivo | Papel |
|---|---|
| `bases.env` | imagens-base por digest |
| `hub.Dockerfile` | `hub` (PHP-FPM e worker) e `web` (Nginx) |
| `engine.Dockerfile` | Engine com o lançador de teste e a PKI do laboratório; nunca produção |
| `compose.yaml` | serviços, limites para 6 GB, redes; banco sem rede, por socket Unix |
| `web.conf`, `web-php.conf` | limites de corpo do Hub e FastCGI por socket Unix |
| `init-hub.sh` | migrações a cada versão; identidade e chaves só na primeira vez |
| `build.sh` | constrói as três imagens de um commit, com o SHA como tag |
| `backup.sh`, `restore.sh` | cópia cifrada com `age` de banco, volumes e configuração, e a volta em volumes vazios |
| `smoke.sh` | sobe tudo na CI, confere páginas, portas e isolamento, e refaz a instalação a partir de um backup |

## Build e versão
`.github/workflows/homolog-images.yml` constrói, sobe uma vez, procura segredos e vulnerabilidades críticas com correção. **Não publica.** As dependências vêm dos lockfiles, o Debian de um snapshot datado e o Composer do verificador do repositório. Duas construções do mesmo commit têm o mesmo conteúdo de dependências, mas não são idênticas byte a byte.

## Primeira inicialização interrompida
`init-hub.sh` retoma do passo que faltou. Se a queda ocorrer entre um passo e o registro dele, a repetição para com "already initialized" ou por já haver chave ativa. Nesse caso confira com `php artisan signport:installation:show` e crie, no volume de chaves, só o registro que falta: `/signport/steps/identity` ou `/signport/steps/key`.
