# apps/hub

Hub da fase P1.5 (ADR-0013). Estado: bootstrap (etapa A1 do plano `docs/plans/P1.5-authorization-foundation.md`): aplicação Laravel mínima, contrato de erros JSON, correlation id e o guard de modo operacional e de etapa. **Não há emissão, consumo nem qualquer endpoint de autorização.** Licença: `AGPL-3.0-or-later`. Consulte AGENTS.md e SPEC.md na raiz.

## Runtime
Tudo roda na imagem derivada revisada (`docker/Dockerfile`: PHP 8.4.28, OpenSSL 3.5.9, `linux/amd64`, por digest de plataforma), com PostgreSQL 18.7. O PHP do host não é usado. A aceitação das imagens base (sem assinatura do publisher) vale somente para desenvolvimento e CI pré-alpha (M-A06).

```sh
docker build --platform linux/amd64 -t signport-hub-runtime:a1 apps/hub/docker
bash tools/ci/verify-composer.sh "$HOME/.cache/signport-composer"   # autentica o Composer 2.11.4 antes de usar
```
Dentro da imagem, em `apps/hub`: `COMPOSER_PHAR=<phar autenticado> sh tools/install-dependencies.sh` (instalação em estágios; sem `vendor/` prévio), depois `php artisan package:discover`, `vendor/bin/pint --test`, `vendor/bin/phpstan analyse`, `vendor/bin/pest` (precisa de um PostgreSQL descartável: `DB_*` e `SIGNPORT_TEST_PG_EPHEMERAL=1`), `php tools/smoke.php`, `php tools/mutate.php`. O job `hub` em `.github/workflows/scaffold.yml` é a sequência de referência.

## Dependências
`composer.lock` é versionado. `vendor-manifest.sources.txt` e `vendor-manifest.generated.txt` registram a árvore revisada; qualquer mudança do lock exige revisar a árvore e regenerar os manifestos no mesmo PR (`php tools/vendor-manifest.php`). Um manifesto igual não prova autenticidade do publisher; a proveniência das dependências transitivas continua **pendente** (D-A15).

## Modo operacional
`SIGNPORT_OPERATING_MODE` (`production`, `development`, `testing`, `prealpha`). Ausente ou desconhecido = fechado. Builds P1.5 recusam `production`; `testing` só vale com `APP_ENV=testing` (o `--env` da linha de comando não basta) e sem configuração em cache; `prealpha` não tem registro de aceite ainda, logo fica fechado. Toda ação de autorização, por HTTP (`signport.gate:<ação>`) ou console (`signport:gate:check <ação>`), passa por `OperatingMode::require`.

## Notas para etapas futuras
- **A3a:** o parser de produção deve rejeitar formas léxicas não inteiras em claims inteiros (`1.0`, `1e3`): os 34 vetores de `authorization-jws-strict.vectors.json` passam pela implementação de produção (o protótipo de pesquisa aceita 3 deles) (A0S-REV-01, AC-40).
- **A4a:** a validação de schemas usa Opis com o formato `uri` restrito a escapes percentuais válidos (`tests/Support/Schemas.php`); usar a mesma configuração (AC-42). Guzzle 8 não aceita `CURLOPT_PROTOCOLS` em `curl`; usar a opção `protocols` (A0S-REV-04).
- **A5:** antes da primeira rota de sessão, desabilitar a troca de método (`_method`, `X-HTTP-Method-Override`) ou justificá-la no desenho de CSRF.
- **A2a:** `DB_SSLMODE` tem padrão `prefer`, que permite rebaixamento; exigir `verify-full` fora de loopback antes de persistir identidade ou segredos.
- **A6a:** `pdo_pgsql` informa o timeout de transação (SQLSTATE `25P04`) como `HY000` com a conexão encerrada; tratar como conexão perdida (plano §12.2).
- **D-A15 (pendente):** proveniência dos publishers das dependências transitivas.
- Corpos `multipart` são recusados; a etapa que precisar deles deve rever o limite de corpo.
