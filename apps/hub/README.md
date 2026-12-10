# apps/hub

Hub da fase P1.5 (ADR-0013). Estado: bootstrap (A1) e núcleo criptográfico (A3a) do plano `docs/plans/P1.5-authorization-foundation.md`: aplicação Laravel mínima, contrato de erros JSON, correlation id, guard de modo operacional e de etapa, e as classes de `app/Infrastructure` descritas abaixo. **Não há emissão, consumo nem qualquer endpoint de autorização.** Licença: `AGPL-3.0-or-later`. Consulte AGENTS.md e SPEC.md na raiz.

## Runtime
Tudo roda na imagem derivada revisada (`docker/Dockerfile`: PHP 8.4.28, OpenSSL 3.5.9, `linux/amd64`, por digest de plataforma), com PostgreSQL 18.7. O PHP do host não é usado. A aceitação das imagens base (sem assinatura do publisher) vale somente para desenvolvimento e CI pré-alpha (M-A06).

```sh
docker build --platform linux/amd64 -t signport-hub-runtime:a1 apps/hub/docker
bash tools/ci/verify-composer.sh "$HOME/.cache/signport-composer"   # autentica o Composer 2.11.4 antes de usar
```
Dentro da imagem, em `apps/hub`: `COMPOSER_PHAR=<phar autenticado> sh tools/install-dependencies.sh` (instalação em estágios; sem `vendor/` prévio), depois `php artisan package:discover`, `vendor/bin/pint --test`, `vendor/bin/phpstan analyse`, `vendor/bin/pest` (precisa de um PostgreSQL descartável: `DB_*` e `SIGNPORT_TEST_PG_EPHEMERAL=1`), `php tools/smoke.php`, `php tools/mutate.php`. O job `hub` em `.github/workflows/scaffold.yml` é a sequência de referência.

Os testes entre linguagens (`tests/CrossLanguage`) exigem o Node 22.19.0 (`SIGNPORT_NODE`) e `pnpm install --frozen-lockfile` em `packages/protocol`; sem eles a suíte falha (não pula). `SIGNPORT_DIFF_SCALE=<n>` amplia os corpora (usar `php -d memory_limit=4G`).

## Núcleo criptográfico (A3a)
Nenhuma rota usa estas classes ainda.

- `Json/StrictJson`: única leitura permitida de JSON de autorização (duplicatas após unescape, UTF-8/surrogates, BOM, números, limites). Perfil `authorization` (6144 bytes, profundidade 64, só inteiros literais seguros) ou `generic` com limite explícito. Objetos viram `JsonObject`, que preserva nomes (`"1"`, `""`).
- `Base64/StrictBase64Url`: uma única grafia aceita por sequência de bytes.
- `Jcs/Jcs`: RFC 8785 geral. Depende da conversão de ponto flutuante do PHP (`zend_dtoa`) com `serialize_precision=-1`; recusa qualquer outro valor e é verificada por `tools/check-runtime.php` (A0S-REV-02).
- `Jws/JwsSigner` e `Jws/JwsVerifier`: ES256 com R||S de 64 bytes; do `lcobucci/jwt` só o signer. `VerifiedJws` garante forma, assinatura e schema, **não** autorização: emissor, tempo, estado persistido e comparações de eco são do consumo (A6a).
- `Sealing/ResponseSealer`: envelope v1 (§15.1). Chaves, rotação e tombstones são de A2a/A5; abrir o envelope não revalida o conteúdo (A5).
- `Contracts/SchemaValidator`: Opis sobre os schemas canônicos de `packages/protocol` (formato `uri` restrito a escapes percentuais válidos).

## Dependências
`composer.lock` é versionado. `vendor-manifest.sources.txt` e `vendor-manifest.generated.txt` registram a árvore revisada; qualquer mudança do lock exige revisar a árvore e regenerar os manifestos no mesmo PR (`php tools/vendor-manifest.php`). Um manifesto igual não prova autenticidade do publisher; a proveniência das dependências transitivas continua **pendente** (D-A15).

## Modo operacional
`SIGNPORT_OPERATING_MODE` (`production`, `development`, `testing`, `prealpha`). Ausente ou desconhecido = fechado. Builds P1.5 recusam `production`; `testing` só vale com `APP_ENV=testing` (o `--env` da linha de comando não basta) e sem configuração em cache; `prealpha` não tem registro de aceite ainda, logo fica fechado. Toda ação de autorização, por HTTP (`signport.gate:<ação>`) ou console (`signport:gate:check <ação>`), passa por `OperatingMode::require`.

## Notas para etapas futuras
- **A4a/A5/A6a:** `StrictJsonException` não tem mapeamento HTTP global (também lê dados armazenados e do Engine). A fronteira que lê o corpo da requisição converte para `ValidationException` (422); a reabertura de resposta selada responde 409 e revoga (§15.1); resposta inválida do Engine, 503. `zend.exception_ignore_args` não está ligado na imagem: argumentos sensíveis usam `#[SensitiveParameter]`.
- **A4a:** a validação de schemas usa Opis com o formato `uri` restrito a escapes percentuais válidos (`app/Infrastructure/Contracts/SchemaValidator.php`); usar essa classe (AC-42). Guzzle 8 não aceita `CURLOPT_PROTOCOLS` em `curl`; usar a opção `protocols` (A0S-REV-04).
- **A5:** antes da primeira rota de sessão, desabilitar a troca de método (`_method`, `X-HTTP-Method-Override`) ou justificá-la no desenho de CSRF.
- **A2a:** `DB_SSLMODE` tem padrão `prefer`, que permite rebaixamento; exigir `verify-full` fora de loopback antes de persistir identidade ou segredos.
- **A6a:** `pdo_pgsql` informa o timeout de transação (SQLSTATE `25P04`) como `HY000` com a conexão encerrada; tratar como conexão perdida (plano §12.2).
- **D-A15 (pendente):** proveniência dos publishers das dependências transitivas.
- Corpos `multipart` são recusados; a etapa que precisar deles deve rever o limite de corpo.
