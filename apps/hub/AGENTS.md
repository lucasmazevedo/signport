# apps/hub

Leia ../../AGENTS.md quando estiver dois níveis abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `AGPL-3.0-or-later`.

Laravel 13 / PHP 8.4 / React 19 / Inertia 2. Monólito modular, tenancy, policies, filas, auditoria e storage privado. Não manipular PIN ou construir CMS. Testar isolamento, idempotência, webhooks e recuperação. Pest, Larastan, Pint. Engine exclusivamente em rede privada.

Fase P1.5 (ADR-0013) é o primeiro bootstrap deste componente: somente identidade da instalação, JWS ES256/JWKS, persistência, consumo atômico de uso único, expiração, revogação, vinculação completa e auditoria mínima, com testes de concorrência e replay. JWS ES256 com assinatura R||S de 64 bytes (converter DER do `openssl_sign`); JCS RFC 8785 validado contra `fixtures/v1/crypto/jcs.vectors.json`; rejeitar JSON com membros duplicados (o `json_decode` do PHP aceita silenciosamente o último). Recusar `ENGINE_BASE_URL` `http://` em produção (SPEC §10 EXC-01). Contratos em `packages/protocol/openapi/hub-authorization.v1.yaml`; não criar microsserviço. P5 expande este Hub.

Estado: A1, A3a, A2a (identidade, keyring, JWKS) e A2b (persistência de domínio; sem ações de autorização). Invariantes de domínio ficam no banco; só `LocalAuthorization` escreve `local_authorizations` e só `Domain/Audit` escreve `audit_events`, na transação da mudança; toda consulta de registro de tenant leva `tenant_id`; ordem de locks do plano §12.3. Estado de chave só por `KeyAdministration` (F0 exclusivo) e leitura só por `SigningKeyring::decide()` (F0 compartilhado); nunca ler o keyring ou `authorization_signing_keys` por fora. Entrada não confiável só por `StrictJson` e `JwsVerifier`; nunca `json_decode` nem o parser do `lcobucci`. Build e testes somente na imagem derivada; comandos em `README.md`. Novas rotas de autorização exigem o middleware `signport.gate:<ação>`; mudança de lock exige revisão da árvore `vendor/` e dos manifestos no mesmo PR.
