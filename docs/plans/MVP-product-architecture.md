# SignPort MVP — product architecture

**Status: approved for development on 19/12/2026 with [ADR-0020](../architecture/ADR-0020-accelerated-mvp-delivery.md).** Base: `main` `ea417f4`. Sequencing, ownership and backlog are in the [delivery plan](MVP-delivery-plan.md); open decisions (`MD-nn`) are in its §8. Names of new tables, routes and classes are proposals; existing ones are cited as they are in the code.

## 1. Product

One signing platform, two audiences:

- **A. People who sign PDFs** use the **SignPort App**: create an account, upload, review, sign, download.
- **B. Developers** use the **SignPort Console** and the **public API**: register an application, create a signing request, send the signer to a hosted page, receive a webhook, fetch the signed PDF.

Both use the same Hub, domain model, Engine, extension and Desktop. It runs as **SignPort Cloud** (managed) or **Self-Hosted** (same code, no dependency on Cloud). The market is Brazil and the interface is Brazilian Portuguese, with texts in one catalogue so that another language can be added later.

**Limits that the product must state, not hide:**

- The Desktop host is Windows only and Bird ID is deferred. On macOS, Linux or a phone a person can upload, review and download, but cannot sign.
- `OperationalSigning` is `false` and the Hub refuses production and pre-alpha modes. Until the P2 and P3 gates are met, the complete journey exists only in a development installation with synthetic certificates. The App shows a permanent development notice there, and no such result is called a valid signature.

## 2. What exists

| Component | State | Use in the MVP |
|---|---|---|
| Protocol: Engine and Hub-authorization OpenAPI, schemas, error registry, fixtures | integrated | **reuse**; add `hub-public.v1.yaml` |
| Engine: prepare, complete, validate, inspect certificate, isolated workers | P1 complete | **reuse** unchanged |
| Hub: installation identity, keyring, JWKS, issue, consume, revoke, reconciliation, restore | P1.5 accepted for development | **reuse** unchanged |
| Hub: tenants, users, memberships (`signer`, `admin`) | tables and checks; no creation path in product code | **extend**: registration, verification, provisioning |
| Hub: `Documents::addVersion`, `OriginalStorage` (write-once, SHA-256 re-read) | works; no route; no way to create a document; only a controlled type label, no file name | **extend** |
| Hub: `SigningWorkflow`, `StartAttempt`, `EngineDispatcher`, `Consents` | work; `StartAttempt` has no caller; signer must already be a member | **integrate** and extend |
| Hub: login, consent and attempt status pages | minimal Blade, no script | **replace the look**, keep the rules (exact PDF bytes, manifest hash) |
| Hub: result intake, Engine `complete` and `validate` calls, signed artifacts, final states | **missing**; attempts end at `signing` | build in MVP-4 and MVP-5 |
| Hub: applications, credentials, public API, webhooks, outbox, e-mail | **missing** | build |
| Hub: React, Inertia, Vite, Node build | **missing** (approved in SPEC §25.1) | build in MVP-1 |
| Extension: native transport, diagnostics (D1), protocol 2 contracts (D2) | synthetic validation, integrated | **integrate** after D3–D5 |
| Desktop: consent, providers, consume client, pipeline, trust store | integrated; D3, D4, D6 not accepted; signing closed | **integrate**; D2b in progress in another session |
| End-to-end chain | `tests/integration/p2_signing.py`, synthetic | **reuse** as the acceptance harness |
| Compose, proxy, web server, Hub image with a web SAPI | **missing** (`infrastructure/` is a scaffold) | build in MVP-6 |

Blocked by explicit decisions: operational signing, production and pre-alpha modes, normative LPA activation, A3 acceptance, commercial launch under the current name (L09).

Constraints found in the code that shape the design:

1. `RequireIssuerHost` answers 404 for any host other than the issuer, so Console and API hosts need their own explicit rule.
2. The Desktop calls `consume` on the pinned issuer, and JWKS and `/api/v1/instance` are published there. They stay on the App host.
3. The session cookie is host-only and `SameSite=Strict`. A person arriving from another site or from an e-mail link looks signed out on the first request (§5.3).
4. Bodies are limited to 64 KiB, `multipart` is refused and the image sets `post_max_size=128K`. Uploads need a per-route exception (§4.2).
5. `signing_requests.signer_membership_id` is mandatory and immutable, so an external signer who has no account cannot be named yet (§5.2).
6. Session rows do not store the user, so "sign out everywhere" needs a per-user session generation.
7. The audit catalogue is a database `CHECK` list. Two branches that rewrite it would silently drop each other's events (delivery plan §5).
8. `ArchitectureTest` pins the route list, the only outbound HTTP client and which domain modules HTTP may use. New code changes these rules deliberately, never by loosening them.

## 3. Surfaces and domains

| Surface | Cloud host | Authentication | Serves |
|---|---|---|---|
| Website | `<domain>` | none | deferred; static, outside the Hub |
| **App** = **issuer** = signing origin | `app.<domain>` | session | user pages, hosted signing, `/.well-known/jwks.json`, `/api/v1/instance`, `/api/v1/local/*` |
| **Console** | `console.<domain>` | its own session | application administration |
| **API** | `api.<domain>` | application credential only | `/api/v1/documents`, `/signing-requests`, `/webhook-endpoints` |
| Docs, status | `docs.`, `status.` | none | deferred; the Console links to repository documentation first |

- One Laravel application, one database. Each surface has its own route file and middleware group: `routes/app.php`, `routes/console.php` (the HTTP Console, not Artisan), `routes/public-api.php`; `routes/api.php` keeps the P1.5 routes.
- New settings `SIGNPORT_CONSOLE_ORIGIN` and `SIGNPORT_API_ORIGIN`, validated like `SIGNPORT_ISSUER_ORIGIN`. Empty means the issuer origin, which is the **single-domain profile**: App at `/`, Console at `/console`, API at `/api/v1`. Absolute URLs always come from configuration, never from the request.
- The API keeps the `/api/v1` prefix on `api.<domain>`. It looks redundant, but it keeps SPEC §6, one OpenAPI document and the same paths in both profiles. Public paths do not overlap `/api/v1/local/*` or `/api/v1/instance`.
- A request reaches a surface only when `Host` equals that surface's configured host; any other host is 404. `X-Forwarded-For` from listed proxies remains the only forwarded header that is believed.
- The single-domain profile is supported but weaker: a script injected in the Console would run on the signing origin. The installation guide says so and recommends separate hosts.
- **The issuer is close to permanent.** Every Desktop pins it, and changing it means re-enrolling every host. The final Cloud domain must be fixed before the first lasting installation.

## 4. App

### 4.1 Accounts and workspaces

There is one identity model: `users`, `tenants`, `tenant_memberships`. A **personal workspace** is a tenant with `kind = 'personal'` whose only administrator is its owner. Because the owner has role `admin`, today's rules (an administrator adds versions and creates requests; the named signer signs) already fit. An **organization** is a tenant with `kind = 'organization'`; invitations, roles and shared access are deferred.

1. Registration creates a user with an unverified address and no membership, so no domain action is possible.
2. Verifying the e-mail creates the personal workspace, the membership and the default document type labels in one transaction. Repeating it changes nothing.
3. Registration, login, recovery and verification give the same answer whether or not the address exists.
4. Verification and recovery tokens are random, single-use, short-lived and stored as SHA-256. Changing or resetting the password advances the user's session generation, which ends every other session.
5. `SIGNPORT_REGISTRATION` is `closed` by default, `open` or `invite`. An operator command creates the first user.

### 4.2 Documents

- **Upload:** one `application/pdf` request body on a dedicated route with its own limit (20 MiB, the existing `max_document_bytes`). All other routes keep 64 KiB. No `multipart`. This needs a reviewed change to the image's `post_max_size`.
- **Checks at upload:** size, `%PDF-` header and SHA-256. The App does not claim that the PDF is safe or well formed. Full parsing happens in the Engine's isolated worker during preparation, and a refusal there is shown as "document cannot be signed". An earlier structural check would be a new Engine route and is not in the MVP.
- **Names:** the file name is private metadata, kept apart from the controlled type label. It never enters the consent manifest, the authorization, logs or webhooks.
- **Preview:** PDF.js, self-hosted, rendering to canvas with evaluation, scripting and XFA disabled. The original bytes are never opened as a document on the App origin outside the existing consent route.
- **Download:** authorized per request, re-verified against the recorded hash, `attachment`, `nosniff`, `no-store`, controlled file name. There is no public file URL.
- **Versions:** originals are immutable and so is every version. A signed PDF is a separate artifact linked to the attempt, never a replacement.
- **Deletion:** the MVP archives (hides) a document. Physical erasure conflicts with today's immutability triggers and needs the retention policy (MD-10). It is mandatory before real personal data.

### 4.3 Signing journey

Upload or select, review the PDF, choose the method, check extension and Desktop, choose the certificate, accept the consent page, confirm in the native window, see the result, download. The certificate comes before consent because the consent manifest names it.

| Method | What the App shows |
|---|---|
| Certificate on this computer (A1) | available when extension, Desktop and trust are ready; otherwise the one next step |
| Token or card (A3) | "not yet validated" until D7c |
| Cloud certificate (Bird ID) | "not available" |

**Results.** The Engine's `valid`, `invalid` and `indeterminate` stay distinct, each dimension is listed, and the validation time is shown. Only a final `valid` decision publishes the PDF as signed. `indeterminate` is shown as "not confirmed" with the reason and no signed download.

### 4.4 Pages

| App | Console |
|---|---|
| Início: sign a document, pending, recent | Visão geral: applications, recent requests, webhook failures |
| Documentos: list, search, detail, versions | Aplicações: list, create, detail, return URLs |
| Assinaturas: requests and history | Solicitações: list, detail, timeline |
| Assinar: hosted and own documents | Credenciais: create, rotate, revoke, last use |
| Configurações: profile, security, sessions | Webhooks: endpoints, deliveries, retry, rotate secret |
| Plano e consumo: hidden until a commercial provider exists | Consumo e créditos: usage only until credits exist |
| Entrar, Criar conta, Verificar e-mail, Recuperar senha | Documentação, Configurações |

Shared design system in `resources/js/ui`: tokens, navigation shell, button, form field, table, dialog, alert, status badge, and loading, empty and error states. It uses React 19, Inertia 2, TypeScript, Tailwind 4 and shadcn components copied into the repository (SPEC §25.1). App and Console differ in navigation and page folders only. Accessibility target: WCAG 2.2 AA. A dashboard block appears only when it has real data behind it.

## 5. Hosted signing

### 5.1 Flow

1. The application uploads a PDF and creates a signing request with the signer's e-mail, purpose, expiry and optional return URL.
2. The API returns `signing_url` = `https://app.<domain>/sign/<request-id>#t=<token>` **once**, in the `201` answer of the creation. The token is stored only as SHA-256, so no later answer (GET or replay) can show it again; a new URL comes only from an explicit `POST /signing-requests/{id}/signing-url` (amendment A1, 19/12/2026).
3. The external system sends the person there. The landing page reads the token from the fragment, removes it from the address bar and exchanges it by `POST`.
4. The person signs in or registers **with the intended e-mail address, verified**. The request is bound to their membership and the token is spent.
5. The journey of §4.3 follows. The result page offers the return URL with the request id and nothing secret.
6. A webhook announces the outcome. The application reads the status and downloads the PDF with its own credential.

### 5.2 Binding the signer

Recommended (MD-05): a new request state `awaiting_signer` in which `signer_membership_id` is empty. Claiming the invitation sets it once, with role `signer` in the requesting tenant, and opens the request. `StartAttempt` already requires `open`, so an unbound request cannot be signed, and one id serves the API, the claims' `transaction_id` and the webhook. That signer sees only their own requests there, as today, and needs no subscription.

**Registered signer, not guest (recommended, MD-03).** The authorization claims, consent, audit and recovery all name a user. A guest would need a second identity model and would leave weaker evidence of who consented. The cost is one registration step; the invitation fills in the address to reduce it. A guest flow can come later as a user with limited credentials, not as a signer without identity.

### 5.3 Controls

| Risk | Control |
|---|---|
| Token leaks by log, referrer or history | fragment only, removed on load, stored as SHA-256, `no-referrer`, no third-party resource, never in an audit or log field |
| Link used as permission to sign | the token only lets the intended person claim the request; session, consent page, native consent and single-use authorization are still required |
| Wrong person | verified e-mail must equal the intended address; a mismatch shows a neutral message and reveals neither address nor document |
| Replay, expiry, cancellation | token spent on claim; expires with the request; a new URL invalidates the old one |
| Document swapped | the request names one immutable version; its hash is in the manifest, the claims and the Engine preparation |
| Open redirect | return URL must match exactly one registered for the application |
| Strict cookie on entry from another site | the landing page needs no session; its same-origin requests carry the cookie. The cookie is not relaxed |
| Cross-tenant access | composite tenant keys as today; "not found" for everything else |

Three identities stay distinct in code, interface and audit: the **application** that asked, the **user** who signed in and consented, and the **certificate holder** stated in the certificate. The MVP shows the holder to the signer. Blocking a holder who differs from the expected person is required by SPEC §11 and must be designed before operational signing (MD-09).

## 6. Security boundaries

**P3-Q12** (application origin different from the issuer): not needed, because external sites only redirect. It stays open for P4. The host check `claims.origin == issuer` (plan P3 §6.1) fits this topology exactly; authorize it before D5.

**P3-Q13** (IP and loopback origins): decide before D3. Recommended: distributed builds accept DNS names only, development builds also accept `localhost`. A self-hosted installation then needs a name and a certificate its computers trust, even on a private network.

| Decision | Needed before |
|---|---|
| Issuer is the App host; one signing origin (MD-02) | MVP-1 |
| P3-Q13 | P3-D3 |
| Certificate disclosure policy (plan P3 §5) | P3-D4 |
| §6.1 host check; threat model of ADR-0019 | P3-D5 |
| P3-Q12 | definitive P4 SDK |

Rules for every surface:

- **Sessions:** App and Console have separate host-only cookies and separate sessions for the same account. The session records its surface and is refused on another. Single sign-on between them is deferred.
- **Console access** needs an active `admin` membership **and** developer access explicitly activated for that workspace. A session alone gives nothing.
- **CSRF:** the existing token rule on every session route. The API accepts no cookie and needs none.
- **CORS:** none on App, Console or API. Integrations are server to server; `/api/v1/instance` and JWKS keep their current public header.
- **CSP:** `default-src 'none'` plus `'self'` for scripts, styles, images, fonts, connections and the PDF worker; no inline script, no `eval`, no framing, no third party.
- **Extension:** only the issuer origin is ever approved. Console and API pages never talk to it.
- **Uploads, e-mail, names and webhook URLs** are untrusted input. Logs carry ids and codes only.
- **Roles** for the MVP: administrators manage documents, requests and developer access; a signer sees and signs what is addressed to them. This answers the A2b F6 gate for the MVP routes only.

## 7. Public API and webhooks

The contract will be `packages/protocol/openapi/hub-public.v1.yaml`, written by MVP-3 before its controllers. It uses the SPEC §6 names:

| Method and path | Scope | Milestone |
|---|---|---|
| `POST /documents`, `GET /documents/{id}`, `POST /documents/{id}/versions` | `documents:write`, `documents:read` | 3 |
| `POST /signing-requests`, `GET /signing-requests/{id}` | `requests:write`, `requests:read` | 3 |
| `POST /signing-requests/{id}/cancel` | `requests:write` | 3 |
| `POST /signing-requests/{id}/signing-url` (**new**: issues a new URL, ends the old one, only while `awaiting_signer`, creates nothing and is not a new unit of use) | `requests:write` | 3 |
| `GET /application` (**new**, implemented in milestone 3 Part A: confirms a credential and names its application, environment and scopes; no extra scope, no secret) | any valid credential | 3 |
| `POST /signing-requests/{id}/retry` | `requests:write` | 5 |
| `GET /signing-requests/{id}/download` | `artifacts:read` | 5 |
| `/webhook-endpoints`, `/webhook-endpoints/{id}/deliveries`, `.../rotate-secret`, `.../retry` (**new**) | `webhooks:manage` | 5 |

`consent`, `local/certificate` and `local/result` remain session routes of the App. No application credential can call them, so a developer can never consent or sign for a holder.

- **Credential:** `Authorization: Bearer sp_sandbox_<id>_<secret>`, 256-bit random secret, shown once, stored as SHA-256 and compared in constant time. It has scopes, optional expiry, last use and immediate revocation; rotation allows two active credentials. Recommended as a small table of its own, because the Hub uses no Eloquent models and Sanctum would bring them in for this alone (MD-06).
- **Ownership:** every query carries tenant and application. An application sees only what it created.
- **Idempotency:** `Idempotency-Key` is required on creation and scoped to tenant, application and operation. The first success is `201`; a repeat with the same key and content within 24 h is `200` with `Idempotent-Replay: true`, creates nothing and carries the stable result of the creation (documents and versions: the same body; signing requests: identity and fields fixed at creation, `replayed: true`, **never** `signing_url`, a token or the current state). Other content: `IDEMPOTENCY_CONFLICT`; original still running: `CONFLICT`. A repeat is authenticated and authorized again, so it cannot get around an expired, revoked or under-scoped credential. It needs its own table, because the existing one is tied to a membership, and it never stores a token or a signing URL (amendment A1).
- **Errors:** the existing `HttpError` and registry. **Lists:** opaque cursor, at most 100. **Times:** RFC 3339 UTC. **Ids:** UUIDv7. **Limits:** per credential and per tenant, `429` with `Retry-After`.
- **Versioning:** additive changes inside `v1`; a breaking change needs `v2` and a migration period.
- **Public status** is computed in one place from request, attempt and artifact: `awaiting_signer`, `awaiting_certificate`, `preparing`, `awaiting_consent`, `awaiting_signature`, `finalizing`, `validating`, `signed`, `failed`, `cancelled`, `expired`, `validation_indeterminate`.
- **Sandbox:** the only environment in the MVP, enforced by a database check. "Live" is added with the production gates.

**Webhooks.** `signature.signed`, `signature.failed`, `signature.expired` and `signature.cancelled` (**new**). Body: `event_id`, `event_version`, `type`, `request_id`, `external_reference`, `status`, `occurred_at`, `environment`. No PDF, e-mail, CPF or certificate data.

- Header with timestamp and HMAC-SHA-256 over `timestamp.body`; receivers reject old timestamps and repeated `event_id`. During rotation both secrets sign. Secrets are encrypted at rest and shown once.
- The event row is written in the same transaction as the state change (outbox). Delivery is at least once, with exponential backoff, a final failed state and manual retry. Delivery never touches signing or credits.
- Outbound client: HTTPS only, resolved address checked and pinned, private, loopback, link-local and metadata ranges refused, no redirects, small response limit, short timeouts. It is the second outbound client allowed by `ArchitectureTest`.

**Processing.** PostgreSQL outbox plus a scheduled worker command, the pattern `signport:reconcile` already uses. Valkey and Horizon (ADR-0008) are deferred until load needs them (MD-07).

## 8. Cloud, self-hosted and money

### 8.1 Same product

| Capability | Self-Hosted | Cloud |
|---|---|---|
| App, Console, API, hosted signing, webhooks | yes | yes |
| Authorization, isolation, audit and cryptographic rules | identical | identical |
| SignPort account, license key, billing connection, telemetry | never required | own account only |
| Signature limits set by SignPort | none | by plan or credits |
| Domains, storage, e-mail, retention | operator | SignPort |
| Support, backup, monitoring, updates | operator | contract |
| Certificates, timestamp and cloud-certificate services | third-party terms | third-party terms |

### 8.2 Entitlements

One Hub interface, asked when a signing request is created and settled when it ends: `reserve(request)`, `capture(request)`, `release(request)`, `usage(tenant)`.

- `SIGNPORT_DEPLOYMENT` is `self_hosted` or `cloud`, has no default, and is recorded at installation. A mismatch or an unknown value stops the Hub from serving. No request, tenant or database setting can change it.
- `self_hosted` allows everything and counts usage. `cloud` without a working commercial provider **refuses** new requests; it never falls back to unrestricted.
- The development provider uses synthetic balances and is refused outside development and testing.
- Entitlement is never a security check, and a security refusal never depends on it. A commercial service receives tenant, request id, quantity and time; never documents, names, certificates or keys.

### 8.3 Subscriptions and credits

Two separate sources, and one request uses exactly one of them, chosen at creation: requests made in the App use the **subscription** allowance; requests made by the API use the application tenant's **credits**. The invited signer never pays.

**Credit ledger:** append-only entries (`purchase`, `reserve`, `capture`, `release`, `refund`, `adjustment`), each with a unique business reference, and one locked account row per tenant with `available` and `reserved`, both never negative.

| Event | Credits |
|---|---|
| application, upload, status, download, webhook retry, sandbox | none |
| signing request created | `reserve`, in the same transaction; no balance means no request |
| published `signed` result | `capture`, once per request |
| cancelled, expired or definitively failed | `release` |
| unknown or `validation_indeterminate` | stays reserved until reconciliation decides |
| new attempt of the same request | same reservation |

Four facts are independent: authorization consumed, request state, PDF finalized, credit settled. Settlement is driven by the outbox after publication, so an accounting failure is retried alone and never repeats a signature or withholds a finished PDF. A consumed authorization is not billable by itself.

**Subscriptions:** plan, status (`active`, `past_due`, `grace`, `cancelled`), entitlements, period allowance, usage. Payment failure leads to grace and then to blocking **new** requests. Documents already finalized stay downloadable for the retention period in every status.

Prices, quotas and the unit (one credit per finalized signature is the working assumption) are not decided. The MVP builds only the interface, the self-hosted and development providers and usage counting.

### 8.4 Repository boundary

| Part | Place |
|---|---|
| Platform, entitlement interface, usage, self-hosted provider, infrastructure | this repository, AGPL-3.0-or-later |
| Credit ledger and subscription state | recommended here too, under AGPL: auditable and without secrets |
| Payment gateway adapter, invoicing, managed operations | separate service behind an HTTP contract, later |

**Needs legal review (MD-08)** before any closed Cloud code: how AGPL section 13 applies to Cloud changes to the Hub; whether a closed component loaded in the Hub process is allowed, since outside contributions arrive under DCO without a CLA and cannot be relicensed by the maintainer alone; and personal data duties under LGPD as operator of the service. The name is a separate risk: a Swedish signature service called Signport exists and L09 is unresolved, which matters more for a commercial service than for source code.


## Amendment A1 (19/12/2026): public contract still in development

Maintainer decisions on the public API `v1` before Part B: (1) `GET /api/v1/application` is part of the contract; (2) idempotent creation answers `201` first and `200` on a repeat, with the replay rules above, which removes the earlier promise of "same status and body"; (3) the invitation token is stored only as SHA-256, so `signing_url` is disclosed once and a replay returns the request identity without it; (4) `POST /signing-requests/{id}/signing-url` is the only way to get a new link and ends the previous one. These change only the new public contract (`hub-public.v1.yaml`), not Protocol 1, Protocol 2, the Engine or any P1.5 contract.

### Rules for the Part B idempotency table (from the A1 review)

1. Unique key `(tenant_id, application_id, operation, idempotency_key)`; the content hash is a column, not part of the key, so the same key with other content is `IDEMPOTENCY_CONFLICT`, not a second creation.
2. The content hash is a keyed HMAC (the signing request body holds the signer's e-mail), over the validated and normalized fields, not the raw bytes (key order and spacing must not cause a false conflict). For documents: the PDF's SHA-256, `type_label` and `X-File-Name`.
3. "Still running" must produce `409 CONFLICT`: take `pg_try_advisory_xact_lock` on a hash of the key tuple, or use `lock_timeout` and map SQLSTATE `55P03`, never let the second caller wait and then answer 200.
4. A signing request is created in one transaction: idempotency row, request, token hash and the entitlement reserve. A crash after the commit and before the response leaves the retry with the `200` replay and no `signing_url`; the client calls `POST .../signing-url`.
5. Documents depend on MVP-2: the file store is outside the transaction. The idempotency row is committed with the document service's transaction (the service accepts an outer transaction) or a `pending` row carries a lease that a retry may take over; no retry is locked out for 24 h by a crash.
6. A row older than 24 h never blocks the key: take it over in the same transaction (`ON CONFLICT ... DO UPDATE ... WHERE expires_at <= now()`).
7. The stored replay holds no token and no signing URL. The document replay stores the 201 body (the first version).
8. `POST .../signing-url` locks the request row (`FOR NO KEY UPDATE`), updates the invitation only while `awaiting_signer`, and returns `issued_at`; Part B tests the race with the invitation claim.
