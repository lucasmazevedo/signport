# SignPort MVP — implementation handoff prompts

Prompts 40 to 42 for the [delivery plan](MVP-delivery-plan.md). **Writing them does not authorize them:** each one starts only when the maintainer sends it, after ADR-0020 is accepted and merged. MVP-2 and MVP-3 may run at the same time after MVP-1 is merged, under the split stated in Prompts 41 and 42.

## PROMPT 40 — MVP-1: Identity and Application Foundation

```text
Implement SignPort MVP-1. Report in Brazilian Portuguese; follow the repository's language and code conventions.

PREREQUISITES. Stop if one is missing.
- ADR-0020 is Accepted on main, with MD-01, MD-02, MD-04 and MD-07 decided.
- Read CLAUDE.md, AGENTS.md, apps/hub/AGENTS.md, apps/hub/README.md, docs/plans/MVP-product-architecture.md (PA) and docs/plans/MVP-delivery-plan.md (DP). DP section 5 (ownership) and section 7 (working rules, stop conditions) bind you.
- New worktree from current main, branch feat/mvp-1-foundation. Touch no other worktree.

SCOPE
1. Surfaces (PA 3): SIGNPORT_CONSOLE_ORIGIN and SIGNPORT_API_ORIGIN, validated like the issuer, empty meaning the issuer origin; one host rule per surface; routes/app.php, routes/console.php and an empty routes/public-api.php. P1.5 routes stay on the issuer host, unchanged. Both the multi-host and the single-domain profile work.
2. Accounts (PA 4.1): registration (closed by default, open, invite), e-mail verification, login, logout, password recovery and change, profile, sign out everywhere through a per-user session generation. Single-use random tokens stored as SHA-256. Operator command for the first user.
3. Personal workspace: tenant kind, created on verification in one transaction with the admin membership and default document type labels. Add the developer-access flag on the membership, off, with no way to switch it on yet.
4. Sessions: separate host-only cookies; the session records its surface and is refused on another. SameSite=Strict stays.
5. Outbox: outbox_events and a scheduled worker command using FOR UPDATE SKIP LOCKED with bounded retries. E-mail goes through it; the worker creates the token when it sends, so no plaintext token is stored.
6. Audit: one migration with every event name, target type and the application actor type that MVP-1 to MVP-5 need. Derive the list from PA and show it in the pull request.
7. Frontend: React 19, Inertia 2, TypeScript, Vite, Tailwind 4 and shadcn components in apps/hub/resources/js, with ui/, app/ and console/. App pages: Início with real empty states, account and authentication pages, Configurações. Console: sign in and an "access not active" page. Restyle login, consent and attempt status without changing their rules. Permanent development notice. Text in pt-BR from one catalogue.
8. Errors: HTML error pages for browser surfaces; API routes keep the canonical HttpError.
9. CI: a frontend job (frozen install, types, lint, unit tests, build, artifact check) and its path rule in tools/ci with tests.

DEPENDENCIES. Direct packages allowed, exact versions, lockfile, compatible license, no lifecycle script:
- Composer: inertiajs/inertia-laravel.
- npm: react, react-dom, @inertiajs/react, vite, @vitejs/plugin-react, laravel-vite-plugin, tailwindcss, @tailwindcss/vite, typescript, React type packages, the Radix primitives used, class-variance-authority, clsx, tailwind-merge, lucide-react, vitest, jsdom, Testing Library, @biomejs/biome, and the already approved playwright-core 1.64.1.
Confirm versions and APIs in the official documentation. Regenerate the vendor manifests and record the graph as apps/extension/DEPENDENCIES.md does. Approval of the graph is the maintainer's, at merge.

SECURITY BOUNDARIES
- Do not change issue, consume, revoke, JWKS, instance, keyring, consent manifest, Engine code or packages/protocol.
- The same answer for known and unknown addresses on registration, login and recovery. Rate limits by address and network.
- Check the hashing driver and the bcrypt 72-byte limit; choose and document the password rule.
- CSP without inline script, eval or third parties. No token, address or password in logs or audit.
- The only new outbound path is SMTP.

TESTS
- P1.5 suites unchanged and passing. ArchitectureTest: one route list per file; check whether its "Signatures stay out of HTTP" rule detects violations (DP section 10) and fix the rule if it does not.
- Feature and integration: each flow; expired, reused and concurrent tokens; concurrent verification; enumeration; session fixation; wrong surface; wrong host; both domain profiles; outbox crash and retry.
- Browser: register, verify, sign in, recover, sign out everywhere; keyboard use; no third-party request. Say what could not run locally.
- Mutation entries for each new control. One focused security review (DP section 6).

DELIVERY
- Commits with git commit -s, exactly one sign-off, no AI attribution, no git add -A. At most two draft pull requests: backend foundation, then interface. Quick CI and one Targeted CI run (scope=hub) on the final candidate.

AUTONOMY. Fix ordinary test, lint, CI and review findings inside this scope without asking.

STOP for any condition of DP section 7, for a package outside the list, or if a P1.5 test would have to be relaxed.

DONE when the MVP-1 acceptance of DP section 3 passes with recorded evidence. Do not merge and do not start MVP-2 or MVP-3. Final report: what works, what was not tested, the dependency graph for approval, backlog, and what MVP-2 and MVP-3 can now use.
```

## PROMPT 41 — MVP-2: Document Management

```text
Implement SignPort MVP-2. Report in Brazilian Portuguese; follow the repository's language and code conventions.

PREREQUISITES. Stop if one is missing.
- MVP-1 is merged and its post-merge CI passed.
- Read CLAUDE.md, AGENTS.md, apps/hub/AGENTS.md, apps/hub/README.md, docs/plans/MVP-product-architecture.md (PA) section 4, and docs/plans/MVP-delivery-plan.md (DP) sections 3, 5 and 7, which bind you.
- New worktree from current main, branch feat/mvp-2-documents. An MVP-3 session may be running: part A below unblocks it, so deliver part A first as its own pull request.

PART A — intake (feat/mvp-2-documents, first pull request)
1. Domain: create a document with its first version, and add a version, from a byte stream. The service receives an already authorized writer, so that MVP-3 can call it for an application without editing it. Describe that interface in the pull request.
2. Metadata by additive migration (000010 to 000019) on documents: private file name, creator, creation time, archive time. Keep the controlled type label for the consent manifest. The immutability triggers stay as they are.
3. Upload: one application/pdf body on a dedicated route, up to max_document_bytes (20 MiB). Review LimitRequestBody, ValidatePostSize and the image's post_max_size; every other route keeps its present limit and multipart stays refused. Bounded memory. No partial document after an interrupted upload.
4. Checks: size, header, SHA-256. Do not claim that a PDF is safe or valid; the Engine decides at preparation.
5. Reads: list with search and cursor pagination, detail, and download with hash re-verification.

PART B — interface (second pull request)
6. Documentos: upload with progress and clear errors, list, search, empty states, detail with versions and signing history, archive. Início shows recent documents.
7. Preview: pdfjs-dist, self-hosted worker, canvas only; evaluation, scripting and XFA off; limits on pages rendered at once; failure falls back to download.
8. Download: attachment, nosniff, no-store, controlled file name that is safe in the header. No public file URL.
9. "Assinar" leads to an honest "not available yet" state until MVP-4.

DEPENDENCIES. Only pdfjs-dist, exact version, with the same assessment as MVP-1. Anything else: stop.

SECURITY BOUNDARIES
- Tenant and role checked in every query under the existing locks; "not found" for anything outside the tenant.
- The file name never reaches a log, audit row, consent manifest or authorization.
- The consent route and its exact-bytes rule (AC-39) do not change.
- No change to apps/engine, packages/protocol, request or attempt tables, issue or consume. No physical deletion (MD-10).

TESTS
- Limits at the boundary, one byte over, missing or false Content-Length, aborted upload, non-PDF, multipart; other routes still at 64 KiB.
- Cross-tenant and wrong-role access on every route; archived documents; concurrent versions; missing, altered or linked storage file; hostile file names.
- Browser: upload, preview, search, download with identical hash; a PDF with scripts runs nothing.
- Mutations for ownership, limits and hash checks. One focused security review.

DELIVERY. Commits with git commit -s, exactly one sign-off, no AI attribution, no git add -A. Two draft pull requests, Quick CI, and one Targeted CI run (scope=hub) per final candidate. Merge main into the branch when needed; no rebase or force push. Lockfiles follow DP section 5.

AUTONOMY. Fix ordinary test, lint, CI and review findings inside this scope without asking.

STOP for any condition of DP section 7, or if the work needs an Engine route, weaker immutability or an MVP-3 file.

DONE when the MVP-2 acceptance of DP section 3 passes with recorded evidence. Do not merge. Final report: what works, what was not tested, the intake interface for MVP-3, backlog.
```

## PROMPT 42 — MVP-3: Developer Integration Foundation

```text
Implement SignPort MVP-3. Report in Brazilian Portuguese; follow the repository's language and code conventions.

PREREQUISITES. Stop if one is missing.
- MVP-1 is merged and its post-merge CI passed. MD-03, MD-05 and MD-06 are decided.
- Part B also needs MVP-2 part A merged. Do not write document storage or intake code yourself.
- Read CLAUDE.md, AGENTS.md, apps/hub/AGENTS.md, packages/protocol/AGENTS.md and README, docs/plans/MVP-product-architecture.md (PA) sections 5 to 8, and docs/plans/MVP-delivery-plan.md (DP) sections 3, 5 and 7, which bind you.
- New worktree from current main, branch feat/mvp-3-developer-api.

PART A — applications and access (first pull request)
1. Contract first: packages/protocol/openapi/hub-public.v1.yaml and schemas/v1/hub, with fixtures and tests, for the milestone 3 routes of PA 7. Use the existing HttpError, registry and common types. Add the file to the lint script. Existing contracts do not change.
2. Developer access: explicit, audited activation by the workspace administrator. Without it the Console shows only activation.
3. Applications and credentials (PA 7): scoped, sandbox only by database check, secret shown once and stored as SHA-256, optional expiry, last use, rotation with two active credentials, immediate revocation, exact return URLs.
4. API surface: bearer authentication on the API host, no session or cookie, scope check per route, limits per credential and tenant. An application principal separate from the user Actor; audit uses the application actor type.
5. Console: Aplicações and Credenciais.

PART B — requests (second pull request, after MVP-2 part A)
6. POST /documents, GET /documents/{id} and POST /documents/{id}/versions through the MVP-2 service.
7. Signing requests: create, read, cancel, new signing URL. Migration (000020 to 000029): state awaiting_signer with the signer set once, owning application, external reference, expiry, return URL, invitation token as SHA-256, intended e-mail encrypted with a keyed hash for comparison. StartAttempt must keep refusing anything that is not open.
8. Public status computed in one class (PA 7). Expiry through the existing reconciliation pattern.
9. Required Idempotency-Key on creation, in its own table, safe under concurrency and crash.
10. Entitlement interface (PA 8.2) with the self-hosted and development providers, SIGNPORT_DEPLOYMENT without default, usage counting. No prices, plans, ledger or payment.
11. /sign/{request}: a page that only explains that hosted signing arrives in MVP-4. It reads, logs and claims no token.
12. Console: Visão geral, Solicitações with timeline, and a quick start with cURL examples that run in a test.

SECURITY BOUNDARIES
- No application credential can consent, start an attempt, obtain an authorization, deliver a result or reach the Engine. Test each one.
- Every query carries tenant and application; "not found" otherwise.
- No secret, token, e-mail or file name in logs, audit, errors or URLs other than the signing URL returned to its creator.
- No CORS. No outbound call: webhooks are MVP-5.
- Do not change issue, consume, revoke, claims, the consent manifest, apps/engine, Documents or OriginalStorage.

DEPENDENCIES. None new. Sanctum is not used (MD-06).

TESTS
- Contract: every request and response checked against the OpenAPI document; Protocol suite.
- Credential: each scope, expired, revoked, rotated, other application, other tenant, malformed, last use, limits.
- Requests: 32 concurrent creations with one key; same key with another body; crash between steps; expiry against cancellation; unbound request never signs; signer set once.
- Deployment mode missing, unknown or changed: closed. Cloud without a provider: refuses new requests.
- Mutations for scope, ownership, signer binding and idempotency. One focused security review.

DELIVERY. Commits with git commit -s, exactly one sign-off, no AI attribution, no git add -A. Two draft pull requests, Quick CI, Targeted CI for hub and protocol on the final candidate. Full Milestone CI once after part B. Merge main when MVP-2 lands; no rebase or force push. Lockfiles follow DP section 5.

AUTONOMY. Fix ordinary test, lint, CI and review findings inside this scope without asking.

STOP for any condition of DP section 7, or if the work needs a change to an existing contract, to Documents, or a weaker signer constraint than MD-05.

DONE when the MVP-3 acceptance of DP section 3 passes with recorded evidence. Do not merge. Final report: what works, what was not tested, the published contract, backlog, and what MVP-4 can now use.
```
