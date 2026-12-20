# SignPort MVP — delivery plan

**Status: approved for development on 19/12/2026 with [ADR-0020](../architecture/ADR-0020-accelerated-mvp-delivery.md); decisions recorded there.** What is built: [product architecture](MVP-product-architecture.md) (cited as *PA*). Ready prompts for MVP-1 to MVP-3: [handoff prompts](MVP-handoff-prompts.md). A milestone proves product behaviour in development; it is never formal acceptance of a phase.

## 1. Outcomes

| | Demonstration |
|---|---|
| **A — user** | registers, uploads a PDF, reviews it, signs with a synthetic certificate, downloads the result |
| **B — developer** | a Laravel sample sends a PDF and a request, redirects the signer, receives the webhook, downloads the signed PDF |
| **C — operator** | installs with the documented Compose profile on their own domain and repeats A and B with no SignPort service |

All three run in development mode with synthetic certificates and say so on screen. Real signatures need the gates of §4.

## 2. Tracks

| Track | Can start now | Waits for |
|---|---|---|
| **A — local signing** (P3) | D2b implementation (authorized, other session) | D3: P3-Q13 and the grant experiments. D4: D3 and the certificate disclosure policy. D5: D4, D2b, the ADR-0019 threat-model decision |
| **B — web** | MVP-1, then MVP-2 | ADR-0020, MD-01, MD-02, MD-04 |
| **C — developer** | public API contract draft after MVP-1 | MVP-1; document routes wait for MVP-2 part a |
| **D — physical and normative** | Windows 11 and remaining A1 cases, when the machine is available | A3 hardware; LPA activation decision. Blocks no MVP milestone, blocks every real signature |

Order and concurrency:

```mermaid
flowchart LR
  M1[MVP-1 identity and foundation] --> M2a[MVP-2a document intake]
  M1 --> M3a[MVP-3a applications and credentials]
  M2a --> M2b[MVP-2b documents UI]
  M2a --> M3b[MVP-3b API requests and Console]
  M3a --> M3b
  M3b --> M4a[MVP-4a signing on the server]
  M4a --> M5[MVP-5 finalization and webhooks]
  D2b --> D5
  D3 --> D4 --> D5
  M4a --> M4b[MVP-4b signing in the browser]
  D5 --> M4b
  M4b --> M6[MVP-6 self-hosted and demonstration]
  M5 --> M6
```

**MVP-2 and MVP-3 can run at the same time after MVP-1 is merged**, on one condition: MVP-3 does not write document code. It starts with applications, credentials and API authentication (3a) and adds document and request routes (3b) after MVP-2a is merged.

## 3. Milestones

| | Scope | Phase parts | Complexity | What makes it hard |
|---|---|---|---|---|
| **MVP-1** | accounts, personal workspace, surfaces, outbox, e-mail, React shell, CI for the frontend | P5 | Large | first browser code and npm graph in the Hub; public registration |
| **MVP-2** | intake, names, list, detail, preview, download, archive | P5 | Medium | upload limit exception; PDF preview isolation |
| **MVP-3** | applications, credentials, contract, API, request states, Console | P5 | Large | new machine principal; new request state |
| **MVP-4** | 4a hosted page, invitation, start, consent, result intake. 4b bridge client, certificate choice, unavailable states | P5, P4 (internal client) | Very large | new attempt states; depends on P3-D5 |
| **MVP-5** | Engine completion and validation, signed artifacts, reports, downloads, retry, webhooks, usage | P5 | Large | crash recovery; SSRF-safe delivery |
| **MVP-6** | Compose, web image, operator guide, cURL and Laravel sample, recorded demonstration | P8 (development only), P7 (sample only) | Medium | first runnable images; TLS for local names |

MVP-4a and MVP-5 can be one branch if the session is the same. MVP-2a and 2b may be one pull request only if no MVP-3 session is waiting. No other merge of milestones is recommended.

### Acceptance

**MVP-1.** Register, verify, sign in, recover a password and sign out everywhere, in a real browser. A verified user has one personal workspace with no manual step; repeated or concurrent verification creates no second one. Known and unknown addresses get the same answer. A Console session is refused on the App and the reverse. Unknown hosts get 404. Every P1.5 route, test and header rule still passes. No third-party request and no inline script in any page.

**MVP-2.** Upload a 20 MiB PDF; refuse a larger file, a non-PDF and `multipart`. Other routes still refuse more than 64 KiB. The user sees, searches, previews, downloads the exact bytes and archives. Another tenant gets "not found" on every route. A damaged stored file is never served. The file name appears in no log, audit row or manifest.

**MVP-3.** With cURL only: send a PDF, create a request, read its status, cancel it, get a new signing URL. Missing scope, revoked or expired credential, other application and other tenant are all refused. 32 concurrent creations with one idempotency key create one request. Requests and responses are checked against the OpenAPI document. The secret is shown once and is absent from database, logs and audit. The Console shows real requests only.

**MVP-4a.** The invited person claims a request once, only with the verified intended address. The server journey runs with the existing integration harness. A result for a cancelled, expired, held or unconsumed attempt is refused (second half of HUB-13). **4b.** The same journey in Chromium with the extension and the isolated test host; each missing component has its own message; closing the tab never causes a second signature.

**MVP-5.** A signed PDF is published only after a final `valid`. A crash at each step between result, Engine, artifact and database leaves one artifact or none, and reconciliation finishes it. Indeterminate results are never published. A webhook that fails, repeats or arrives late changes nothing else. Deliveries to private addresses, by redirect or by DNS change, are refused. An independent verifier (OpenSSL) accepts the demonstration PDF.

**MVP-6.** On a clean machine, following only the guide: install, create the first user, complete A and B, back up, restore. No traffic leaves for a SignPort service. Both domain profiles work.

## 4. Gates

| Work | Before P2 acceptance | Before P3 acceptance | Needs P3-D5 | Needs hardware | Needs normative or production decision |
|---|---|---|---|---|---|
| MVP-1, 2, 3, 4a, 5 | yes | yes | no | no | no |
| MVP-4b, full outcomes A and B in a browser | yes | yes | **yes** | no (synthetic) | no |
| MVP-6 in development mode | yes | yes | for the full journey | no | no |
| Real A1 signature by a user | **no** | **no** | yes | Windows 11, D7b | operational signing decision |
| A3 signature | **no** | **no** | yes | D7c | same, plus module list |
| People outside the project use it | **no** | **no** | yes | yes | a recordable pre-alpha risk acceptance (AC-28), which the build does not have |
| Cloud launch, payments | **no** | **no** | yes | yes | release gates B to D, legal review, L09, D-A14, D-A15 |

Formal acceptance of P4 and P5 stays after P3.

## 5. Ownership

One writer per shared area. Others ask for a change through a small pull request to the owner.

| Area | Owner | Rule |
|---|---|---|
| `apps/desktop/**`, trust store, D2b documents, ADR-0019 | D2b session | nobody else |
| `apps/extension/**` | track A | nobody else |
| `apps/engine/**` | none | no change planned; a need stops the milestone |
| `packages/protocol/openapi/hub-public.v1.yaml`, `schemas/v1/hub/**` | MVP-3, then MVP-5 | existing contracts unchanged |
| `packages/sdk-js/**` (internal bridge client) | MVP-4b | Apache-2.0, no Hub or extension import |
| `app/Domain/Tenancy`, accounts, sessions, surfaces, outbox | MVP-1 | later changes are additive |
| `app/Domain/Documents`, `OriginalStorage`, body limits | MVP-2 | MVP-3 only calls it |
| `app/Domain/Applications`, `routes/public-api.php`, request states | MVP-3, then MVP-4 | |
| `app/Domain/Signatures` results, `app/Domain/Engine` | MVP-4 and MVP-5 | one session |
| `resources/js/ui`, layouts | MVP-1 | later milestones add components, do not change existing ones |
| `resources/js/app/documents`, `resources/js/console` | MVP-2, MVP-3 | |
| `apps/hub/composer.*`, vendor manifests, `apps/hub/pnpm-lock.yaml` | one open pull request at a time | on conflict, regenerate from `main`; never merge by hand |
| `.github/workflows`, `tools/ci` | MVP-1, then whoever holds the open CI change | a change here runs every job |
| `ROADMAP.md`, `SPEC.md`, ADR index | one documentation change at a time | D2b first |

**Migrations.** New files only; merged ones never change. Reserved numbers: MVP-1 `000006`–`000009`, MVP-2 `000010`–`000019`, MVP-3 `000020`–`000029`, MVP-4 and MVP-5 `000030`–`000049`. Before merging, the file name must sort after every migration on `main`. Each table is altered by its owner only: `users`, `tenants`, `tenant_memberships` MVP-1; `documents`, `document_versions` MVP-2; `signing_requests` MVP-3; `signing_attempts` MVP-4. The exception is the developer-access flag on the membership, added by MVP-1 and used by MVP-3.

**Audit catalogue.** The event list is one `CHECK` constraint, so MVP-1 adds all MVP event names, target types and the `application` actor type in one migration. Later milestones add only the PHP cases they emit.

**Worktrees.** One session, one worktree, one branch from current `main`: `feat/mvp-1-foundation`, `feat/mvp-2-documents`, `feat/mvp-3-developer-api` and so on. Merge `main` into the branch when a dependency lands and before the final CI run; no rebase, no force push. If two branches touch the same file, the first to merge wins and the second adapts. Never use bare `git stash`: all worktrees share it.

## 6. Security review

One focused review per milestone, on the changed controls only:

| Milestone | Review covers |
|---|---|
| MVP-1 | registration, tokens, session surface and generation, host rules, CSP |
| MVP-2 | upload path, tenant checks, download headers, preview isolation |
| MVP-3 | credential storage, scopes, ownership, idempotency, unbound request state |
| MVP-4 | invitation claim, result intake, attempt transitions, bridge use |
| MVP-5 | publication, recovery, webhook client, HMAC |
| MVP-6 | secrets, exposed ports, proxy trust |

Unchanged components are not reviewed again. New controls get mutation entries in `apps/hub/tools/mutate.php`.

## 7. Working rules for a milestone

**One authorization covers:** repository inspection; code, tests and documentation inside the milestone's scope; approved dependencies from official registries; formatting, static analysis and targeted tests; commits with `git commit -s`; normal pushes; one draft pull request per part; Targeted CI runs; fixing ordinary CI failures and review findings inside the scope; one final report. No new prompt is needed for these.

**Validation:** targeted tests while developing; Quick CI on the pull request; one Targeted CI run (`scope=hub`, plus `protocol` when contracts change) on the final candidate. Full Milestone CI runs once after MVP-3 and once after MVP-5. Non-blocking findings go to one backlog list in the pull request, not to new stages.

**Stop and ask** when the work needs: a change to cryptography, authorization claims, issue, consume, revoke, consent manifest or Engine contract; a second signing origin; a change to a merged migration or weakening of a constraint; a dependency outside the approved list, a lifecycle script or an unfixed advisory; a license question; another track's files; a relaxed P1.5 test; anything in production, merge, tag, release, formal acceptance or operational signing.

Commits carry exactly one `Signed-off-by` and no AI attribution. Nobody merges without the maintainer.

## 8. Decisions

| ID | Decision | Recommendation | Needed before |
|---|---|---|---|
| **MD-01** | accept ADR-0020 and the texts of §9 | accept | MVP-1 |
| **MD-02** | issuer is the App host; keep `/api/v1` on the API host; separate hosts in Cloud, single domain supported | accept; fix the Cloud domain before its first lasting installation | MVP-1 |
| **MD-04** | frontend and Inertia dependency graph for development only, like P3-Q11 | accept the direct list in Prompt 40; the resolved graph is shown in the pull request | MVP-1 merge. **Done 19/12/2026:** exact graph approved for development (hashes in `apps/hub/DEPENDENCIES.md`) |
| **MD-07** | PostgreSQL outbox now, Valkey and Horizon later | accept; ADR-0008 stays the target | MVP-1 |
| **MD-03** | signer registers; no guest flow | accept | MVP-3 |
| **MD-05** | `awaiting_signer` request state with the signer set once | accept | MVP-3 |
| **MD-06** | own credential table instead of Sanctum | accept | MVP-3 |
| P3-Q13 | IP and loopback origins | DNS names only in distributed builds | P3-D3 |
| P3 §6.1 | host refuses an authorization whose origin is not the issuer | authorize as a small change | P3-D5 |
| **MD-08** | legal review of AGPL, Cloud code and LGPD; the L09 brand decision | start now, because it has outside lead time | Cloud code; any public launch |
| **MD-09** | how the expected holder (CPF) is stated and compared | design with MVP-5; mandatory before real signatures | operational signing |
| **MD-10** | retention, erasure and legal hold (with D-A14) | archive only in the MVP | any real personal data |
| **MD-11** | how to record pre-alpha risk acceptance (AC-28) | design after MVP-5 | first outside user |

## 9. Texts to apply on acceptance

Applied on 19/12/2026 in the pull request of ADR-0020, after the D2b documentation (#87) was merged.

**`ROADMAP.md`**
- After the first paragraph, with links to both documents: "Under ADR-0020, the listed P4, P5 and P8 components may be implemented as milestones MVP-1 to MVP-6 (delivery plan) while P2 and P3 acceptance is outstanding. Milestones are not phase acceptance."
- P4: "Brought forward: internal page-side bridge client (MVP-4b). SDK design and publication unchanged."
- P5: "Brought forward: MVP-1 to MVP-5. Formal acceptance after P3."
- P8: "Brought forward: development Compose profile (MVP-6)."
- Last line: "Each phase is implemented incrementally and reviewed before the next, except for the overlaps of ADR-0018 and ADR-0020."

**`SPEC.md`**
- §3 and §25.1: integration credentials in a Hub table with scopes (MD-06); Valkey and Horizon after the MVP, with a PostgreSQL outbox until then (MD-07).
- §6 states: add `awaiting_signer` before `awaiting_certificate`, for a request whose invited signer has not claimed it.
- §6 API: add `POST /signing-requests/{id}/signing-url` and the `/webhook-endpoints` routes; the public contract is `hub-public.v1.yaml`. Webhooks: add `signature.cancelled`.
- §12: the App, Console and API origins; the issuer is the App origin; single-domain profile.
- §13 and §21: reference to ADR-0020. §16.2: two Cloud commercial models (subscription and prepaid credits); billing stays outside the MVP.

**ADR index:** row for 0020.

## 10. Backlog order

1. Merge the D2b documentation, then decide MD-01, 02, 04 and 07 and merge ADR-0020.
2. MVP-1, with D2b implementation in parallel.
3. MVP-2a and MVP-3a in parallel; decide MD-03, 05, 06 and P3-Q13 meanwhile. P3-D3 starts when D2b frees track A.
4. MVP-2b and MVP-3b in parallel; P3-D4.
5. MVP-4a and MVP-5; decide the D5 threat model and §6.1; P3-D5.
6. MVP-4b, then MVP-6.
7. Track D whenever the hardware is available.

**Deferred, still on the roadmap:** Bird ID and other cloud certificates; several signers; batches; organization administration and invitations to organizations; guest signers; single sign-on between surfaces; white label; payment gateway, plans and credit purchase; PHP SDK; analytics; mobile apps; public website; timestamp and long-term profiles; early structural PDF check; physical erasure.

**Findings to check in MVP-1:** `ArchitectureTest` says HTTP code never uses `App\Domain\Signatures`, but `AttemptStatusController` imports `AttemptStatus` from it, so that rule may not be detecting violations. Read from the source, not tested.
