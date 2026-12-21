<!--
SPDX-License-Identifier: CC-BY-4.0
SPDX-FileCopyrightText: 2026 Lucas Azevedo
-->
# MVP-5 part B: result, signed document and API (implementation record)

Stacked on part A (finalization, PR #111). Part B adds the product experience and the read side of the outcome. It
changes no signing cryptography, no authorization claim, no Engine contract and adds no dependency or migration.

## One read model, three doors

`SignedResults` is the only reader of an outcome. Each door returns a `ResultRef` and answers "not found" for anything
that is not its own; every read requires a `ResultRef`.

| Door | Who | Rule |
|---|---|---|
| `forSigner` | the assigned signer | active user, tenant and membership; the request bound to that membership (`SignerAccess`) |
| `forLibrary` | tenant administrator | `requireLibraryAccess`; request of the same tenant |
| `forApplication` | the application | request created by that application (`application_signing_requests`) |
| `forConsole` | developer of the workspace | request created by an application of the workspace; no file is served |

`ResultState` turns stored facts into the ten user-facing states (awaiting signature, received, processing,
validating, signed and validated, invalid, not confirmed, awaiting reconciliation, cancelled, expired). `signed` is
reported only for a closed request, which the database allows only after a published artifact.

## Signed file

Served only when the request is closed, its attempt is `signed`, the artifact is published, no integrity incident is
open, the installation is serving, and the stored bytes still match the recorded size and SHA-256 (else 503, no byte
sent). Headers: `application/pdf`, `attachment`, `nosniff`, `no-store, private`. Every download is audited
(`signature.downloaded`) without content. The signed file is a derivative: the original version is never replaced.

## App

`/assinaturas/{id}/resultado` (page), `/resultado/estado` (read-only JSON), `/assinado` (file). Polling is GET only,
never overlaps, backs off (3 s to 30 s, 20 minutes at most), pauses while the tab is hidden or the network is down and
stops on a settled state or a lost session. A refresh, a second tab or the loop cannot cause a second signature: no
route reached from the page starts or repeats one. Also: filters on the list, counts on the start page, links from
the request pages and the document page, and the result in the Console.

## Public API (additive, `artifacts:read`)

`GET /signing-requests/{id}/result`, `/validation`, `/signed-document`. Bearer only, own application only, no cookie.
Contract: OpenAPI, JSON Schema (`SigningResult`, `SigningValidation`, `ValidationSummary`, `SignedDocument`), positive
and negative fixtures, protocol tests. A request that is not `signed` has no file (409).

## Evidence boundaries

- Every published state in tests and in the browser evaluation is a **fixture** (scripted `FinalizationEngine` or
  rows written with triggers off in a development database). None is an Engine decision.
- All results are marked sandbox/development; nothing says or implies legal value, ICP-Brasil conformity or
  operational approval.
- The production `FinalizationEngine` adapter over PR #107 does not exist yet; the inert default stays fail-closed.
- Holder policy (H-1) is not implemented; publication outside development/testing stays blocked by `HolderPolicy`.
