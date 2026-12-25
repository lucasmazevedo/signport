<!--
SPDX-License-Identifier: CC-BY-4.0
SPDX-FileCopyrightText: 2026 Lucas Azevedo
-->
# MVP-5 part B: result, signed document and API (implementation record)

Stacked on part A (finalization, PR #111). Part B adds the product experience and the read side of the outcome. It
changes no signing cryptography, no authorization claim, no Engine contract and adds no dependency or migration.

## One read model, four doors

`SignedResults` is the only reader of an outcome. A `ResultRef` identifies a party and request. Every read rechecks
authority under the recovery lock in the transaction that reads the metadata or bytes. API reads also require the
credential, including the active `artifacts:read` grant. The Console checks developer access on the list and detail
queries and never serves file bytes.

| Door | Who | Rule |
|---|---|---|
| `forSigner` | the assigned signer | active user, tenant and membership; the request bound to that membership (`SignerAccess`) |
| `forLibrary` | tenant administrator | `requireLibraryAccess`; request of the same tenant |
| `forApplication` | the application | request created by that application (`application_signing_requests`) |
| `forConsole` | developer of the workspace | request created by an application of the workspace; no file is served |

`ResultState` turns stored facts into the ten user-facing states (awaiting signature, received, processing,
validating, signed and validated, invalid, not confirmed, awaiting reconciliation, cancelled, expired). `signed` is
reported only for a closed request, which the database allows only after a published artifact. A validation decision
alone cannot establish publication. A valid decision without publication is identified separately in the App and
Console. The App reads signature validity and the certificate match from the report flags when the corresponding
dimensions are absent. A false flag alone does not establish a failed check.

## Signed file

Served only when the request is closed, its attempt is `signed`, the artifact is published, no integrity incident is
open, the installation is serving, and the stored bytes still match the recorded size and SHA-256 (else 503, no byte
sent). Headers: `application/pdf`, `attachment`, `nosniff`, `no-store, private`. Every download is audited
(`signature.downloaded`) without content. The detail `kind` identifies the party. The App viewer sends
`?preview=1` for the `preview` phase. The default phase is `download`. This is a client declaration and cannot establish
a human gesture. Both App paths share a limit of 30 reads per minute per signed-in user. A deployment with multiple
instances needs a shared atomic limiter for a common bound. The signed file is a derivative: the original version is never replaced.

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

- Browser layout checks use synthetic page data. Most HTTP tests use a scripted Engine. In contrast,
  `FinalizationLabTest` binds the real adapter and the synthetic laboratory Engine, then exercises the App through
  the HTTP kernel. It checks the report, byte equality, digest, access denial and audit events. This does not test
  a physical signer or a browser connected to a signing device.
- All results are marked sandbox/development; nothing says or implies legal value, ICP-Brasil conformity or
  operational approval.
- The adapter over #107 exists. The default binding remains inert outside explicit test setup.
- Holder policy (H-1) is not implemented; publication outside development/testing stays blocked by `HolderPolicy`.
