# P2 — Desktop Agent: technical plan

**Status: formally approved by the maintainer on 13/12/2026**, with decisions P2-D1..P2-D10 under their recorded conditions (§14) and one focused independent review (§16). The approved text had SHA-256 `428b21472f3fc4dcfd31867ef3511a0dd31092953829b1ca173853894b546ec4`; later edits record authorizations, results and the maintainer amendments listed in §14.1. **Accepted and merged: D0, CA-1 (PR #63, `a6dcd35`), D1 (PR #64, `2bb6583`), D2 (PR #65, `5446a09`).** **Stage states (§11.0):** formally accepted 5/10 (D0, CA-1, D1, D2, D5); integrated into `main` 8/10 (those, D3, D4 and D6). D3, D4 (PR #66) and D6 (PR #67) are implemented and integrated, **not accepted**: their physical evidence is outstanding. D5 is accepted on automated evidence with no operational module (§14.3). Milestone M1 is formally complete; M2 technical validation passed (§14.4), which accepts no hardware-dependent stage. Operational signing is closed. Every later batch of §11 needs its own authorization. P2 is not complete. Pre-alpha operation and production remain prohibited, and the P1.5 conditions are unchanged.

## 1. Scope and exclusions

**In scope:** on-demand Native Messaging host for Windows 11 x64 (protocol 1: `getVersion`, `getCapabilities`, `listCertificates`, `readCertificate`, `signHash`); local trust store and operator provisioning; strict authorization verification; native consent; single online consumption; RSA PKCS#1 v1.5 SHA-256 signing through CNG/CAPI, with PKCS#11 as fallback; developer registration of the Chrome/Edge host manifests; integration with the real Hub and Engine; hardware and VALIDAR evidence.

**Excluded:**

| Item | Owner |
|---|---|
| Extension, page bridge, origin permissions, popup onboarding and revocation UI | P3 |
| SDK JS | P4 |
| HTTP routes for `StartAttempt`, result and publication; issuer allow-list; final permission policy | P5 |
| MSI installer, code signing, authenticated updates, rollback, SBOM of the artifact | P8 |
| `signBatch` (reserved), Bird ID, TSA/LTV, macOS/Linux product, x86 unless a real driver requires it | later or separate decision |

**P2 / P3 trust boundary.** P2 delivers a trust store that can hold several instances and an *operator* provisioning command. P3 delivers the *user* onboarding from the browser. Onboarding through Native Messaging needs new actions, which protocol 1 does not have (closed contract): that is a P3 contract change.

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
  subgraph browser[Browser - untrusted input]
    P[Page] --> X[Extension P3]
  end
  X -- "stdio, uint32 framing, 256 KiB" --> H
  subgraph host[Native host process - per port, user session]
    H[Framing and dispatcher] --> V[Verifier and pipeline]
    V --> T[(Local trust store)]
    V --> C[WPF consent]
    V --> K[Key providers]
  end
  V -- "HTTPS, one consume" --> HUB[Hub]
  K --> MW[CNG / CSP / PKCS#11 middleware - trusted by the operator]
  MW --> KEY[(Private key - never leaves)]
```

| Input | Trust |
|---|---|
| Every Native Messaging byte, including `origin`, digest, fingerprint and JWS | untrusted |
| JWS | trusted only after ES256 verification with a locally pinned key and all claim checks |
| Hub responses | untrusted until schema and correlation checks |
| Local trust store, host configuration | trusted; protected by user profile ACL only |
| Vendor middleware | trusted code in our process; its output (including stdout) is not |
| Another process of the same user, administrator | **out of scope**: it can edit the trust store or drive the UI |

The host is stateless between messages. `sendNativeMessage` starts one process per message and `connectNative` keeps one per port (Chrome documentation), so no operation may depend on a previous `getVersion` in the same process.

### 2.1 Solution structure

One adjustment to SPEC §8.2: a `SignPort.Core` library. Framing, dispatcher and pipeline must run on Linux CI against SoftHSM and the real Hub; `NativeHost` then only composes Windows parts.

```text
apps/desktop/
  global.json  nuget.config  Directory.Build.props  Directory.Packages.props  SignPort.Desktop.slnx
  src/SignPort.Contracts      net10.0          closed DTOs and validators of protocol 1 and authorization v1
  src/SignPort.Security       net10.0          strict JSON, base64url, JCS, ES256, trust store, consume client
  src/SignPort.Cryptography   net10.0          provider abstraction; CNG/CAPI; PKCS#11
  src/SignPort.Core           net10.0          framing, dispatcher, signing state machine, sanitized log
  src/SignPort.Consent        net10.0-windows  WPF consent and diagnostics
  src/SignPort.NativeHost     net10.0-windows  composition root, stdio, provisioning CLI
  tests/SignPort.Core.Tests        any OS
  tests/SignPort.Windows.Tests     Windows
  tests/SignPort.TestHost          any OS; scripted consent and software/SoftHSM keys. Never referenced by src/
  installer/                       empty until P8
```

A CI check fails if a `src/` project references a test project.

## 3. Runtime and dependencies (P2-D2, approved with conditions)

Verified on 13/12/2026 from official metadata. **Nothing was downloaded or installed.**

**Approved:** .NET SDK **10.0.116**, runtime **10.0.16**, Windows Desktop Runtime **10.0.16**, C# **14**. Release of 08/12/2026, LTS until 14/11/2028. A later security release is adopted by a reviewed pin change.

SHA-512 published in the official release metadata for SDK 10.0.116:

| Archive | SHA-512 |
|---|---|
| `dotnet-sdk-10.0.116-win-x64.zip` | `30f0bcc16d8652bf324d8012a868decf11a1f43da9992568d6d9b362ddc65c3b1bd3ed5f91756d94c85078ee49103ee6f7054fe90c9d961cb6c2e3c5ee8e3fdf` |
| `dotnet-sdk-10.0.116-linux-x64.tar.gz` | `8b338a75393d4e3d1b0fbd9030dacfe6a4c6701c923f9734b92e8716bd44ca95dcf8c0e9278a4950b4295d51d2d1ce09009e9fbfdc5cbb3236f1e2a76b8f4e12` |
| `dotnet-sdk-10.0.116-osx-arm64.tar.gz` (maintainer's machine, `net10.0` projects only) | `8f6a01049c7c03bc63c9f879493526974d0de5a40f55f2fbba00189bdeab2d8390a022a2756a744570e31056f81ae848f06e6217e7eba85c46c7a3dc255acbc4` |

Dependency candidates, approved subject to verified version, licence, integrity, provenance and locked restore:

| Package | Candidate | Licence | Scope |
|---|---|---|---|
| `Pkcs11Interop` | 5.3.0 (02/2025) | Apache-2.0 | product. Targets .NET Standard 2.0; .NET 10 use proven in D5; no release for 22 months |
| `Microsoft.Extensions.Logging` | 10.0.x | MIT | product (SPEC §25.3); own provider |
| `xunit.v3` | 4.0.4 | Apache-2.0 | test |
| `xunit.runner.visualstudio` | 4.0.2 | Apache-2.0 | test; dropped if the test platform runs without it |
| `Microsoft.NET.Test.Sdk` | 18.13.0 | MIT | test; same condition |
| SoftHSM | Linux distribution package | BSD-2-Clause | test only. No current official Windows build |

Not used: `Microsoft.Windows.CsWin32` (P/Invoke declarations are hand-written); `JsonSchema.Net` (binaries under an Open Source Maintenance Fee agreement; hand-written closed validators are checked against `fixtures/v1/**/*.cases.json`); third-party JCS, JWT or HTTP libraries. SignPort writes no cryptographic primitive. Any other package needs a new approval.

### 3.1 Verification procedure (runs only when a stage is authorized)

1. **Pins live in the repository.** SDK URL and SHA-512, taken from the table above, are reviewed like code.
2. **SDK:** a script (same pattern as `tools/ci/install-node.sh`) downloads over HTTPS, checks SHA-512 **before extraction**, and installs into an ignored project directory (`apps/desktop/.dotnet`). Nothing is installed system-wide. On Windows the script also requires a valid Microsoft Authenticode signature on `dotnet.exe`. This replaces `actions/setup-dotnet`, whose verification behaviour was not confirmed.
3. **Selection:** `global.json` with the exact version, `rollForward: disable` and `paths` pointing at the project directory; `DOTNET_ROOT` set; runtime and Desktop Runtime versions asserted at build and test.
4. **Packages:** project-local `NUGET_PACKAGES` folder, because source mapping is ignored for packages already in the global folder; `nuget.config` that clears inherited sources, one source, `packageSourceMapping`, `signatureValidationMode=require` with `trustedSigners` for the nuget.org repository certificates taken from official documentation; central versions; committed `packages.lock.json`; CI restores with `--locked-mode`.
5. **Negative controls (D1):** a wrong SDK hash, a modified lock file and an untrusted signer each fail the build. Whether signature validation is enforced on Linux is **not confirmed** by documentation; if the control does not fail there, restores used for release evidence run on Windows and the gap is recorded.
6. **Review before first merge:** every direct and transitive package with version, licence, content hash, publisher and any build-time code it carries (MSBuild targets, analyzers, source generators), including packages the SDK pulls implicitly (targeting packs).

**Also to verify in D1:** SDK-implicit packages (application host, targeting packs) may not be recorded in `packages.lock.json`. If so, their versions and hashes are pinned in a manifest checked by the build, and the lock-file negative control is not counted as covering them.

**Limits:** the SHA-512 comes from the publisher over TLS, and the first lock file trusts nuget.org signatures. This is integrity and origin, not an independent audit; it does not close D-A15.

**Publication** (self-contained or framework-dependent) is a P8 decision; P2 builds are framework-dependent.

## 4. Research findings

"Confirmed" means stated by the cited source. "To prove" means an experiment in the named stage.

### 4.1 Windows keys and PIN

- **Confirmed (source, `release/10.0`):** `GetRSAPrivateKey()` acquires with `CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG` and no silent flag [R1]. If CNG fails, it falls back to the certificate's provider information: CNG name → `RSACng`; legacy CAPI provider → `RSACryptoServiceProvider` [R1].
- **Confirmed:** `CRYPT_ACQUIRE_SILENT_FLAG` forbids provider UI and fails with `NTE_SILENT_CONTEXT` [R2]. `NCRYPT_WINDOW_HANDLE_PROPERTY` sets the parent window of provider UI; `NCRYPT_PIN_PROPERTY` makes Microsoft KSPs cache the PIN for the process [R3]. SignPort never sets the PIN property.
- **Design:** enumeration reads `CurrentUser/My` read-only and uses `HasPrivateKey` without opening keys, so listing cannot prompt. Keys are opened only after a positive consume. For CNG keys the consent window handle is set as the PIN dialog parent.
- **To prove (D3, real hardware early):** whether legacy CAPI providers of the maintainer's tokens sign SHA-256 (this could not be confirmed from documentation); whether key acquisition prompts "insert card"; how PIN caching behaves across processes (smart card minidriver caching scope **not confirmed**); whether a silent probe can report an absent token without UI.
- **One signature:** `SignHash(digest, SHA256, Pkcs1)` once, then dispose. Never `SignData`. Never retry with another provider type. The result is verified against the certificate public key before it is returned (no key access).

### 4.2 Certificates

- Fingerprint: SHA-256 over `RawData` (DER). The certificate is read again after consume and compared (§6).
- Chain for `readCertificate`: `X509Chain` with `DisableCertificateDownloads = true` and `RevocationMode = NoCheck`, so the host makes no network request driven by certificate content [R4]. The chain is auxiliary; trust is decided by the Engine.
- **Masking (P2-D8):** ICP-Brasil subjects of natural persons usually carry the CPF after the name in the CN. In `listCertificates`, `subject` and `issuer` are reduced to the CN, and whatever follows `:` is masked (numeric or alphanumeric identifiers); e-mail, `serialNumber` and other attributes are omitted. The fingerprint is computed over the unchanged DER. `readCertificate` returns the DER, which by contract still contains the identifiers. The same minimized form is used in any diagnostic UI; logs hold no subject at all. The consent window shows the signed manifest, whose certificate label the Hub builds from algorithm, size and fingerprint prefix, with no name or CPF. Next to it the window shows the minimized common name of the certificate found locally (approved by the maintainer, §14.1); holder information is never logged.

### 4.3 PKCS#11

- `CKM_RSA_PKCS` with a DigestInfo built once: the 19-byte SHA-256 prefix `30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20` followed by the 32-byte digest (RFC 8017 §9.2). `CKM_SHA256_RSA_PKCS` is forbidden: it hashes again. The RSA known-answer vector `rsa-signhash.vector.json` is the gate.
- Modules come from an operator allow-list of absolute paths, x64, never from a message.
- **PIN (P2-D4):** SignPort never collects, stores or transmits a token PIN. PKCS#11 is operational only when the token reports `CKF_PROTECTED_AUTHENTICATION_PATH` **and** that path was verified on real hardware for the module; login is then `C_Login` with a null PIN. A module that needs an application-supplied PIN is refused with `DRIVER_UNAVAILABLE` before any login or key use.
- `CKA_ALWAYS_AUTHENTICATE` keys need a context-specific login and follow the same rule.
- The flag is the module's own claim; verification in D7 is recorded per module and token.
- **SoftHSM** has no protected path. Test code logs in with the fixture PIN in its own process before calling the provider (PKCS#11 login state is per application), so product code has no PIN parameter, setting or entry path. A CI check rejects `C_Login` with a non-null PIN under `src/`.
- **Compatibility limitation:** tokens without a protected path work only through a CNG/CSP minidriver. A token offering only PKCS#11 with a software PIN is **unsupported** in this scope. The README states this.

### 4.4 Native Messaging

- **Confirmed [R5]:** UTF-8 JSON behind a 32-bit native-order length; 1 MB host→browser limit; first argument is the caller origin `chrome-extension://<id>/`; on Windows a second argument `--parent-window=<handle>`, which is **0 when the caller is a service worker**; binary stdio required; stderr is the debug channel.
- **Confirmed [R6]:** Edge reads its own registry key, then Chromium and Chrome keys. Chrome reads the 32-bit registry view first [R5]. Both browser keys are registered.
- **Three identities, never mixed:** (1) the **extension identity**, `chrome-extension://<id>/`, given by the browser as a launch argument and checked against the configured list; (2) the **web-page origin**, the `origin` field of `signHash` (CA-1), asserted by the extension; (3) the **signed authorization origin**, `claims.origin`. The host compares (2) with (3). It does **not** authenticate the web-page origin: a compromised extension can assert any value. P3 must take it from the browser's sender information, never from a page message.
- The host reads and writes the raw standard streams. At start-up, before any middleware loads, it duplicates stdout and stderr into private, non-inheritable handles used for frames and its own log, then points the process standard output and error away from the browser pipe at **both** levels: Win32 (`SetStdHandle`, `Console.SetOut`) and the shared UCRT file descriptors (`_dup2` of descriptors 1 and 2 to `NUL`), because the runtime library records the handle at start. Whether this covers every middleware write path is **to prove** (D1 gate).
- Caller extension IDs are also checked by the host against its configuration.
- EOF or a broken pipe cancels a pending consent and ends the process. After consume, a disconnect never causes a second signature.

### 4.5 Consent window

- **Confirmed [R7]:** a process cannot force itself to the foreground; Windows may only flash the taskbar.
- With `--parent-window=0` there is no owner window. Design: STA UI thread, top-most consent window, default focus on *Cancel*, sign button enabled after a short delay, automatic close at `exp`.
- **Approval input (§14.1):** the approval button works from the keyboard, for accessibility. UI Automation can also press it: the trust boundary is the user's own session, and SignPort does not claim to resist automation by another process running as the same user.
- **To prove (D1 spike, manual on Windows 11):** visibility and focus when launched by Chrome and Edge; PIN dialog parenting; whether a console subsystem binary flashes a window.

### 4.6 HTTP

- **Confirmed (source `release/10.0` [R8]):** HTTP/1.1 retries only requests marked retryable, and a request with a body is not marked retryable after it is sent.
- Design: **a new handler for each consume**, disposed afterwards, so no pooled connection is ever reused, including under `connectNative`; HTTP/1.1 exact; no redirects, no cookies, no `Expect: 100-continue`, no credentials; standard TLS validation with no callback; response capped at 16 KiB. No authentication credentials are configured, so a challenge never causes a resend. The behaviour is proven against the pinned 10.0.16 runtime, not inferred from branch source: a test server and proxy count requests on the wire for redirects, `401`/`407`, informational responses, connection closed before and after the body, and late responses (§9).
- **Proxy (P2-D7):** the operating system proxy is used, including the standard proxy environment variables. The URL stays the pinned issuer plus the fixed path, TLS validation is the platform default, and there is no downgrade, redirect or certificate override. SignPort supplies no proxy credentials and never logs proxy configuration or credentials; a proxy that requires them is unsupported in P2 and ends as `AUTHORIZATION_CONSUME_FAILED`.

- **TLS revocation retrieval (§14.1):** the operating system checks the revocation of the server certificate and, for that, may fetch the CRL, OCSP or issuer URLs that the certificate carries. Those requests belong to TLS validation, are made by the system and are distinct from the consume request, which stays exactly one. Certificate validation is not relaxed. They are separate from the certificate chain of §4.2, which downloads nothing.

### 4.7 Parsing

`System.Text.Json` in .NET 10 can reject duplicate members (`AllowDuplicateProperties=false`) [R9], but the documentation does not say whether names are compared after unescaping. The strict profile is implemented over `Utf8JsonReader` (duplicates after unescaping, surrogates, depth, plain safe integers, BOM) and must pass `authorization-jws-strict.vectors.json`. JCS must pass `jcs.vectors.json` plus a differential test against `canonicalize`, including ECMAScript number formatting.

### 4.8 Platform and CI

- .NET 10 supports Windows 11 23H2 Enterprise/Education and 24H2 onwards on x64 [R10].
- GitHub hosted runners offer Windows Server x64 and Windows 11 **Arm64**, not x64 Windows 11 [R11]. **CI cannot produce Windows 11 x64 evidence**, and interactive UI availability is not documented.
- `EnableWindowsTargeting` lets other systems restore Windows targeting packs [R12]; WPF build off Windows is **not confirmed**. The maintainer's macOS machine can build and test only the `net10.0` projects.
- WiX 7: MS-RL source; the released binaries carry an Open Source Maintenance Fee for revenue-generating users with at least US$10 000 gross annual revenue [R13]. Relevant to P8, not to P2.

## 5. Sequences

```mermaid
sequenceDiagram
  participant X as Extension/harness
  participant H as Host
  participant S as CurrentUser/My
  X->>H: getVersion (protocol 1)
  H-->>X: version, supported protocols, capabilities, platform
  X->>H: listCertificates
  H->>S: read-only enumeration, no key opened
  H-->>X: up to 100 summaries
  X->>H: readCertificate(fingerprint)
  H-->>X: DER and local chain
```

```mermaid
sequenceDiagram
  participant X as Extension/harness
  participant H as Host
  participant U as User
  participant B as Hub
  participant K as Key provider
  X->>H: signHash(command with origin, JWS)
  H->>H: framing, strict parse, ES256 with pinned key, claims, binding, origin, JCS hash
  H->>H: certificate present and fingerprint equal (no key access)
  H->>U: consent: exactly the signed manifest
  U-->>H: sign (or cancel / expiry → abort, nothing sent)
  H->>B: consume (once)
  B-->>H: 200 consumed
  H->>H: schema, attempt_id, jti; reread certificate; temporal checks
  H->>K: acquire key (middleware UI possible)
  H->>H: temporal checks again
  H->>K: SignHash once
  K-->>U: middleware PIN dialog
  K-->>H: signature
  H->>H: verify with public key
  H-->>X: signature
```

## 6. Security design and failure semantics

### 6.1 Verification order

The order of `claims.schema.json` is mandatory: framing/size → strict header and payload → header schema (ES256, 64-byte R‖S, `kid`) → key from the local store only → signature over the received bytes → claims and semantic checks (audience, pinned issuer and `instance_id`, time window, lifetime ≤ configured maximum, sender origin, every command field, consent consistency) → JCS manifest hash → consent → consume → final checks → one `SignHash`.

**One record decides.** The store may hold several instances, so the record whose key verifies the signature is the only one used for the `iss` and `instance_id` comparison, for the consent and for the consume URL. The `kid` must match exactly one pinned key in the whole store, otherwise `INSTANCE_UNTRUSTED`; keys of other records are never tried. D2 tests: two instances with the same `kid`; a JWS signed by instance A carrying instance B's claims; consume reaching the verifying record's issuer.

Timing (proposal of plan P1.5 §9.3): consume deadline 10 s monotonic; `SignHash` must start within 5 s of the 200; wall clock `< exp + 30 s`. They are checked before key acquisition and again immediately before `SignHash`. PIN entry happens inside `SignHash` and is not bounded by these. **If key acquisition shows middleware UI (for example, insert card) and exceeds the bound, the execution fails closed** and the authorization is spent; D3 establishes whether this happens (open item O-1, §15).

### 6.2 Outcomes

| Situation | Result | Key accessed |
|---|---|---|
| Bad framing, size, JSON, schema, action | `INVALID_MESSAGE` (`requestId` null if unreadable); oversize length closes the port | no |
| Unknown protocol number | `VERSION_UNSUPPORTED` with supported list | no |
| Bad header, signature, claims, binding, manifest hash | `AUTHORIZATION_INVALID` | no |
| Unknown or revoked instance or `kid` | `INSTANCE_UNTRUSTED` | no |
| Outside time window, or consent left open past `exp` | `AUTHORIZATION_EXPIRED` | no |
| Sender origin differs | `ORIGIN_DENIED` | no |
| Certificate absent / algorithm or key type unsupported | `CERT_NOT_FOUND` / `UNSUPPORTED_ALGORITHM` | no |
| User cancels or closes | `CONSENT_DECLINED` | no |
| Consume definitive refusal | `AUTHORIZATION_INVALID`, `REPLAY`, `AUTHORIZATION_REVOKED` (also for `ATTEMPT_NOT_ACTIVE`), `AUTHORIZATION_EXPIRED`; 413/422/429 → `AUTHORIZATION_CONSUME_FAILED` | no |
| Consume ambiguous (5xx, timeout, transport, invalid, mismatched, late), or a final check fails | `AUTHORIZATION_CONSUME_FAILED` | no |
| PIN cancelled / blocked, token removed, middleware missing or failing | `PIN_CANCELLED` / `PIN_BLOCKED` / `TOKEN_REMOVED` / `DRIVER_UNAVAILABLE` | yes, authorization already consumed |
| Produced signature does not verify against the certificate public key | `INTERNAL_ERROR`; the signature is never returned | yes |
| EOF or broken pipe after consume and before `SignHash` | no signature is made; the process ends | no |
| Unexpected failure | `INTERNAL_ERROR`, fixed message | per stage |
| Crash or disconnect | no response; the browser side reports unknown result and reconciles | per stage |

Every response has `retryable: false` for `signHash`. After a positive consume, any failure needs a new attempt; the attempt stays in `signing` at the Hub until expiry and reconciliation, which the plan accepts.

Provider errors are mapped from numeric codes only (for example `SCARD_W_CANCELLED_BY_USER`, `SCARD_W_CHV_BLOCKED`, `SCARD_W_REMOVED_CARD`, PKCS#11 `CKR_*`); vendor behaviour differs and the mapping is confirmed per middleware in D7.

### 6.3 Diagnostics (lesson of AC-24)

- Log records hold only: fixed event id, correlation id (`requestId`), exception **type** names, numeric HResult/`CKR` code, outcome code.
- Never: exception messages or `ToString()`, JWS, claims, manifest, digest, signature, certificate, subject, CPF, PIN, URL query, response body, file paths from vendors.
- Unhandled, task and dispatcher exceptions go through the same sink; the default runtime stack dump to stderr must not happen.
- Tests inject secrets into exceptions, including wrapped and aggregate ones, run the **real** process-level handlers and assert the whole stderr and log output.
- Crash dumps may hold process memory (JWS, digests, certificate). SignPort handles no PIN (P2-D4); the host excludes itself from Windows Error Reporting dumps.

### 6.4 Concurrency and lifetime

One operation at a time per process. A per-session named mutex serializes signing across host processes. It is taken **before** consent is shown and held until the signature ends, so no consumed authorization ever waits for it; if it cannot be taken before `exp`, the result is `AUTHORIZATION_EXPIRED` with nothing consumed. A second `signHash` never opens a dialog over the first.

### 6.5 Local trust provisioning and rotation (P2-D6)

- Store: `%LOCALAPPDATA%\SignPort\`, one record per instance binding `instance_id`, canonical issuer, and for each key `kid`, public JWK and RFC 7638 thumbprint. There is no local key state: a key is trusted while it is present and removed otherwise; the Hub lifecycle (pending, active, verify-only, revoked) is enforced by consume. Atomic replacement; an unreadable or inconsistent store fails closed. Public keys are not secrets; DPAPI would not protect against the same user and is not proposed.
- **No trust on first use.** The operator reads identity and thumbprints on the Hub server (§11.2), an authenticated channel independent of the page, and supplies all of them: `trust add --issuer <origin> --instance-id <uuid> --key <kid>=<thumbprint>`. The host fetches `/api/v1/instance` and the JWKS over TLS from that issuer only, and stores a key only if issuer, `instance_id`, `kid` and computed thumbprint all match. Any mismatch aborts without writing.
- Provisioning verbs exist only in command-line mode. A process started with a `chrome-extension://` argument is in protocol mode and cannot change trust. [ADR-0018](../architecture/ADR-0018-p3-overlap-with-p2-acceptance.md) decision 6 approves only the *design* of one narrow exception for P3; this rule and the P2 acceptance criteria are unchanged, implementing it needs separate authorization, and stage P2 D6 is not formally accepted.
- **Rotation continuity:** a new key is added only to the same `instance_id` and issuer, again with an operator-supplied thumbprint (`trust add-key`); the published `pending` key can be pinned before activation. A known `kid` with a different thumbprint is refused. A `kid` already pinned for another instance is refused. A changed issuer or `instance_id` is a new instance, never a silent update. No signed rollover statement exists in the contracts.
- The host never fetches keys during `signHash`.
- Revocation: `trust remove` / `trust remove-key` locally; a key revoked at the Hub is refused by consume in any case.
- **P3-D2b amendment (19/12/2026, [ADR-0019](../architecture/ADR-0019-p3-d2b-release-gate-and-trust-store-format-2.md)):** a later stage introduces store format 2 (pin identity, generation, store identity, `trust.anchor`), explicit `trust migrate` and `trust recover`, and a release gate before a result leaves the host. It is implemented and validated by that stage, not by P2; the format, the acceptance criteria and the evidence of this section and of P2 D2 describe format 1 and are unchanged until that stage records otherwise. Old hosts fail closed on format 2.

### 6.6 Binding implementation constraints

1. Private-key acquisition may show middleware UI. `GetRSAPrivateKey` is **not** assumed silent.
2. Enumeration and pre-consent validation use only public data (`HasPrivateKey`, certificate, public key, chain). They never open a private key, and no silent probe is used unless D3 proves it free of UI and key use and the maintainer accepts it.
3. A private key is opened only after valid native consent **and** a positive consume. One type in `SignPort.Cryptography` calls the key acquisition APIs; a CI check rejects the calls elsewhere.
4. Exactly one consume request, and exactly one signature. No automatic retry of either.
5. GitHub Windows Server x64 does not replace Windows 11 x64 acceptance. Windows Arm, SoftHSM and emulation do not replace real supported A3 hardware.
6. Operations that exist only in P5 (`StartAttempt` route, completion, publication) are driven by isolated test harnesses. No production route or stub is added.

## 7. Threat model

| Threat | Mitigation | Residual |
|---|---|---|
| Page XSS asks for a signature | valid JWS, native consent, Hub-issued text only | user approves without reading |
| Forged or replayed JWS | pinned key, strict profile, online single-use consume | Hub compromise |
| Wrong document or certificate | binding of every field; fingerprint reread | host cannot show the PDF itself (manifest holds title and hash) |
| Text spoofing in consent | only signed manifest is shown; control characters excluded by schema; bidirectional and invisible characters are made visible | homoglyphs |
| Clickjacking or focus theft | focus on Cancel, delayed enable | same-user malware |
| Double signature | one consume, one `SignHash`, no automatic retry | — |
| Malicious origin | asserted page origin compared with the signed origin (CA-1) | compromised extension asserts any origin; consent is then the control |
| TLS-inspecting proxy whose root the OS trusts | pinned issuer URL, one request, JWS and consent still required | **accepted residual:** the consume response is not signed, so such a proxy sees the capability and can forge a positive response, defeating online single-use for that host |
| Hostile message stream | bounded length before allocation, strict parser, no dynamic types | — |
| SSRF from the host | only the pinned issuer is contacted; no AIA downloads | — |
| Planted PKCS#11 or DLL | allow-list, absolute paths, restricted DLL search | administrator |
| Middleware writes to stdout or crashes | handle redirection; process per port | lost result → reconciliation |
| Secrets in logs | §6.3 | middleware's own logs |
| Trust store tampering | user ACL | same-user malware (out of scope) |
| Supply chain | §3 controls | unsigned vendor middleware |

## 8. Contract amendments

**No contract is edited by this plan.**

### 8.1 CA-1: web-page origin in `signHash` (P2-D1, approved)

The claims rules require comparing `claims.origin` with the sender origin reported by the extension, but the closed `SignHashPayload` has no field for it and the browser gives the host only the extension origin.

- **Change:** required `origin` (`common.schema.json#/$defs/HttpsOrigin`) in `SignHashPayload`. Native Messaging stays **protocol 1**.
- **Revision metadata:** package `0.1.0-draft.2` → `0.1.0-draft.3`; the request schema description records the revision; OpenAPI is unaffected.
- **Compatibility:** breaking for a closed schema (a payload without `origin` becomes invalid, one with it was invalid before). No host, extension or SDK exists and nothing is distributed, so there is no deployed producer. The README rule that any field change needs a new protocol number gets an explicit, dated exception for this pre-implementation draft revision; the rule applies unchanged once an implementation is released.
- **Files:** `schemas/v1/native/request.schema.json`; `fixtures/v1/native/request.cases.json` (valid case, plus missing, non-canonical and `http` negatives); `tests/support/reference-host-verifier.mjs` (compares the payload origin) and the protocol tests that build commands; the Hub cross-language PHP tests that build the host context; `apps/engine/tests/contract/test_p0_contracts.py` (its `SignHashPayload` gains a valid `origin`, so that the negative case is still rejected only because a document hash sits in the signed-attributes digest field); package README and version.
- **Unchanged:** claims, consent manifest, consume request, error codes and crypto vectors (their `sender_origin` already is a separate input; nothing is regenerated).
- **Documentation:** SPEC §8.4 command table and §27.2 name the field. Editing SPEC is part of the CA-1 authorization, not of this plan.
- **Validation:** Protocol suite; Hub cross-language tests and Engine contract tests through Targeted CI (Quick CI does not run Engine tests).

### 8.2 Other gaps

| Id | Gap | Disposition |
|---|---|---|
| CA-2 | No native code for a wrong PIN | not needed: SignPort collects no PIN (P2-D4) |
| CA-3 | `listCertificates` has `maxItems: 100` and no truncation rule | description only, with CA-1: first 100 in a stable order, eligible first |

## 9. Test and CI strategy

| Layer | What | Where |
|---|---|---|
| Vectors and fixtures | all `fixtures/v1/{native,authorization,crypto}`; parity of C# validators with the schemas | Linux and Windows |
| Parser and framing negatives | truncation, huge length, split reads, BOM, duplicates, surrogates, depth, fuzzing | Linux |
| Pipeline with fake provider | **private-key access counter is zero** for every denied, expired, cancelled, ambiguous and mismatched path; exactly one otherwise | Linux |
| Consume | stub server and proxy on the pinned runtime: each status, malformed and late bodies, redirects, `401`/`407`, informational responses, drop before and after the body, TLS failure; **one** request on the wire | Linux and Windows |
| Windows providers | synthetic software certificates, CNG and CAPI, in the runner's `CurrentUser/My`; removed after | Windows CI |
| Windows UI | view-model tests only | Windows CI |
| PKCS#11 | SoftHSM synthetic token, DigestInfo and negative mechanisms | Linux CI |
| Integration | `TestHost` with real framing against the real Hub (development/testing mode) and real Engine; signature finalized and the PDF verified by OpenSSL and the Engine | Linux CI |
| Mutations | explicit list for verifier, pipeline, consume classification and log sink, as in the Hub | Linux |
| Manual | Windows 11 x64, Chrome/Edge launch, real A1 and A3, PIN, cancel, removal, VALIDAR | maintainer |

The integration needs TLS in front of the Hub with a CI-generated CA trusted by the test process only through the OS store of that job; production code gets no certificate override. Because `StartAttempt`, completion and publication have no HTTP route before P5, **test code** creates the attempt and calls the Engine completion; P2 adds no such route. A Native Messaging harness replaces the extension.

SoftHSM never counts as A3 evidence. Automated CI, manual hardware evidence and institutional results (VALIDAR) are recorded separately.

### 9.1 CI (P2-D9, approved; workflow changes need authorization and reach `main` before dispatch)

- **Quick CI:** a `desktop` job (Windows build and unit tests; Linux `net10.0` tests; format and analyzers as errors), run when `apps/desktop` or `packages/protocol` change. Hub and Engine keep their current quick checks.
- **Targeted CI:** new scope `desktop`.
- **Full Milestone CI:** the milestones below. A change confined to Desktop does not rerun historical Hub or Engine mutations. A change that touches a contract or the Hub runs the affected cross-component tests.

### 9.2 Validation milestones

| Milestone | After | Runs |
|---|---|---|
| **M1 Host core** | D1, CA-1, D2 | Desktop (Windows and Linux), Protocol, Hub cross-language tests, Engine contract tests |
| **M2 Signing path** | D3–D6 | Desktop, Protocol, Hub, Engine, full integration, new mutations |
| **M3 Final acceptance** | D7, D8 | everything once on the final candidate, plus the manual evidence |

**M1 record (maintainer acceptance with D2).** Candidate `c7531ccd3f1c28c0cb8da7cc6d9c389e290e80e3` (tree `d8e4169d31a72756c9e5e9d1e5658c37a9ebd614`, identical to the squash `5446a09`): Quick CI 49122898530, Targeted `desktop` 49122891814, Targeted `host-core` 49122894869, all successful. **Exception to §9.1, for this candidate only:** the `host-core` scope was dispatched from the D2 branch before the workflow change reached `main`; later milestone workflow changes reach `main` before dispatch. Accepted with D2: the process error mode replaces the Windows Error Reporting exclusion of §6.3, with the limits recorded in `apps/desktop/README.md`.

## 10. Acceptance traceability

| Requirement | Stage | Automated evidence | Manual evidence | Note |
|---|---|---|---|---|
| DESK-01 install, register Chrome/Edge, on demand, clean removal | D1 (developer script, per user); **P8** (MSI) | register/unregister test on Windows | launch from Chrome and Edge | **P2 closes development registration and cleanup only; the installer obligation stays open** |
| DESK-02 list accessible certificates, validity and compatibility | D3 | synthetic store | A1, A3 present and absent | `hasPrivateKey` does not prove the token is connected |
| DESK-03 certificate and chain, no key export | D3 | DER and chain tests; non-exportable key | A3 | |
| DESK-04 local confirmation, authorized digest, PIN by middleware | D4, D6 | counters, integration | real PIN dialog | PKCS#11 only with a protected authentication path |
| DESK-05 RSA SHA-256 PKCS#1 v1.5 | D3, D5 | known-answer vector, OpenSSL, Engine | VALIDAR | |
| DESK-06 removal, cancel, block, missing driver, no PIN retry | D3, D5 | fault injection | per middleware | |
| DESK-07 secure update, sanitized logs | D2 (logs); **P8** (signed distribution, authenticated update) | log tests | — | **P2 closes logs only; the update obligation stays open** |
| DESK-08 reject unknown key, tampering, algorithm, mismatch, replay, expiry before the token | D2, D4, D6 | vectors and counters (D2, D4); replay across two processes against the real Hub (D6) | — | |
| DESK-09 consent identifies instance and operation; cancel signs nothing; no PIN cache | D4 | view-model, counters | window and PIN reuse check | middleware caching is outside SignPort |
| SEC-01 XSS does not sign silently (host part) | D4 | no path without consent | — | browser part is P3 |
| §11 rows: framing, JWS negatives, replay across instances, disconnect during PIN, rotation, ITI | D1–D7 | as above | VALIDAR | installer rows are P8 |

## 11. Stages and implementation batches

### 11.0 Stage states (maintainer amendment, §14.1)

- **Implementation complete:** the deliverables exist with their automated tests and the independent review, on synthetic evidence.
- **Integrated into `main`:** merged under an explicit authorization. It enables nothing by itself: stage gates stay closed.
- **Formally accepted:** every mandatory gate of the stage, including physical evidence, is met and the maintainer records the acceptance. Only this state counts in P2 progress.

D3 and D4 may be integrated while their physical requirements are outstanding. D5 and D6 may then be implemented and integrated on synthetic evidence without waiting for hardware, each under its own authorization. This changes the order of work and waives no requirement: the outstanding physical evidence of D3 and D4 is collected in the D7 campaign (§12.1), and D3 and D4 stay unaccepted until it exists.

| Stage | Scope and deliverables | Depends on | Mandatory tests and gate |
|---|---|---|---|
| D0 | this plan | — | approved |
| CA-1 | contract amendment of §8.1 (and the CA-3 text) | authorization | Protocol suite, Hub cross-language tests, Engine contract tests |
| D1 | SDK and dependency bootstrap (§3.1), solution, framing, strict message validation, `getVersion`/`getCapabilities`, stdout isolation, CI jobs, developer registration (§11.1); Windows focus spike | authorization; CA-1 for the `signHash` shape | framing negatives; §3.1 negative controls; **gate (Windows):** nothing on the pipe except frames while a native test library, loaded after start-up, writes through the shared UCRT (`printf`, `_write(1)`), a statically linked CRT and `WriteFile(GetStdHandle(...))`. The library is built in CI from committed test source with the runner MSVC toolchain; no binary is committed |
| D2 | strict JSON, base64url, JCS, ES256, claims, trust store and provisioning (§6.5), sanitized diagnostics, pipeline with fake provider and consent | D1, CA-1 | vectors, key counters, mutations; independent security review |
| D3 | CNG/CAPI enumeration, masking, read, sign, error mapping | D2 | synthetic Windows tests; **real A1 and A3 experiment** (§4.1, O-1) |
| D4 | WPF consent, consume client, final checks, `signHash` end to end with stub Hub | D2, D3 | every non-positive path opens no key; one request on the wire; independent review |
| D5 | PKCS#11 with protected authentication path, module allow-list | D2 | SoftHSM; DigestInfo, mechanism and no-protected-path negatives |
| D6 | real Hub and Engine integration, replay across processes, TLS in CI; Hub read-only command (§11.2) | D4; D5 for the PKCS#11 path | independent signature and PDF verification; Hub tests of the command; M2 |
| D7 | real hardware and VALIDAR evidence; per-middleware error and protected-path table | D6 | evidence document; synthetic PDFs only |
| D8 | hardening, licence and supply-chain review, final matrix and acceptance report | D7 | one consolidated independent review; M3 |

| Batch (preferred) | PR boundaries |
|---|---|
| D1 + CA-1 | CA-1 as its own PR, first (compatibility review); D1 |
| D2 | one |
| D3 + D4 | one |
| D5 + D6 | one; the Hub command may be a separate commit or PR |
| D7 | evidence documents |
| D8 | one |

The D1 focus spike needs Windows 11 x64. It does not block the start of D1, but it must be done before D4 is formally accepted.

### 11.1 Developer extension identity (P2-D10)

A fixed development extension ID, derived from a key pair generated in D1; only the public key is committed, for P3 to load the unpacked extension with the same ID. Product binaries embed **no** extension ID and the default allow-list is empty (deny). The developer registration script writes the ID into a configuration marked `development` and into that machine's host manifests; removal deletes both. A CI check fails if the development ID appears under `src/`. Operational extension IDs are a P3/P8 configuration and never inherit it.

### 11.2 Hub read-only command (P2-D5)

`php artisan signport:installation:show`: prints `instance_id`, canonical issuer, name and, for exactly the keys the JWKS publishes, `kid`, state and the **RFC 7638 SHA-256 thumbprint, base64url without padding** (43 characters) of the P-256 public JWK. No private key, secret or key file content. It changes no authorization semantics, gate or state. The host computes the thumbprint the same way. Parity needs no new contract file: the Desktop test (D2) and the Hub command test (D6) each assert the same literal thumbprint for the public key already published in `fixtures/v1/crypto/authorization-jws.vectors.json`.

## 12. Hardware and homologation requirements

Not assumed to be available:

1. A **physical Windows 11 x64** machine (24H2 or later) with developer rights. Apple Silicon virtualisation does not provide x64 Windows evidence.
2. A way to run the development Hub and Engine reachable over HTTPS from that machine (WSL2/Docker on it, or another host) with a development CA installed by the maintainer.
3. An ICP-Brasil **A1** importable into the Windows store. The E8 A1 lives in a macOS Keychain and was never exported; importing it elsewhere is the maintainer's decision.
4. An ICP-Brasil **A3** token or smart card with reader and official middleware; ideally a second vendor (SPEC §11). A blocked-PIN test must use a card the maintainer accepts losing, or be recorded as not executed.
5. Chrome and Edge.
6. Access to ITI VALIDAR, uploading synthetic PDFs only. The result is evidence, not institutional homologation.

D1, CA-1, D2 and D5 can be accepted without items 3 and 4 (the D1 focus spike needs item 1 and is due before D4 is accepted). **D3 cannot be formally accepted without items 1, 3 and 4**, so D4 and D6, which depend on it, cannot be formally accepted either. Their code may be integrated and the later implementation may continue (§11.0). D7, and therefore P2, needs all items.

### 12.1 Physical evidence consolidated in the D7 campaign

| Evidence | Traces to | Open item | Needs |
|---|---|---|---|
| Windows 11 x64 behaviour of enumeration, read and signing | D3 | — | item 1 |
| Signature with a real A1 and a real A3 and official middleware; key opening against the 5 s bound | D3 | O-1 | items 1, 3, 4 |
| SHA-256 signing by the legacy CAPI providers of the real tokens | D3 | O-2 | items 1, 4 |
| PIN caching across processes; PIN cancel, block and device removal | D3 | O-3 | items 1, 4 |
| Consent window focus and PIN window parenting when started by Chrome and Edge, including a PIN window without an owner behind the topmost consent window; no console flash | D4 (and the D1 spike) | O-4 | items 1, 4, 5 |
| End to end against the development Hub and Engine, then VALIDAR | D3, D4 (with D6 and D7) | — | items 1–6 |

Operational signing (`StageGates.OperationalSigning`) stays closed until the maintainer accepts this evidence. The consume (10 s) and signing-start (5 s) bounds are unchanged.

## 13. Licensing and distribution

- Desktop code and tests: `GPL-3.0-or-later`, already covered by the `apps/desktop/**` REUSE annotation; this document is `CC-BY-4.0` under `docs/**`. SPDX headers are added to source files.
- Apache-2.0 and MIT dependencies are compatible with GPL-3.0-or-later. Notices are kept; lock-file contents are reviewed at D1.
- Desktop code may implement the Apache-2.0 protocol; no Hub (AGPL) code is copied into Desktop.
- No vendor driver or middleware is redistributed.
- Windows cryptographic libraries are system components; the .NET runtime redistribution terms are reviewed if P8 ships self-contained.
- Distribution gates of `docs/release-gates.md` sections B–D stay open. P2 distributes no artifact.

## 14. Maintainer decisions (13/12/2026)

| Id | Decision | Disposition and conditions | Where |
|---|---|---|---|
| P2-D1 | Web-page origin in `signHash` | **Approved.** Protocol 1 while draft, with revision metadata, compatibility analysis, fixtures and documentation; three identities distinguished; P3 takes the origin from trusted browser context; Desktop does not authenticate it | §4.4, §8.1 |
| P2-D2 | SDK, runtimes, C# 14, dependencies | **Approved with conditions.** Verified versions, licences, integrity, provenance, locked restore; acquisition only when the stage starts; isolated project SDK | §3 |
| P2-D3 | Installer | **Approved.** WiX/MSI direction kept; P2 does development registration and cleanup; signed distribution, updates and installer acceptance stay in P8; DESK-01/07 not unconditionally complete | §10 |
| P2-D4 | PIN | **Approved with conditions.** No collection, storage or transmission; CNG/CAPI middleware owns its UI; PKCS#11 only with a verified protected authentication path; SoftHSM authentication only in tests; limitation documented | §4.3 |
| P2-D5 | Hub identity and thumbprint command | **Approved.** Read-only, RFC 7638, no secrets, no authorization change | §11.2 |
| P2-D6 | Trust provisioning | **Approved.** CLI with authenticated out-of-band verification; no first-use trust; binds instance, issuer, `kid`, thumbprint; rotation keeps continuity | §6.5 |
| P2-D7 | System proxy | **Approved with conditions.** HTTPS validation, endpoint restriction, no retry; no insecure fallback, arbitrary redirect or credential logging | §4.6, §7 |
| P2-D8 | Masking | **Approved.** CPF and unnecessary identifiers masked in summaries; fingerprint binding kept; minimization in logs, diagnostics and UI | §4.2 |
| P2-D9 | CI | **Approved.** Desktop validation; no historical Hub/Engine mutations for isolated changes; cross-component regressions and integration milestones kept | §9 |
| P2-D10 | Development extension ID | **Approved with conditions.** Fixed test ID, isolated, never an unconditional production allow-list entry | §11.1 |

### 14.1 Later maintainer decisions (D3 and D4 implementation acceptance)

The D3 and D4 implementation was accepted conditionally, with authorization to integrate it. **Formal hardware acceptance was not granted.**

1. Keyboard approval of consent is approved; UI Automation is accepted within the same-user trust boundary (§4.5).
2. Operating-system TLS revocation retrieval is approved, distinct from the single consume request (§4.6).
3. The minimized holder name in the consent window is approved; CPF and unnecessary identifiers stay masked and nothing about the holder is logged (§4.2).
4. The 10 s consumption deadline and the 5 s signing-start bound are unchanged.
5. **O-6:** integration into `main` is separated from formal acceptance (§11.0, §12.1). O-1, O-2, O-3 and O-4 stay open until actual evidence exists.

### 14.2 D5 and D6 implementation

Authorized together, in one PR; merge is a separate authorization. Delivered on synthetic evidence: the PKCS#11 provider of §4.3 with an empty product module list, SoftHSM tests, the Hub command of §11.2, and the integration of §11 D6 (`tests/integration/p2_signing.py`, CI job `integration`). The M2 scope is the milestone option `signing-path`; it is dispatched only after the workflow change is on `main` (§9.1). Its run is recorded in §14.4.

Limits, none of them closed by this work: no vendor module, real token or protected authentication path was exercised; `CKA_ALWAYS_AUTHENTICATE` keys are refused, since the context-specific login is not implemented; the integration ran on Linux, so its user-store path is .NET's and not CNG/CAPI; consent there is scripted by the test host; preparing the attempt and submitting the result are test code standing in for P5. D3, D4 and D6 keep their physical requirements (§12).

### 14.3 D5 acceptance and D6 integration

Maintainer decision of 13/12/2026, taking effect with the squash merge of PR #67, which requires green Quick CI and the official Targeted Desktop run of that candidate (Linux with SoftHSM executing, Windows, all Desktop mutations killed).

- **D5: accepted** as synthetic implementation and automated evidence (§11: SoftHSM; DigestInfo, mechanism and no-protected-path negatives; §12: no physical item required). Operational PKCS#11 modules stay disabled until evidence of a real protected authentication path is accepted.
- Two points are narrower than §4.3, both fail closed: the module allow-list is compiled into the product, so an operator cannot add a module by configuration; `CKA_ALWAYS_AUTHENTICATE` keys are refused. The maintainer approved both on 13/12/2026.
- **D6: accepted for integration into `main` only**, not formally. Its integration runs on Linux: the user-store path is .NET's and is **not** Windows CNG/CAPI evidence. The Engine decision on the synthetic PDF is `indeterminate`, with integrity and coverage passed; certificate chain, revocation and policy are not validated.
- D3, D4 and D6 keep their physical requirements. `StageGates.OperationalSigning` stays `false`.
- **Carried into D7, before any module is listed:** exercise the Windows access-control check with crafted entries; run the consent window and CNG under the restricted library search; measure the token reads after consumption against the 5 s signing start on real hardware; record per module that the protected path was observed. Also open: login attempts at signing time cannot be counted with SoftHSM; a module that failed to load is retried; some early returns skip re-applying the crash-report settings; on Linux the module owner is not checked.

### 14.4 M2 technical validation

Run on 13/12/2026 from the `main` workflow (§9.1) for the merged SHA `1fc1ec26aee226a7314127c6295b4f843291a1d2` (squash of PR #67, tree identical to the validated candidate `3fbbb0e`): [run 49166670505](https://github.com/lucasmazevedo/signport/actions/runs/49166670505), all jobs successful. The SoftHSM provisioning it relies on reached `main` through PR #68 (`1df1b45`).

| Area | Result |
|---|---|
| Desktop, Linux | Core 369, 0 failed, 1 skipped (Windows-only access-control test); SoftHSM 2.6.1 tests executed; 58/58 mutants killed |
| Desktop, Windows | Core 369, 0 failed, 11 skipped (SoftHSM is not installed on Windows); Windows 28/28 |
| Protocol | 634 passed |
| Engine | 2032 passed; Linux address-space mutation step successful |
| Hub | 966 passed, 4 skipped (acceptance-scale profile, `SIGNPORT_DIFF_SCALE=10`); 313 mutations, 0 survivors |
| Integration | real Hub and Engine; user-store and SoftHSM paths, replay, concurrency and refusal scenarios passed |

The maintainer accepted this M2 technical validation on 13/12/2026. It is technical validation on synthetic material and hosted runners. It is not formal acceptance of D3, D4 or D6, not evidence of Windows CNG/CAPI integration, and not certificate-policy validation: the Engine decision stays `indeterminate`.
### 14.5 D7a and D7b preparation

Authorized by the maintainer on 13/12/2026, with a Windows computer and a real A1 available and no A3 hardware. D7 is split into three evidence batches, which are not roadmap stages: **D7a** automated security checks and tooling; **D7b** Windows 11 x64 and A1 evidence; **D7c** A3, middleware, PIN and protected PKCS#11 authentication, pending hardware. No criterion is waived, D7 stays incomplete, D8 is not authorized, the stage gate stays closed and the module list stays empty. An A1 result closes no A3 requirement.

A test-only host signs with the maintainer's own certificate under the restrictions recorded in [the evidence note](../architecture/notes/P2-D7-hardware-acceptance.md); the product host is unchanged in that respect. Commands, experiments, results and residual risks are kept in that note.

Accepted on 13/12/2026: **D7a**. **D7b** is prepared and awaits execution by the maintainer; nothing on Windows 11, in a real browser or in the interactive or official-basis modes has run. **D7c** is blocked: no A3 hardware. D7 is not a completed stage: progress stays 5/10 formally accepted and 8/10 integrated.

Status on 14/12/2026: D7b has run on **Windows 10** only (compatibility evidence), including one real-A1 signature on the official normative basis. ITI VALIDAR approved that PDF (offline source). Windows 11 and the remaining A1 cases are pending; see [the evidence note](../architecture/notes/P2-D7-hardware-acceptance.md) §9.

## 15. Blockers and open items

**Blocking the start of D1 and CA-1:** nothing beyond their authorization.

**Blocking later stages** (formal acceptance; implementation may continue under §11.0):

1. A physical Windows 11 x64 machine (D1 spike; D3 and therefore D4 and D6 acceptance; D7; final acceptance).
2. Real A3 token or card with official middleware, and an A1 usable in the Windows store (D3 and therefore D4 and D6 acceptance; D7).
3. A development Hub and Engine reachable over trusted HTTPS from that machine (D7).

**Open items, decided when the evidence exists:**

| Id | Item | When |
|---|---|---|
| O-1 | If key acquisition prompts and overruns the 5 s bound, whether to change the bound (approved default: fail closed) | D3 |
| O-2 | Whether legacy CAPI providers of the real tokens sign SHA-256 | D3 |
| O-3 | PIN caching scope of the middleware across processes | D3, D7 |
| O-4 | Consent window focus and PIN dialog parenting when launched by the browser | D1 spike, D4 |
| O-5 | Signature validation enforcement of NuGet on Linux | D1 |
| O-6 | Hardware gate when hardware is late | **decided** (§14.1): integration is separated from formal acceptance; D3, D4 and D6 do not close on synthetic evidence |

## 16. Focused independent review

One review by the `security-reviewer` agent on 13/12/2026, limited to the seven areas the maintainer listed; read-only, nothing executed. No Critical or High finding; verdict: nothing blocks authorizing D1 and CA-1. It is a model's reading, not an approval.

| Id | Severity | Finding | Disposition |
|---|---|---|---|
| M1 | Medium | CA-1 would break an Engine contract test not listed in its scope | **fixed** (§8.1, §9.2, §11); confirmed in the repository |
| M2 | Medium | verifying key, identity checks and consume URL not tied to one trust record; `kid` collisions undefined | **fixed** (§6.1, §6.5) |
| M3 | Medium | §12 allowed D6 to proceed while D3's hardware gate was open | **fixed** (§12, §15); split kept as open item O-6 |
| M4 | Medium | stdout isolation might miss native CRT writes and the D1 gate might not test them | **fixed** (§4.4, D1 gate); effectiveness is to prove in D1 |
| L1 | Low | local key "state" undefined | fixed: no local state |
| L2 | Low | thumbprint parity vector had no location | fixed (§11.2) |
| L3 | Low | mutex position could waste a consumed authorization | fixed (§6.4) |
| L4 | Low | no outcome for bad signature or EOF after consume | fixed (§6.2) |
| L5 | Low | DESK-08 replay assigned before the real Hub exists; SDK-implicit packages outside lock files | fixed (§10); recorded to verify in D1 (§3.1) |

The fixes were not reviewed again, as one review was authorized.

## References

Accessed 13/12/2026.

- [R1] dotnet/runtime `release/10.0`, `Common/src/System/Security/Cryptography/X509Certificates/CertificateHelpers.Windows.cs` — https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/Common/src/System/Security/Cryptography/X509Certificates/CertificateHelpers.Windows.cs
- [R2] https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptacquirecertificateprivatekey
- [R3] https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers
- [R4] https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy
- [R5] https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
- [R6] https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging
- [R7] https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setforegroundwindow
- [R8] dotnet/runtime `release/10.0`, `System.Net.Http/.../SocketsHttpHandler/HttpConnection.cs` and `ConnectionPool/HttpConnectionPool.cs` — https://github.com/dotnet/runtime/tree/release/10.0/src/libraries/System.Net.Http/src/System/Net/Http/SocketsHttpHandler
- [R9] https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries
- [R10] https://github.com/dotnet/core/blob/main/release-notes/10.0/supported-os.md
- [R11] https://docs.github.com/en/actions/reference/runners/github-hosted-runners and https://github.com/actions/runner-images
- [R12] https://learn.microsoft.com/en-us/dotnet/core/tools/sdk-errors/netsdk1100
- [R13] https://github.com/wixtoolset/wix/blob/main/OSMFEULA.txt
- Versions and licences: https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json, https://api.nuget.org/v3/registration5-gz-semver2/, GitHub release metadata of `opendnssec/SoftHSMv2`, `actions/setup-dotnet`, `wixtoolset/wix`
- Also: https://learn.microsoft.com/en-us/dotnet/core/tools/global-json, https://learn.microsoft.com/en-us/nuget/consume-packages/installing-signed-packages, https://learn.microsoft.com/en-us/nuget/consume-packages/package-source-mapping, RFC 8017, RFC 7515/7518/7638, RFC 8785
