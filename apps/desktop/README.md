# SignPort Desktop

Native Messaging host for Windows 11 x64. License: GPL-3.0-or-later. Plan: `docs/plans/P2-desktop-agent.md`.

**Current state: D5 accepted on automated evidence; D3, D4 and D6 integrated and not formally accepted; operational signing is closed.** The host answers `getVersion`, `getCapabilities`, `listCertificates` and `readCertificate`, and manages the installations it trusts. `signHash` answers `DRIVER_UNAVAILABLE`: the CNG/CAPI and PKCS#11 providers, the consent window, the consume client and the pipeline are implemented and tested with synthetic keys, software and SoftHSM, but `StageGates.OperationalSigning` is `false` and the host composes no signer. No setting, variable or argument changes that. It opens when a maintainer accepts the hardware evidence of plan P2 (real A1 and A3, collected in the D7 campaign, plan §12.1) and the Windows 11 focus and PIN evidence of D4. It is not installable or distributable.

## Layout

| Path | Content |
|---|---|
| `src/SignPort.Contracts` | closed validators and response envelope of protocol 1 |
| `src/SignPort.Security` | strict JSON, canonical Base64url, RFC 8785, ES256, authorization checks, trust store, provisioning and consume client |
| `src/SignPort.Cryptography` | CurrentUser/My certificates, masking, CNG/CAPI keys, PKCS#11 provider and module list, provider error mapping |
| `src/SignPort.Core` | framing, dispatcher, caller policy, sanitized log, standard stream isolation, signing pipeline, consent text, stage gate, trust commands |
| `src/SignPort.Consent` | the WPF consent window |
| `src/SignPort.NativeHost` | Windows executable |
| `tests/` | xUnit projects, a test host, the focus spike, the native test library source and the D7 campaign tooling (hardware probe, acceptance harness, test extension) |
| `dev/` | developer registration and the development extension identity |

## Build and test

The SDK is pinned (10.0.116) and installed into the project; nothing is installed system-wide. From bash (Git Bash on Windows):

```bash
bash tools/ci/install-dotnet.sh apps/desktop/.dotnet      # from the repository root; verifies SHA-512 first
cd apps/desktop && . eng/env.sh
dotnet restore SignPort.Desktop.slnx --locked-mode
dotnet build SignPort.Desktop.slnx -c Release --no-restore
dotnet run --project tests/SignPort.Core.Tests -c Release --no-build
bash eng/check-packages.sh && bash eng/negative-controls.sh
node tests/diff-jcs.mjs dotnet tests/SignPort.TestHost/bin/Release/net10.0/SignPort.TestHost.dll   # needs packages/protocol installed
python3 -I eng/mutate.py                       # targeted mutations; outside Quick CI
```

Windows only:

```powershell
.\eng\build-native-test-library.ps1 -Output $env:TEMP\signport-native   # needs the MSVC build tools
$env:SIGNPORT_NATIVE_TEST_DIR = "$env:TEMP\signport-native"
$env:SIGNPORT_ALLOW_REGISTRATION = '1'    # lets a test register and remove the host for your user
```

then, from the shell above, `dotnet run --project tests/SignPort.Windows.Tests -c Release`.

**SoftHSM (Linux).** `tools/ci/install-softhsm.sh` installs it in CI. Elsewhere, point `SIGNPORT_SOFTHSM_MODULE` at the module (a regular file under `/usr/lib`) and `SOFTHSM2_CONF` at an isolated token directory; without the variable the SoftHSM tests are skipped, and `SIGNPORT_REQUIRE_SOFTHSM=1` makes that a failure.

**macOS.** The product projects and the test host (only `Pkcs11Interop`) build and run. The xUnit projects do not restore: `eng/env.sh` keeps NuGet signature verification on, and macOS rejects the signatures of two old Microsoft dependencies of xUnit. Do not turn verification off; run those tests on Linux or Windows.

## Developer registration

After building on Windows:

```powershell
.\dev\register-dev-host.ps1 -HostPath .\src\SignPort.NativeHost\bin\Release\net10.0-windows\SignPort.NativeHost.exe
.\dev\unregister-dev-host.ps1
```

It registers the host for the current user (Chrome and Edge) and allows only the development extension ID in `dev/extension-id.txt`. An unpacked extension gets that ID when its manifest `key` is the content of `dev/extension-key.pub.b64`. The private key was not kept. No build embeds an extension ID; without `%LOCALAPPDATA%\SignPort\host.json` every caller is denied.

## Host behaviour

- Frames: 32-bit little-endian length, at most 262144 bytes, checked before allocation. A longer declared length gets one `INVALID_MESSAGE` and the port closes; a truncated frame ends the process without an answer.
- Exit codes: 0 end of input, 1 trust command refused or failed, 64 neither a browser launch nor a valid trust command, 65 framing failure, 70 unexpected failure, 77 caller denied, 78 runtime dumps configured.
- At start-up the host takes the standard streams for itself and points the standard handles and UCRT descriptors 0-2 at `NUL`. This protects the frames from ordinary writes of later code. It is not a sandbox against code that goes looking for a handle, and a statically linked CRT already loaded before start-up is not covered.
- Diagnostics on standard error hold a fixed event id, the request id, exception type names, HResults and an outcome code. Nothing else.
- Protocols: 1, and 2 when the trust actions are composed (the product host). Protocol 2 is protocol 1 plus `getTrustStatus` and `removeTrust` (plan P3 §6.2, P3-D2); a protocol 1 request is answered exactly as before, except that `getVersion` lists `[1, 2]`.

## Trusted installations

The host trusts only what the operator pins. Read the issuer, instance id, key ids and thumbprints **on the Hub server**, not from a web page, then:

```powershell
SignPort.NativeHost.exe trust add --issuer https://hub.example.org --instance-id <uuid> --key <kid>=<thumbprint>
SignPort.NativeHost.exe trust add-key    --instance-id <uuid> --key <kid>=<thumbprint>   # rotation
SignPort.NativeHost.exe trust remove-key --instance-id <uuid> --key <kid>
SignPort.NativeHost.exe trust remove     --instance-id <uuid>
SignPort.NativeHost.exe trust list
SignPort.NativeHost.exe trust migrate [--wait <seconds>]   # format 1 to format 2 (ADR-0019)
SignPort.NativeHost.exe trust recover --confirm            # unusable store: delete it and start again, empty
```

- From a browser (protocol 2, the allowed extension only): `getTrustStatus` says whether one issuer is trusted and, if so, its instance id, nothing else; `removeTrust` removes the one installation that matches both issuer and instance id after the user confirms the stored record in the window "SignPort — remover instalação confiada" (Cancel has the focus; removal is enabled after 1.5 s; cancel, close, expiry or disconnection change nothing). It can only remove a whole installation: a browser launch never adds an installation or a key and never reaches the `trust` command. If the record changed while the window was open, nothing is removed.
- Thumbprints are RFC 7638 SHA-256, base64url without padding (43 characters).
- `add` and `add-key` read `/api/v1/instance` and `/.well-known/jwks.json` from that issuer only, over TLS with platform validation, without redirects, and store a key only when issuer, instance id, key id and computed thumbprint all match. `jwks_uri` is not followed. Signing never fetches keys.
- TLS revocation is checked online; an issuer whose certificate is revoked, or whose revocation status cannot be established, is not provisioned.
- A removal is not forced to the disk beyond the file content: after a power loss right after `remove`, check `trust list`.
- A key id already pinned is never replaced or shared between installations. A changed issuer or instance id is a new installation: remove the old one first.
- The store is `%LOCALAPPDATA%\SignPort\trust.json`: public keys only, replaced atomically. If it is unreadable or inconsistent, nothing in it is used and no command overwrites it. Its integrity rests on the access list below; software already running as the same user can change it.
- **Directory and file protection (P3-D5 control 1).** On every read, and before every write, the host refuses a link in the place of `%LOCALAPPDATA%\SignPort` or of `trust.json`, `trust.anchor` or `trust.lock`; on Windows it also refuses any reparse point above the directory, and requires the directory and those files to be owned by the current user with an access list that names that user only (not `SYSTEM` or `Administrators`). Files and temporaries are created that way. A failure is reported as an inconsistency and nothing is used or changed. A store made before this check has inherited access and is refused: run `trust recover --confirm` and enroll again. A directory that holds no store and no anchor is restricted by the first write. Linux and macOS check links on the directory and files only. **Known limitation (maintainer decision pending):** any reparse point above the directory is refused, so a profile reached through one (FSLogix or VDI profile containers that redirect with a reparse point, a profile relocated by junction) cannot use SignPort: nothing is read or enrolled, and `trust recover` refuses it too. Do not remove such a link to work around it. Physical audit: `docs/plans/P3-D5-trust-directory-audit.md`.
- **Format 2 (P3-D2b, ADR-0019).** A new store is format 2: it has a store identity, a generation and a random pin per key, and `trust.anchor` (store identity, highest generation, migration mark) beside it. The store is written first and the anchor second, each by temporary file and rename; a reader reads the anchor first. A store that does not match its anchor, a format 2 store without one, or a format 1 store beside a plain one is inconsistent: nothing in it is used and nothing overwrites it. A format 1 store (P2) is still read and written as format 1 but carries no pin identity, so **nothing is signed under it** until `trust migrate`. Hosts built before format 2 fail closed on a format 2 store.
- `trust migrate` takes the signing turn first (`--wait`, default 30 s, at most 600 s; if it is not obtained, nothing changes), then the store lock. It covers this logon session only and not the moment a result is handed to the browser: a host of an older build that is already past its second trust check can still finish and deliver, because the signing-start limit (about 345 s) bounds neither completion nor delivery. `trust recover --confirm` deletes the store, the anchor and stray temporary files and starts again with an empty store; it restores nothing, and installations are enrolled again. A browser launch never migrates or recovers.
- **Revocation guarantee (G1).** The last step of a signing operation is a release gate that takes the store's writer lock for one read, with a total deadline of three seconds, and never during consent, network, key use, PIN entry, signing or the output write. A removal committed before that read prevents the release of a result bound to the removed pin, including a removal followed by enrollment of the same key; a refusal is `INSTANCE_UNTRUSTED`. Not covered: delivery (a removal after the decision does not recall the frame), malicious rollback by software of the same OS user, restore of a whole directory or snapshots. A separate threat-model decision is required before D5.
- A browser launch never reaches these commands. Its only trust operation is the confirmed removal of one installation described above.

The page origin checked against the authorization is the one the extension reports; the host does not authenticate it independently.

## Certificates

`listCertificates` and `readCertificate` use only public data of certificates that CurrentUser/My associates with a private key. No key is opened, so a listed certificate is not proof that its token is connected. Names are reduced to the common name, with what follows a colon, sequences of nine or more digits and e-mail addresses masked; at most 100 are listed. `readCertificate` returns the DER, which by itself contains whatever the certificate authority put in it, and the issuers available locally, without any download.

## Signing (closed by the stage gate)

Order: verify the authorization, find the certificate, take the per-session signing turn, show the consent window, verify again, consume once, check again, open the key, check again, `SignHash` once, verify the signature.

- Approval works from the keyboard and can be invoked by UI Automation: the boundary is the user's own session, and nothing resists automation by another process of the same user. The window also shows the masked common name of the local certificate; it is never logged.
- The window shows the pinned issuer and instance id first, then what the signed manifest says, with invisible and bidirectional characters written as code points. Cancel has the focus and is the default; approval is enabled after 1.5 s; the window closes at the expiry. It stays open while signing and parents the PIN window of a CNG key; closing it, or the browser closing the pipe, stops the operation before the next step. A running provider call cannot be interrupted.
- Consumption: one `POST` per authorization on its own connection, HTTP/1.1, no redirect, cookie, credential or retry of ours, system proxy without credentials (TLS revocation checks may make the system fetch the server certificate's CRL, OCSP or issuer URLs; those are not consume requests), 10 s, answer of at most 16 KiB. Only a schema-valid 200 about this attempt and `jti` allows a signature. A refusal is definitive only with a declared status and code; everything else is ambiguous, ends without a signature and needs a new authorization.
- The signature starts within 5 s of the confirmed consumption. A provider that asks for the PIN when the key is *opened* can exceed that and then nothing is signed; a PIN window shown by `SignHash` itself is not bounded. Which of the two each real middleware does is not known.
- No PIN is read, set or logged. Nothing is exported. Nothing is signed twice or with another provider.

## PKCS#11 (plan D5)

A fallback for tokens that have no CNG/CSP minidriver. **It is off: the product module list (`Pkcs11Modules.Verified`) is empty**, so no module is loaded and `getCapabilities` does not report `PKCS11`.

- A module is listed in the source, with its absolute path and the token models verified with it, only after a protected authentication path was observed on real hardware (D7). No file, argument, variable or message adds one. A module that merely reports `CKF_PROTECTED_AUTHENTICATION_PATH` is not trusted for that.
- A listed module is loaded only from `System32` or Program Files (`/usr/lib` elsewhere), with no link or reparse point in the path, and of the process architecture. On Windows only SYSTEM, Administrators and TrustedInstaller may own or change it, its directory or the path above; elsewhere group and others may not write it (the owner is not checked). Its dependencies resolve from its own directory and System32; a build that lists a module also removes the current directory and PATH from the search for libraries loaded later.
- SignPort has no PIN. `C_Login` receives only a null PIN, on a token with a protected authentication path; a token without one is refused before any login or key use. An architecture test rejects any other `Login` call, and any PIN member, under `src/`.
- Signing is `CKM_RSA_PKCS` over the SHA-256 DigestInfo built once from the authorized digest. The hashing mechanisms are not used.
- One key with the certificate's `CKA_ID`, RSA, `CKA_SIGN`. Keys with `CKA_ALWAYS_AUTHENTICATE` are refused (`DRIVER_UNAVAILABLE`): the context-specific login is not implemented.
- A certificate that no provider can sign with is refused before the consent window, so it consumes no authorization.
- **Unsupported:** a token offering only PKCS#11 with a software PIN.

SoftHSM rejects a null-PIN login, so the tests show the refusal before the key but cannot count login attempts at signing time. How long a real card takes to be read three times after consumption, against the 5 s signing start, is to be measured in D7. SoftHSM shows the logic: it has no protected path (the test process logs in by itself) and is no evidence about vendor middleware, real tokens, PIN windows, removal behaviour or what a module prints or does inside the process. A PKCS#11 module is native code in the host: stream isolation and crash settings are the same as for CNG providers and resist accidents, not a hostile module.

## Integration with Hub and Engine (plan D6)

`tests/integration/p2_signing.py` (CI job `integration`) runs the product pipeline, trust commands and both providers against the real Hub and Engine over TLS, with the operating system's own certificate and revocation checks: prepare, authorize, provision trust from `signport:installation:show`, verify, consent (scripted by the test host), consume, sign, complete and verify the PDF with OpenSSL and the Engine. It also covers replay from a second and a concurrent process, decline, expiry, altered digest, other certificate, revocation, a lost consume answer and removed trust. What P5 will expose (starting an attempt, submitting the result) is done there by test code. On Linux the user store is .NET's, so the run says nothing about CNG/CAPI.

## Crash and failure reporting

Measured on Windows Server 2025 by `CrashDiagnosticsTests`, with error reporting on and `LocalDumps` configured, against unprotected controls:

| Failure | What the host leaves |
|---|---|
| Managed exception on any thread | one sanitized record; nothing in the event log, no dump |
| Access violation, stack overflow | no dump; the runtime's event log record has no request data |
| Fail-fast | **its message is logged**; product code never calls it (checked), native modules and the runtime can |
| Runtime dump set by `DOTNET_DbgEnableMiniDump` / `COMPlus_DbgEnableMiniDump` | the host refuses to start (exit 78) |

The protection is the process error mode. The excluded-applications list of Windows Error Reporting does not stop `LocalDumps` and is no longer used. Nothing here resists an administrator, a debugger, an external memory capture, the diagnostic port available to the same user, or a module that resets the error mode (the host sets it again after each key operation; with software keys nothing else was observed, and vendor middleware was not tested). Windows 11 was not measured.

## Hardware experiment (plan D3)

`tests/SignPort.HardwareProbe` is the manual tool for O-1, O-2 and O-3, for a person on Windows 11 x64 with their own A1 and A3 certificates. It opens a real private key and may show the middleware's PIN window. It signs a fixed synthetic digest, never a document.

```powershell
dotnet run --project tests\SignPort.HardwareProbe -c Release -- list
dotnet run --project tests\SignPort.HardwareProbe -c Release -- sign <sha256>
```

Record for each certificate: whether `signature` verifies (O-2 for legacy CSPs), whether a window appears during `open` or during `signhash` and both times (O-1), and whether a second run asks for the PIN again (O-3). Also run it with the device removed. Do not paste certificate names or PINs into the record.

## Hardware acceptance campaign (plan D7)

Preparation, commands, experiments and the evidence record are in [`docs/architecture/notes/P2-D7-hardware-acceptance.md`](../../docs/architecture/notes/P2-D7-hardware-acceptance.md). `tests/SignPort.HardwareHost` (run from `dotnet publish`, so that it finds the project runtime by itself) is a test-only host that signs with a real key while the product gate stays closed: its own host name and data directory, one pinned certificate for at most 24 h, `https://localhost` issuers only. It is never registered by the product scripts, referenced by `src/` or distributed.

`tests/SignPort.AcceptanceHost` is the synthetic acceptance host of [ADR-0023](../../docs/architecture/ADR-0023-p3-d5-synthetic-signing-and-page-contracts.md), for the first signature through the browser with synthetic data: protocol 2 with the trust actions, the certificate selection and the real signing pipeline, under `org.signport.syntheticacceptance` and `%LOCALAPPDATA%\SignPort-SyntheticAcceptance`. It offers and signs with one certificate, pinned for at most 24 h, whose subject and issuer carry `OU=SIGNPORT-SYNTHETIC` (against a mistake, not a security control), trusts `https://localhost` issuers only and never enumerates certificates for a browser. Publish with `dotnet publish tests/SignPort.AcceptanceHost -c Release --no-restore`, register with `register-acceptance-host.ps1 -Certificate <sha256>` and remove with `-Unregister`. It has not run on Windows.

`tests/SignPort.PilotHost` is the homologation pilot of [ADR-0025](../../docs/architecture/ADR-0025-a1-homologation-pilot.md), under `org.signport.pilot` and `%LOCALAPPDATA%\SignPort-Pilot`: one certificate, one test document, one installation and one machine, for two hours by default and four at most, `https://localhost` only, and no consent window without proof that the digest is over the authorized document and the approved appended revision. It is never registered by the product scripts, referenced by `src/` or distributed. `tools/pilot/pilot.ps1` drives it with synthetic material ([guide](../../tools/pilot/README.md)). It has not run on Windows, and using a real certificate needs the maintainer's authorization at the time. `tools/pilot/pilot.ps1` drives it with synthetic material ([guide](../../tools/pilot/README.md)).

## Not established

- Windows 11 x64 behaviour: hosted CI is Windows Server.
- Foreground and focus of the consent window started by Chrome or Edge, PIN window parenting and console flashing (plan open item O-4). `tests/SignPort.FocusSpike` and the consent tests only show that an STA WPF window runs beside the pipe and closes.
- Any real token, smart card, vendor middleware or ICP-Brasil certificate (O-1, O-2, O-3), and any protected authentication path through PKCS#11. Tests use software and SoftHSM keys created for them.
