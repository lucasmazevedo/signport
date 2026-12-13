# P2 D7 — Hardware acceptance campaign: preparation and evidence

Plan: [`docs/plans/P2-desktop-agent.md`](../../plans/P2-desktop-agent.md) §12, §12.1, §14.5. **D7 is not complete. D3, D4 and D6 are not formally accepted. `StageGates.OperationalSigning` stays `false` and the product PKCS#11 module list stays empty.**

Three evidence batches (not roadmap stages):

| Batch | Content | State |
|---|---|---|
| D7a | automated security checks and campaign tooling | **accepted** by the maintainer (13/12/2026), §1 |
| D7b | Windows 11 x64 and a real A1 | **awaiting execution by the maintainer** (§3, §4) |
| D7c | real A3, middleware, PIN, protected PKCS#11 authentication | **pending: no hardware** (§5) |

## 1. D7a — automated evidence

Synthetic keys and files on GitHub-hosted Windows Server 2025 and Linux. Nothing here is Windows 11 or real-hardware evidence.

Commit under test `802ff66`: Quick CI [49175939638](https://github.com/lucasmazevedo/signport/actions/runs/49175939638) passed; Targeted desktop [49176381049](https://github.com/lucasmazevedo/signport/actions/runs/49176381049) passed with 59/59 mutants killed. Windows: 371 Core tests (11 skipped, the SoftHSM ones, which run on Linux) and 55 Windows tests, none skipped.

| Obligation | Evidence | Result |
|---|---|---|
| module access control with crafted ACLs, on administrator-owned files | `ModuleAccessTests`: plain, inherit-only, unmapped generic, conditional and missing DACL cases; ownership; rights on the directory and ancestors; a junction | passed |
| restricted native library search | a library planted in the current directory and on `PATH` is found before the restriction and not after it | passed |
| WPF and CNG/CAPI under that restriction | the `SigningTests` of consent and user-store keys run again in a restricted process | passed (synthetic software keys) |
| error mode after provider interactions | six request paths with a provider that undoes it, including refusals and exceptions | passed, after a fix |
| crash report protections on early returns | same | fixed: re-applied after every request |
| module loading residuals | a library that failed to load is not loaded again; its handle is released | fixed |
| harness restrictions | real consent window from a browser-style launch; other certificate, foreign Hub in the trust store and non-localhost provisioning refused | passed (synthetic key) |
| campaign mode of the Hub and Engine | one round with a signer outside the Engine's laboratory PKI: consumed once, raw signature and OpenSSL CMS verified, Engine integrity and coverage passed, decision `indeterminate` (no revocation source) | passed |
| stdout protocol isolation and sanitized diagnostics | existing tests, unchanged | passed |

One independent security review of the D7a changes and the harness isolation (one model reading, not an approval): no Critical or High; one Medium (the harness would use a non-localhost Hub if `trust.json` were edited) and five Low findings, all addressed in the commits above. It also led to refusing conditional and object ACL entries in the module check. One flaky D6 scenario (two test hosts appending one record on Linux) was found by CI and fixed.

A second, focused re-review of the Medium finding alone, at `70fb5bb` and by reading only, found it resolved: the consume address comes only from the pinned record, the stored issuer must be a canonical HTTPS origin, and with the harness check only `https://localhost[:port]` passes. No material defect remained.

## 2. Test tooling and its limits

| Item | What it is |
|---|---|
| `tests/SignPort.HardwareHost` | test-only native host `org.signport.hardwareacceptance`, data in `%LOCALAPPDATA%\SignPort-HardwareAcceptance`. Composes the product providers, consent window, consume client, verifier and pipeline. Signs only for one certificate fingerprint, for at most 24 h, and can only provision `https://localhost` issuers. Not referenced by `src/`, not distributed. |
| `tests/SignPort.HardwareExtension` | unpacked MV3 test driver with the development extension id (plan §11.1). Sends protocol messages from an extension page (with a parent window) or from the service worker (without one). It is not the P3 extension: no page bridge, content script or web origin. |
| `tests/SignPort.HardwareProbe` | `list`, `provider`, `sign`. Opens a real key; signs a fixed synthetic digest; writes only public material. |
| `dev/hardware-preflight.ps1` | read-only machine report without names, identifiers or profile paths. |
| `tests/integration/p2_hardware.sh` | the Hub and Engine of the D6 integration run, for a workstation on `https://localhost:8443`. |

### What has and has not run

| Part | State |
|---|---|
| automated campaign behaviour: harness from a browser-style command line, consent window, refusals, probe, preflight (Windows Server 2025), one `campaign_round` (Linux) | **tested in CI** with synthetic keys |
| `p2_hardware.sh` | **not executed** (syntax check only) |
| interactive `campaign` mode: the prompts, exchange files, pasted responses, `summary.jsonl` | **not executed** |
| official normative-basis mode | **not executed** |
| test extension in a real Chrome or Edge, and everything a browser does to the window and the process | **not executed** |
| Windows 11 experiments with real hardware (§4) | **not executed** |
| A3 evidence (§5) | **unavailable**: no hardware |

No command in §3 or §4 has been run on a Windows 11 workstation. Treat the first run as a trial and record what fails.

Limits to keep in mind when reading results:

- The page origin is asserted by the test extension, as it would be by the real one (plan §4.4).
- `StartAttempt`, completion and publication are test code standing in for P5.
- Without an official normative basis the signature carries a **synthetic** policy: VALIDAR results from such PDFs are not evidence.
- WSL2 localhost forwarding has not been exercised.

## 3. D7b — preparation

Use the same commit on Windows and on Linux (the merge commit of PR #70 or a later one on `main`). Never copy a PFX, password or private key into the repository or the exchange directory, and never send them to anyone.

### 3.1 Windows workstation

Needs Windows 11 x64, Git for Windows, Chrome and Edge, and the A1 already imported by you into `CurrentUser\My` with the key **not** marked exportable, with its issuer certificates installed. Record the Windows import options you chose.

Git Bash, from the repository root:

```bash
bash tools/ci/install-dotnet.sh apps/desktop/.dotnet
cd apps/desktop && . eng/env.sh
dotnet restore SignPort.Desktop.slnx --locked-mode
dotnet build SignPort.Desktop.slnx -c Release --no-restore
```

The SDK script refuses a non-empty `apps/desktop/.dotnet`: skip it when the SDK is already there.

PowerShell, from `apps\desktop`:

```powershell
powershell -ExecutionPolicy Bypass -File .\dev\hardware-preflight.ps1
$env:DOTNET_ROOT = "$PWD\.dotnet"
$probe = '.\tests\SignPort.HardwareProbe\bin\Release\net10.0\SignPort.HardwareProbe.exe'
$openssl = "$env:ProgramFiles\Git\usr\bin\openssl.exe"   # Git for Windows; not on the PowerShell PATH
$ex = "$env:USERPROFILE\signport-exchange"                 # the exchange directory of §3.2
$out = "$ex\probe"                                          # probe records, outside any repository
```

### 3.2 Hub and Engine (WSL2 on the same machine, or another Linux host)

Needs Linux x86_64 with Docker Engine inside it (not Docker Desktop), `uv` 0.13.10, `curl`, `openssl`. Clone the repository there too.

```bash
mkdir -p /mnt/c/Users/<you>/signport-exchange
bash tests/integration/p2_hardware.sh /mnt/c/Users/<you>/signport-exchange            # synthetic policy
```

On another host, tunnel from Windows with `ssh -L 8443:127.0.0.1:8443 -L 8082:127.0.0.1:8082 <host>` and copy the exchange files with `scp`. Both ports listen on loopback only.

**Official policy, needed for VALIDAR.** Provision a directory outside the repository as in plan [P1-E8](../../plans/P1-E8-real-certificate-interoperability.md) §4 and §8, steps `init --online-revocation` and `provision` only (no PFX is needed), on the same day (one CRL lasts about 6 h). Then pass that directory as the second argument of `p2_hardware.sh`.

The script prints the issuer, instance id, key id and thumbprint, copies `ca.pem` into the exchange directory and waits for `certificate.json`. Each run creates a new authority and installation; its server certificate lasts one day. **Before provisioning against a new run**, do the steps of *Cleanup* (§4) for the previous one: `trust add` refuses an issuer that is already pinned.

### 3.3 Trust, registration and extension

PowerShell, from `apps\desktop`, with the variables of §3.1. The thumbprint of the imported authority is recorded so that cleanup removes exactly that certificate:

```powershell
$ca = Import-Certificate -FilePath $ex\ca.pem -CertStoreLocation Cert:\CurrentUser\Root   # confirm the Windows dialog
$ca.Thumbprint | Add-Content "$env:USERPROFILE\signport-campaign-ca.txt"
powershell -ExecutionPolicy Bypass -File .\dev\hardware-preflight.ps1 -Issuer https://localhost:8443
$harness = '.\tests\SignPort.HardwareHost\bin\Release\net10.0-windows\SignPort.HardwareHost.exe'
& $harness trust add --issuer https://localhost:8443 --instance-id <instance_id> --key <kid>=<thumbprint>
& $probe list
powershell -ExecutionPolicy Bypass -File .\tests\SignPort.HardwareHost\register-hardware-host.ps1 -Certificate <sha256>
```

In Chrome and then in Edge: `chrome://extensions` (or `edge://extensions`), developer mode, *Load unpacked*, `apps\desktop\tests\SignPort.HardwareExtension`. The id must equal `apps\desktop\dev\extension-id.txt`. Its toolbar button opens the test page. Enter the fingerprint, use *readCertificate*, then move the download into the exchange directory and press Enter in the Linux terminal:

```powershell
Move-Item "$env:USERPROFILE\Downloads\certificate.json" $ex -Force
```

For each signature the driver writes `command.json` there: select it in the page, use *signHash* within 120 s, *copy the response line* and paste it into the terminal.

## 4. D7b — experiments

Status of every row: **awaiting execution**. A1 results go in §6, never over an A3 requirement.

| Id | Experiment | How | Record |
|---|---|---|---|
| A1-01 | machine | preflight, both forms | the whole output |
| A1-02 | enumeration, validity, compatibility | `& $probe list`; `listCertificates` in the page | algorithm, size, eligibility; that no key or PIN window appeared; that names are masked |
| A1-03 | fingerprint and DER | `readCertificate` (save `certificate.json` into the exchange directory); `& $probe sign <sha256> $out` then `certutil -hashfile $out\certificate.der SHA256` | whether the hash equals the listed fingerprint; chain length |
| A1-04 | provider | `& $probe provider <sha256>` | provider name, export policy, size; any window |
| A1-05 | acquisition and `SignHash` | `& $probe sign <sha256> $out`, twice | `open` and `signhash` times, `verified`, windows shown in which step, whether the second run asks again |
| A1-06 | independent raw verification | `& $openssl pkeyutl -verify -pubin -inkey $out\public-key.pem -pkeyopt digest:sha256 -in $out\digest.bin -sigfile $out\signature.bin` | the answer of OpenSSL |
| A1-07 | browser-launched consent | page `signHash` with `command.json`, from Chrome and from Edge, with and without *service worker*, and with the 5 s delay while another application is in front | window visible, in front or only flashing in the taskbar; focus on *Cancel*; any console flash; provider window placement |
| A1-08 | keyboard | approve with Tab and Space after 1.5 s; cancel with Esc, Enter and by closing the window | outcome of each; nothing signed on cancel |
| A1-09 | full signature | approve in the window | driver summary: `signed`, `consumed`, one consume request, `openssl_cms`, Engine checks |
| A1-10 | refusals | sign the same `command.json` again; driver choice `r`; wait more than 2 minutes before approving | `REPLAY`, `AUTHORIZATION_REVOKED`, `AUTHORIZATION_EXPIRED`, consume counts |
| A1-11 | disconnect | close the extension page while the window is open | whether the window closes and the authorization stays `issued` (browser behaviour not yet observed) |
| A1-12 | 5 s signing start | any full signature that ends `AUTHORIZATION_CONSUME_FAILED` with the Hub `consumed` | `host.log` lines |
| A1-13 | registration and cleanup | `register-hardware-host.ps1`, then `-Unregister` | that the page stops reaching the host |
| A1-14 | VALIDAR (official policy only) | upload `signed\<attempt>.pdf` to <https://validar.iti.gov.br> | tool versions, verdict, recognized policy, warnings, and whether verification was online. The PDF carries your identity: uploading it is your decision |

Cleanup, from `apps\desktop`. It removes only the authorities whose thumbprints §3.3 recorded; Windows asks for confirmation for each:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\SignPort.HardwareHost\register-hardware-host.ps1 -Unregister
$record = "$env:USERPROFILE\signport-campaign-ca.txt"
foreach ($thumbprint in Get-Content $record) {
    $path = "Cert:\CurrentUser\Root\$thumbprint"
    if ($thumbprint -match '^[0-9A-F]{40}$' -and (Test-Path $path)) { Get-Item $path | Format-List Subject, Thumbprint, NotAfter; Remove-Item $path }
}
if (Get-Content $record | Where-Object { Test-Path "Cert:\CurrentUser\Root\$_" }) { Write-Warning 'A campaign authority is still installed.' }
else { Remove-Item $record }
```

If a thumbprint was not recorded, `(Get-PfxCertificate $ex\ca.pem).Thumbprint` gives it for the latest run only, before the exchange directory is deleted.

Then remove the extension, the exchange directory, the official basis directory (`signport_interop.py cleanup`) and, if you wish, the A1.

**What to hand back:** the preflight output, probe lines, `summary.jsonl` (exchange directory), `host.log` (`%LOCALAPPDATA%\SignPort-HardwareAcceptance`), your observations and the VALIDAR fields. Remove the fingerprint from probe lines. **Do not send** `certificate.json`, `certificate.der`, `public-key.pem`, `signature.bin`, `ca.pem`, signed PDFs, VALIDAR reports or screenshots that show identity, and never commit any of them. Keep `$out` inside the exchange directory (the probe refuses a repository). The page saves `certificate.json` to the browser's download folder: move it, do not leave a copy. Its copied response lines may stay in the Windows clipboard history: clear it afterwards. An independent cryptographic check is not ICP-Brasil policy validation.

## 5. D7c — A3 only (not simulated, not closed by A1 or SoftHSM)

- real A3 token or smart card and reader, with the official vendor middleware (ideally two vendors);
- the protected authentication path, observed per module and token model, before any module is listed;
- PIN cancel and, only on an expendable card, PIN block (otherwise recorded as not executed);
- token removal and reinsertion;
- SHA-256 through legacy CAPI providers of the tokens (O-2);
- key acquisition time against the 5 s bound, including "insert card" windows (O-1);
- PIN caching across processes (O-3);
- PIN window behaviour and parenting when started by the browser (O-4);
- PKCS#11 certificate reads after consumption against the 5 s bound; `CKA_ALWAYS_AUTHENTICATE` keys are refused today;
- A3 signed PDF and VALIDAR.

The preflight, probe and harness cover the CNG/CSP path of an A3 with a minidriver. A PKCS#11-only token needs a reviewed code change listing its module, which this campaign does not make.

## 6. Manual results supplied by the maintainer

None yet.

| Date | Commit | Id | Result | Notes |
|---|---|---|---|---|

## 7. Open items

| Id | Question | What A1 can show | State |
|---|---|---|---|
| O-1 | key opening shows UI or exceeds 5 s | the A1 case only, informative | **open** (needs A3) |
| O-2 | legacy CAPI providers of the real tokens sign SHA-256 | nothing about tokens; the A1 provider is recorded | **open** (needs A3) |
| O-3 | middleware PIN caching across processes | nothing about middleware | **open** (needs A3) |
| O-4 | consent focus and PIN window parenting from Chrome and Edge | focus, visibility, console flash (A1-07); PIN parenting only if a provider window appears | **open** (focus part can be evidenced with A1) |

## 8. Residual risks recorded in D7a

| Residual | Why it stays |
|---|---|
| module ownership is not checked on Linux (only write bits) | Linux is not a product platform for modules |
| `CKU_USER` login attempts cannot be counted with SoftHSM | needs a real token (D7c) |
| a listed module that fails to load blocks the modules after it | deliberate: fails closed; the list is empty |
| the library search restriction applies only when a module is listed | tested for WPF and CNG/CAPI here; real providers and middleware are D7c and A1-07 |
| a `C_Logout` failure after signing refuses the result | fails closed; token behaviour unknown |
| `WriteAttributes` on directories is not treated as replacement | a reparse point cannot be set on a non-empty directory, and a present one is refused |
| the harness checks the trust store immediately before the pipeline reads it | same-user code that can win that race can already use the key directly |
| the consume transport keeps the system proxy setting | a proxy would still need a `localhost` certificate from the campaign authority, whose key is never written; proxy behaviour for loopback was not tested |
| the harness shares the development extension id, whose public key is committed | usable only as an unpacked extension loaded by the user |
| the campaign's throwaway CA has no name constraints | its key is never written, it lasts two days and the cleanup removes it |
| Windows 11 is not measured (CI is Windows Server 2025) | D7b |

## 9. Blockers and remaining acceptance

- A3 hardware (D7c): blocks formal acceptance of D3, and therefore of D4 and D6, and closing D7.
- Execution of §4 on Windows 11 x64.
- An official normative basis on the Hub/Engine side, for VALIDAR evidence.
- Maintainer review of the results. Then, separately, any decision about operational signing.

The P1.5 conditions are unchanged; pre-alpha operation and production remain prohibited.
