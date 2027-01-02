# P2 D7 — Hardware acceptance campaign: preparation and evidence

Plan: [`docs/plans/P2-desktop-agent.md`](../../plans/P2-desktop-agent.md) §12, §12.1, §14.5. **D7 is not complete. D3, D4 and D6 are not formally accepted. `StageGates.OperationalSigning` stays `false` and the product PKCS#11 module list stays empty.**

Three evidence batches (not roadmap stages):

| Batch | Content | State |
|---|---|---|
| D7a | automated security checks and campaign tooling | **accepted** by the maintainer (13/12/2026), §1 |
| D7b | Windows 11 x64 and a real A1 | **in progress**: synthetic-policy and official-basis signing observed on Windows 10 (§6, compatibility only), with VALIDAR approval of the official PDF; Windows 11 and remaining cases pending (§9) |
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
| `tests/SignPort.HardwareHost` | run from its **published** output (`bin/Release/campaign`); test-only native host `org.signport.hardwareacceptance`, data in `%LOCALAPPDATA%\SignPort-HardwareAcceptance`. Composes the product providers, consent window, consume client, verifier and pipeline. Signs only for one certificate fingerprint, for at most 24 h, and can only provision `https://localhost` issuers. Not referenced by `src/`, not distributed. |
| `tests/SignPort.HardwareExtension` | unpacked MV3 test driver with the development extension id (plan §11.1). Sends protocol messages from an extension page (with a parent window) or from the service worker (without one). It is not the P3 extension: no page bridge, content script or web origin. |
| `tests/SignPort.HardwareProbe` | `list`, `provider`, `sign`. Opens a real key; signs a fixed synthetic digest; writes only public material. |
| `dev/hardware-preflight.ps1` | read-only machine report without names, identifiers or profile paths. |
| `tests/integration/p2_hardware.sh` | the Hub and Engine of the D6 integration run, for a workstation on `https://localhost:8443`. |

### What has and has not run

| Part | State |
|---|---|
| automated campaign behaviour: harness from a browser-style command line, consent window, refusals, probe, preflight (Windows Server 2025), one `campaign_round` (Linux), campaign input handling, vendor reuse | **tested in CI** with synthetic keys and data |
| `p2_hardware.sh` | run twice by the maintainer up to Hub and Engine initialization (§6); the options added since have **not** run on a workstation |
| interactive `campaign` mode, synthetic policy | **run by the maintainer** on Windows 10 with a real A1: completed signatures and refusals (§6) |
| `--diagnose` | its refusals and the channel **tested in CI** with synthetic certificates; the complete command **run by the maintainer** on a workstation, with one refusal and one success (§6). The script option is not run in CI |
| official normative-basis mode | rehearsed with public artifacts (§3.6), then **used once** for a real A1 signature on Windows 10 and WSL2 (§6, "Official-basis campaign") |
| test extension in Chrome | capabilities, `certificate.json`, consent and signing observed (Windows 10, synthetic policy, maintainer-reported, §6) |
| test extension in Edge | consent and signing observed (Windows 10, synthetic policy, maintainer-reported; some checks without reported outcomes, §6) |
| Windows 11 experiments (§4) | **not executed** |
| `HardwareProbe chain` | **tested in CI** with synthetic certificates; **run by the maintainer** on a workstation, before and after importing the intermediates (§6) |
| `openssl_cms_signature` in a campaign summary | **tested in CI**; **observed** in the maintainer's smoke round (§6) |
| A3 evidence (§5) | **unavailable**: no hardware |

Until PR #70's harness was published instead of built, its executable did not carry the rule that looks for the runtime in the project: the SDK writes it on publish only. The CI test of that time passed because the runner has a machine-wide .NET.

Limits to keep in mind when reading results:

- The page origin is asserted by the test extension, as it would be by the real one (plan §4.4).
- `StartAttempt`, completion and publication are test code standing in for P5.
- Without an official normative basis the signature carries a **synthetic** policy: VALIDAR results from such PDFs are not evidence.
- WSL2 localhost forwarding has not been exercised.

## 3. D7b — preparation

Use the same commit on Windows and on Linux. Never copy a PFX, password or private key into the repository or the exchange directory, and never send them to anyone.

### 3.1 Windows workstation

Needs Windows 11 x64, Git for Windows, Chrome and Edge, and the A1 already imported by you into `CurrentUser\My` with the key **not** marked exportable, with its issuer certificates installed. Record the Windows import options you chose.

Prerequisite details learned on the first Windows 11 run (17/12/2026, §6):

- **Intermediate certificates (F-2).** The host builds the chain with `DisableCertificateDownloads` (plan §4.2), so an intermediate that is not already installed is never fetched. Install the issuer chain of the A1 (intermediates into `CurrentUser\CA`, roots only through your own trust decision) before the campaign and confirm it with `& $probe chain <sha256>` (§3.5) after building: it must report the intermediates found.
- **Git Bash, `openssl` and WSL (F-3).** `bash.exe` in `System32` is the WSL launcher, not Git Bash. Git for Windows keeps `openssl.exe` in `usr\bin`, which is not on the PowerShell PATH (use `$openssl` of §3.1). The preflight now says which of these it found and whether WSL has a distribution; run the Windows side from Git Bash itself.
- **Registration must be visible to the browser (F-6).** Register the host in the same interactive Windows user session that runs the branded Chrome and Edge. A registration made from an isolated execution environment (a different user, a container, Windows Sandbox or a shell inside WSL) writes to a different registry and is not seen by the browser; the symptom is `HOST_MISSING` right after a successful registration. Check with the page's `getVersion`.
- **Governance tooling on Windows (F-7).** The repository's agent guard (`.claude/hooks/subagent-guard.sh`) now finds `python3`, `python` or `py -3`, skipping the Microsoft Store alias; it still denies every call when no working Python 3 exists.

Git Bash, from the repository root:

```bash
bash tools/ci/install-dotnet.sh apps/desktop/.dotnet
cd apps/desktop && . eng/env.sh
dotnet restore SignPort.Desktop.slnx --locked-mode
dotnet build SignPort.Desktop.slnx -c Release --no-restore
dotnet publish tests/SignPort.HardwareHost -c Release --no-restore
```

The last command is required: only the published harness looks for the runtime in `apps\desktop\.dotnet`, which is what a browser-started process needs. Nothing outside the harness is configured: no variable, registry value or wrapper.

The SDK script refuses a non-empty `apps/desktop/.dotnet`: skip it when the SDK is already there.

PowerShell, from `apps\desktop`:

```powershell
powershell -ExecutionPolicy Bypass -File .\dev\hardware-preflight.ps1
$env:DOTNET_ROOT = "$PWD\.dotnet"   # this console only, for the probe; the harness does not read it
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

**Running again.** A second run finds `apps/hub/vendor` and stops. Add `--reuse-vendor`: the tree is checked, before anything of it runs, against both reviewed manifests and `composer.lock`, then Composer's platform, licence and audit checks run as usual. A tree that differs (a changed, missing or extra file, or a new lock file) is refused and left as it is; removing it and installing cleanly is your decision. Composer downloads are kept in `~/.cache/signport/composer` and are not trusted: the installed tree is compared with the manifests whatever its source.

**`certificate.json`** may already be in the exchange directory, or be saved later: the driver says what is wrong with it, without showing its content, and waits. Ctrl-D or Ctrl-C ends the campaign and keeps the directory. It then holds signed PDFs that name you (`signed/`, `verify/`): keep it private. `command.json` is removed when the campaign ends. A round recorded as `DEFECT_SIGNED_WITHOUT_CONSUMPTION` is a finding to report at once.

**Official policy, needed for VALIDAR.** Provision a directory outside the repository as in plan [P1-E8](../../plans/P1-E8-real-certificate-interoperability.md) §4 and §8, steps `init --online-revocation` and `provision` only (no PFX is needed), on the same day (one CRL lasts about 6 h). Then pass that directory as the second argument of `p2_hardware.sh`.

The script prints the issuer, instance id, key id and thumbprint, copies `ca.pem` into the exchange directory and waits for `certificate.json`. Each run creates a new authority and installation; its server certificate lasts one day. **Before provisioning against a new run**, do the steps of *Cleanup* (§4) for the previous one: `trust add` refuses an issuer that is already pinned.

**A round that fails.** `summary.jsonl` records `ROUND_FAILED` with, when the Hub process is what failed, `stage`, `code`, the class name of the exception, the Engine's error code and HTTP status, and the process status: words from this repository only, never a message, a trace or anything from the certificate. The Hub process is stopped then and the campaign ends. `stage` is one of `document_version`, `certificate_inspection`, `attempt_reservation`, `engine_preparation`, `consent`, `authorization_issuance`, `response_serialization`, `status`, `revocation`, `setup`, `command`, or `channel` when the process answered something else or nothing. A database failure adds `sqlstate`.

**Diagnosis without the workstation.** With the campaign stopped:

```bash
bash tests/integration/p2_hardware.sh --reuse-vendor --diagnose /mnt/c/Users/<you>/signport-exchange
```

It reads `certificate.json`, takes it through the same Hub and Engine as far as an authorization, revokes it at once and prints `{"diagnosis": "passed"}` or `{"diagnosis": "failed", ...}` with the fields above. If it cannot get that far it says so instead: a fixed sentence about `certificate.json`, or `Hub failure: {...}` (stage `setup`, say). Nothing is signed and nothing is written into the exchange directory; no Windows step, trust or registration is needed. Add the official basis directory as the second argument if the campaign used one. That line can be shared.

A `tls proxy: the TLS handshake did not complete (...)` line is a connection that never reached the Hub. `UNEXPECTED_EOF_WHILE_READING` is a connection closed without a request, as a port probe does; a reason naming a certificate or an alert (`TLSV1_ALERT_UNKNOWN_CA`) means the client refused the server certificate: check which `ca.pem` it trusts.

**What each verification means.** They are separate results and none implies the next.

| Level | Summary field | What it establishes | What it does not |
|---|---|---|---|
| raw RSA signature | `raw_signature` | the bytes returned by the workstation verify over the authorized digest with the certificate's public key | anything about the CMS or the PDF |
| CMS signature | `openssl_cms_signature` | OpenSSL verifies the CMS signature and the message digest over the PDF's signed bytes, by the expected certificate (`-noverify`) | **no certificate path**, trust, validity, revocation, policy or signed-attribute rules |
| certificate path | `openssl_cms` | OpenSSL also builds a path to the certificates the workstation supplied in `chainDerB64`, which it takes as anchors. `no chain supplied`: this check was **not run**, because that array was empty | that those anchors are trusted by anyone: they come from the workstation. OpenSSL requires a self-issued anchor by default, so a chain without the root reads `not verified against the supplied chain` although the signature is good |
| normative | `engine_decision`, `engine_checks` | the Engine's validation against its trust bundle and policy basis | with the synthetic basis, nothing about ICP-Brasil |

`openssl_cms_signature` writes the signed content, the CMS and the signer certificate and the verified content under `verify-signature/` in the exchange directory: they identify the holder, like `signed/`.

### 3.3 Trust, registration and extension

PowerShell, from `apps\desktop`, with the variables of §3.1. The thumbprint of the imported authority is recorded so that cleanup removes exactly that certificate:

```powershell
Copy-Item "$ex\ca.pem" "$ex\ca.cer" -Force   # the extension Import-Certificate documents; same content
$ca = Import-Certificate -FilePath "$ex\ca.cer" -CertStoreLocation Cert:\CurrentUser\Root   # confirm the Windows dialog
$ca.Thumbprint | Add-Content "$env:USERPROFILE\signport-campaign-ca.txt"
powershell -ExecutionPolicy Bypass -File .\dev\hardware-preflight.ps1 -Issuer https://localhost:8443
$harness = '.\tests\SignPort.HardwareHost\bin\Release\campaign\SignPort.HardwareHost.exe'
& $harness trust add --issuer https://localhost:8443 --instance-id <instance_id> --key <kid>=<thumbprint>
& $probe list
powershell -ExecutionPolicy Bypass -File .\tests\SignPort.HardwareHost\register-hardware-host.ps1 -Certificate <sha256>
```

In Chrome and then in Edge: `chrome://extensions` (or `edge://extensions`), developer mode, *Load unpacked*, `apps\desktop\tests\SignPort.HardwareExtension`. The id must equal `apps\desktop\dev\extension-id.txt`. Its toolbar button opens the test page. Enter the fingerprint, use *readCertificate*, then move the download into the exchange directory and press Enter in the Linux terminal:

```powershell
Move-Item "$env:USERPROFILE\Downloads\certificate.json" $ex -Force
```

For each signature the driver writes `command.json` there: select it in the page, use *signHash* within 120 s, *copy the response line* and paste it into the terminal.

### 3.4 Resuming an existing campaign

Keeps `certificate.json`, the probe records, `summary.jsonl`, `host.log`, the SDK and `apps/hub/vendor`. Do the steps in this order: the Windows side is prepared first, and a new run overwrites `ca.pem` in the exchange directory.

1. **Windows** (PowerShell, `apps\desktop`, with `$ex` as in §3.1): record the earlier authority if it is installed, then run the first block of *Cleanup* (§4). Do not remove the directory, the extension or the certificate.

```powershell
$record = "$env:USERPROFILE\signport-campaign-ca.txt"
$old = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 "$ex\ca.pem").Thumbprint
if ($old -and (Test-Path "Cert:\CurrentUser\Root\$old") -and (Get-Item "Cert:\CurrentUser\Root\$old").Subject -eq 'CN=SignPort synthetic integration CA' -and $old -notin @(Get-Content $record -ErrorAction SilentlyContinue)) { Add-Content $record $old }
```

Authorities of still earlier runs are not in `ca.pem`. This only lists them; add a thumbprint to the record file if you recognize it as yours:

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -eq 'CN=SignPort synthetic integration CA' | Format-List Thumbprint, NotBefore
```

2. **Windows:** update to the commit under test, restore in locked mode, build and publish (§3.1; skip the SDK script), then remove the runtime settings added for this campaign (*Cleanup*, second block) and close the browsers.
3. **Linux:** update to the same commit and run `bash tests/integration/p2_hardware.sh --reuse-vendor <exchange>`. The existing tree is verified and used; if it is refused, the differences are listed.
4. **Windows:** §3.3 with the new values. The fingerprint is in the saved file: `(Get-Content $ex\certificate.json -Raw | ConvertFrom-Json).result.certificateSha256`.

### 3.5 Certificate chain: what the workstation can supply

`& $probe chain <sha256>` (after building the current commit, §3.1) reports counts and flags only: the number of issuers `readCertificate` would include, intermediates and root found, order, duplicates, the Windows chain build status, and whether a certificate with the issuer's name is in the `CA` or `Root` store of the user or the machine. It opens no private key, prints no name, identifier, serial number or fingerprint, and writes to no store. Windows' own chain engine may apply its automatic root update while building, as it does for `readCertificate`.

### 3.6 Campaign on the official normative basis

> **LPA of the 2027 first cycle (F-11).** The hashes of step 1 are the list the ITI republished on 17/12/2026 and its signature file of 28/12/2026, detached with BER wrappers (ADR-0015, amendment of that day). It refuses them with `LPA_DATES_INCOHERENT` until 2027-01-01T00:00:00Z (31/12/2026 21:00 in Fortaleza): do not change the clock or skip a check. The rehearsal and the campaign recorded below used the previous pair. Evidence: [P2-D7-lpa-republication-2026-12-17.md](P2-D7-lpa-republication-2026-12-17.md).

First executed on 14/12/2026 (§6). The maintainer ran these steps through a fail-closed wrapper script, delivered outside the repository (SHA-256 `9af975bd28d81725918834bca78aabe2fda63273a99e51341363ee0b96bed093`), which adds the baseline, freshness and result checks to the commands below.

Reuses plan [P1-E8](../../plans/P1-E8-real-certificate-interoperability.md) and `tools/engine-research/interop/signport_interop.py`. The key stays in Windows: no PKCS#12 is used and no `external_signer.py` step runs.

**Rehearsal (14/12/2026)**, on the macOS development host, public artifacts only, no personal certificate and no signature: the files below were downloaded, the recorded hashes matched, `init --online-revocation` and `provision` succeeded (`lpa_accepted` true, `lpa_sequence` 1, `lpa_next_update` 2027-01-01T00:00:00Z), the campaign's Engine server started on that directory and answered `/v1/capabilities`, and `cleanup` removed it. At that time the steps had not run on WSL2 and no signature had gone through the campaign on an official basis; the campaign of §6 did both.

**Prerequisites and limits.**

- Linux (WSL2) at the commit under test, with `curl`, `openssl`, `uv` 0.13.10, Docker Engine, and outbound access to `politicas.icpbrasil.gov.br`, `acraiz.icpbrasil.gov.br`, `repositorio.serpro.gov.br` and the CRL or OCSP points of the holder's chain (the Engine fetches the latter itself).
- `certificate.json` with a **non-empty** `chainDerB64`: the Engine never fetches issuers (§3.5).
- **Trust anchors:** AC Raiz v5 and v12 only, pinned by hash in the build. Never add them, or anything else official, to a Windows trust store.
- **LPA:** `nextUpdate` 01/04/2027; the Engine's freshness horizon admits it from 2027-01-01T00:00:00Z. If the ITI republishes, step 1 fails and the new pair has to be reviewed first.
- **CRL freshness:** the CRL of the LPA signer's authority lasts about 6 h. Download, provision and sign inside that window; a new attempt needs a new download and a new directory.
- **Stop on any failure** of a download, a hash, `provision` or `--diagnose`: it is a blocker to report, never a reason to skip a check.

**1. Acquire and check** (WSL2, repository root):

```bash
export A=$HOME/signport-icp-artifacts
export W=$HOME/signport-icp-basis-$(date -u +%Y%m%d-%H%M)      # must not exist yet
repo=$PWD
mkdir -p "$A" && chmod 700 "$A" && cd "$A"
for u in \
  http://politicas.icpbrasil.gov.br/LPA_PAdES.der \
  http://politicas.icpbrasil.gov.br/LPA_PAdES.p7s \
  http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der \
  http://repositorio.serpro.gov.br/cadeias/acprv5.p7b \
  http://repositorio.serpro.gov.br/lcr/acprv5.crl \
  http://acraiz.icpbrasil.gov.br/LCRacraizv5.crl \
  https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv5.crt \
  https://acraiz.icpbrasil.gov.br/credenciadas/RAIZ/ICP-Brasilv12.crt
do curl -sS --fail --max-time 60 -o "$(basename "$u")" "$u" || echo "BLOCKED: $u"; done
sha256sum -c - <<'EOF'
ba303ed71765aca6da8742aa5e0c88fdf23d3a926faa3043f42b17647c0f0b16  LPA_PAdES.der
7214b4313fc65749c70fc06b5f66958cc00c6469b9a824d44f19c9074f1dd17f  LPA_PAdES.p7s
23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd  PA_PAdES_AD_RB_v1_3.der
5bd85f219695dabe6cf3d4bd713d9bd8e41b2323194022acf1acd658daef148a  ICP-Brasilv5.crt
ce6c66c73e41b12881ea8a9b8cb7efef9a482ea012c3cd3b843667e37a7a145c  ICP-Brasilv12.crt
EOF
openssl pkcs7 -inform DER -in acprv5.p7b -print_certs |
  awk '/^subject=.*Presidencia/{f=1} f&&/BEGIN CERTIFICATE/{p=1} p{print} p&&/END CERTIFICATE/{exit}' |
  openssl x509 -outform DER -out acprv5.der
for c in acprv5.crl LCRacraizv5.crl; do echo "$c"; openssl crl -inform DER -in "$c" -noout -lastupdate -nextupdate; done
date -u
cd "$repo"
```

All five lines of `sha256sum` must read `OK`. Both CRLs must have `nextUpdate` in the future, `acprv5.crl` with enough margin to finish the signature. The roots come over HTTPS with the system trust store: never `-k`. The intermediate authority and the CRLs have no pinned hash: the Engine verifies their signatures, dates and path to a pinned root. (`fetch_official_artifacts.py` also checks the LPA and PA hashes, but its HTTPS downloads failed certificate verification on the rehearsal host, so it is not used here.)

**2. Provision** (verifies the LPA signature, its signer's identity and path, and both CRLs):

```bash
(cd apps/engine && uv sync --locked)
run() { uv run --project apps/engine --locked python -I tools/engine-research/interop/signport_interop.py "$@"; }
(umask 077
 run init "$W" --online-revocation &&
 run provision "$W" --roots "$A/ICP-Brasilv5.crt" "$A/ICP-Brasilv12.crt" \
   --lpa "$A/LPA_PAdES.der" --lpa-signature "$A/LPA_PAdES.p7s" --pa "$A/PA_PAdES_AD_RB_v1_3.der" \
   --lpa-chain "$A/acprv5.der" --lpa-crl "$A/acprv5.crl" "$A/LCRacraizv5.crl")
```

Expected: `"lpa_accepted": true`, `"lpa_next_update": "2027-04-01T00:00:00+00:00"`, `lpa_sha256` equal to the LPA hash above.

**3. Refusal check without Windows**, with the saved `certificate.json` (no key is used, nothing is signed):

```bash
bash tests/integration/p2_hardware.sh --reuse-vendor --diagnose /mnt/c/Users/<you>/signport-exchange "$W"
```

Expected: `{"diagnosis": "passed"}`. Anything else stops here; that line can be shared.

**4. Campaign.** `bash tests/integration/p2_hardware.sh --reuse-vendor /mnt/c/Users/<you>/signport-exchange "$W"` must print `Basis: official`. Then the Windows steps of §3.3, with the temporary localhost CA handled as below, and **one** signature. The saved `certificate.json` is reused.

**Temporary localhost CA** (authorized by the maintainer for this campaign, 14/12/2026; it is not an ICP-Brasil anchor): the campaign's synthetic CA only, into `CurrentUser\Root` only, never `LocalMachine`; its subject (`CN=SignPort synthetic integration CA`) checked and its thumbprint recorded before the import; removed afterwards, also after a failure, with the subject checked again. TLS verification is never turned off.

**5. Expected results.** `outcome` `signed`, `hub_status` `consumed`, `consume_requests` 1, `raw_signature` `verified`, `openssl_cms_signature` `verified; certificate path not checked`, `openssl_cms` `not verified against the supplied chain` (the root is not in `chainDerB64`), `engine_decision` `valid`, and every `engine_checks` entry `passed` except `timestamp` `not_applicable`. P1-E8 recorded `valid` for a real A1 through another signer; this path has not produced it yet. Anything else is a finding to record, not to adjust.

**6. Independent path check** (OpenSSL, pinned roots only; no revocation, no policy):

```bash
EX=/mnt/c/Users/<you>/signport-exchange
id=$(tail -n 1 "$EX/summary.jsonl" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pdf"][7:-4])')
for v in 5 12; do openssl x509 -in "$A/ICP-Brasilv$v.crt"; done > "$A/roots.pem"
openssl cms -verify -binary -inform DER -in "$EX/verify-signature/$id/sig.der" \
  -content "$EX/verify-signature/$id/content.bin" -CAfile "$A/roots.pem" -no-CApath -no-CAstore \
  -purpose any -out /dev/null
```

Expected: `CMS Verification successful`. The command was checked against a synthetic chain only.

**7. Preserve and clean up.** Keep and share: the `summary.jsonl` line and the output of `provision`. Keep private: `signed/`, `verify/`, `verify-signature/`, `certificate.json`, the probe records. Afterwards: unregister the harness and remove the CA (Windows); `run cleanup "$W"` removes the basis directory with its state key; `$A` holds public files only.

**8. ITI VALIDAR** (A1-14): §3.7, only by the maintainer's separate decision.

### 3.7 ITI VALIDAR (manual; performed once, 14/12/2026, §6)

**Decide first: privacy.** The document text is synthetic (plan §12 asks for synthetic PDFs), but the signature carries the holder's **real certificate**: name, fiscal identifiers, issuer. Submitting it discloses them to ITI. The service states that no information or file is stored in ITI's environments; that is its statement, not verified here, and no privacy policy or retention period was found on the pages read (14/12/2026). Nobody else uploads it, nothing automates it, and a new upload is a new decision.

**1. Select the PDF of the official round** (PowerShell; stops unless exactly one row matches):

```powershell
$ex = "$env:USERPROFILE\signport-exchange"
$rows = @(Get-Content "$ex\summary.jsonl" | Where-Object { $_ -match '"at":\s*"2026-12-14T05:31:10\+00:00"' })
if ($rows.Count -ne 1) { throw "expected 1 row, found $($rows.Count)" }
$row = $rows[0] | ConvertFrom-Json
if ($row.outcome -ne 'signed' -or $row.engine_decision -ne 'valid' -or $row.pdf -notmatch '^signed/[0-9a-f-]{36}\.pdf$') { throw 'not the official round' }
$pdf = Resolve-Path (Join-Path $ex $row.pdf)
$local = (Get-FileHash $pdf -Algorithm SHA256).Hash
$pdf
```

Do not use any other file: earlier rounds in the same directory are synthetic-policy signatures.

**2. Submit** at <https://validar.iti.gov.br> (check the address and the HTTPS certificate): *Escolher arquivo*, select `$pdf`, *Validar*. One PDF only; not the detached-signature field, not `certificate.json`, not `sig.der`. In P1-E8 Chrome failed with a generic error and Safari worked; if it happens, record it and decide before submitting again.

**3. Obtain the *Relatório de Conformidade*** and keep it, with any screenshot, **outside the repository and outside shared folders**.

**4. Expected profile:** one signature, detached, anchored; policy `PA_PAdES_AD_RB_v1_3.der` (AD-RB 1.3, OID 2.16.76.1.7.1.11.1.3); SHA-256 with RSA; no timestamp.

**5. Classify.** Write the literal status text; do not translate it into approval.

| Outcome | Condition |
|---|---|
| approved | overall and signature status *Aprovado*, certification path approved, mandatory attributes approved, policy recognized as AD-RB 1.3 |
| indeterminate | *Assinatura Indeterminada* or any item reported as undetermined or unknown (for example *Assinatura Desconhecida*, an unrecognized anchor) |
| rejected | the document or signature reported invalid, or any item not approved. The exact wording of a rejection was not found on the public pages: copy what is shown |

Anything other than approved is a **finding**: stop, keep the report, change nothing and do not resubmit to make it pass (P1-E8 §11).

**6. Record** (no name, identifier, serial number, fingerprint, file hash or screenshot): date, time and zone; browser; *Verificador de Conformidade* and *Validador de Documentos* versions; overall status; anchored signatures (n/n); signature type; recognized policy; certification path; structure; asymmetric cipher; message digest; mandatory attributes; warnings (text with identity removed); *Expirado (LCR)*; declared verification source (online or offline); whether the file hash in the report equals `$local` (`True` or `False` only).

The result is evidence, not institutional homologation, and says nothing about revocation at a time or source the report does not state.

## 4. D7b — experiments

Status: **awaiting execution on Windows 11**; §6 holds the partial Windows 10 observations. A1 results go in §6, never over an A3 requirement.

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
| A1-10 | refusals | sign the same `command.json` again; driver choice `r`; for expiry, leave the consent window alone until it closes by itself at the expiry (plan §4.5: the window closes at `exp`, so approving after expiry is not possible) | `REPLAY`, `AUTHORIZATION_REVOKED`, `AUTHORIZATION_EXPIRED` (window closed without any click), consume counts |
| A1-11 | disconnect | close the extension page while the window is open | whether the window closes and the authorization stays `issued` (browser behaviour not yet observed) |
| A1-12 | 5 s signing start | any full signature that ends `AUTHORIZATION_CONSUME_FAILED` with the Hub `consumed` | `host.log` lines |
| A1-13 | registration and cleanup | `register-hardware-host.ps1`, then `-Unregister`; to register again, repeat `trust add` (§3.3) | that the page stops reaching the host. The test page shows the browser's raw text (`Specified native messaging host not found.`); the product extension's `HOST_MISSING` is a different layer (F-12) |
| A1-14 | VALIDAR (official policy only) | upload `signed\<attempt>.pdf` to <https://validar.iti.gov.br> | tool versions, verdict, recognized policy, warnings, and whether verification was online. The PDF carries your identity: uploading it is your decision |

Cleanup, from `apps\desktop`. First block: the registration, and only the authorities whose thumbprints were recorded; Windows asks for confirmation for each.

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\SignPort.HardwareHost\register-hardware-host.ps1 -Unregister
$record = "$env:USERPROFILE\signport-campaign-ca.txt"
$recorded = @(Get-Content $record -ErrorAction SilentlyContinue | Where-Object { $_ -match '^[0-9A-F]{40}$' })
foreach ($thumbprint in $recorded) {
    $path = "Cert:\CurrentUser\Root\$thumbprint"
    if (Test-Path $path) { Get-Item $path | Format-List Subject, Thumbprint, NotAfter; Remove-Item $path }
}
if ($recorded | Where-Object { Test-Path "Cert:\CurrentUser\Root\$_" }) { Write-Warning 'A campaign authority is still installed.' }
elseif (Test-Path $record) { Remove-Item $record }
```

If a thumbprint was not recorded, `(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 "$ex\ca.pem").Thumbprint` gives it for the latest run only, before the exchange directory is deleted.

Second block: if `DOTNET_ROOT` or `DOTNET_ROOT_X64` were set for your user so that Chrome would start the harness, they are no longer needed. Only a value that points at this repository's runtime is removed; any other is shown and left.

```powershell
$campaign = [IO.Path]::GetFullPath("$PWD\.dotnet").TrimEnd('\')
foreach ($name in 'DOTNET_ROOT', 'DOTNET_ROOT_X64') {
    $value = [Environment]::GetEnvironmentVariable($name, 'User')
    if (-not $value) { "$name not set for the user" }
    elseif ([IO.Path]::GetFullPath($value).TrimEnd('\') -ieq $campaign) { [Environment]::SetEnvironmentVariable($name, $null, 'User'); "$name removed" }
    else { "$name left as it is: $value" }
}
Remove-Item Env:\DOTNET_ROOT, Env:\DOTNET_ROOT_X64 -ErrorAction SilentlyContinue   # this console only
```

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

Reported by the maintainer; not automated evidence, and not observed by CI or by the author of this note. **Windows 10 Pro x64, build 19045**: compatibility evidence only, Windows 11 acceptance stays pending. Commit `c466464` on both machines.

| Id | Result | Notes |
|---|---|---|
| A1-01 (partial) | SDK 10.0.116 and runtime 10.0.16; SDK SHA-512 and Authenticode verified; locked restore and Release build succeeded | preflight output not yet handed back |
| A1-02 (partial) | A1 RSA 2048 eligible | from the probe |
| A1-03 (partial) | SHA-256 of the DER equals the selected fingerprint; `certificate.json` saved by the test page | chain length not reported |
| A1-04 | the probe reports a CNG key, provider `Microsoft Enhanced Cryptographic Provider v1.0` (a legacy CSP name), export policy `None` | windows not reported |
| A1-05 (partial) | acquisition 13 ms then 11 ms; `SignHash` 9 ms then 7 ms; both internal verifications passed | windows and repeated prompts not reported |
| A1-06 | both signatures verified independently with OpenSSL | |
| Native Messaging (Chrome) | first failed with "Error when communicating with the native messaging host"; after setting `DOTNET_ROOT` and `DOTNET_ROOT_X64` and restarting Chrome, `getVersion` and `getCapabilities` succeeded (SHA-256, `RSA_PKCS1_V1_5`, CNG/CAPI, message limit 262144) | cause: runtime discovery, see §2 |
| Linux side | Ubuntu 26.04 on WSL2, Docker Engine 29.10.2, Compose 5.8.1, uv 0.13.10, Python 3.13.18; Hub and Engine initialized twice; Composer source manifest 11453 entries, with generated files 11464; platform, licence and audit checks passed | |
| Campaign mode | ended with `FileNotFoundError` when Enter was pressed before `certificate.json` existed | corrected |

**First signing round (13/12/2026), commit `88f8355`.** Vendor reuse, installation checks, Hub and Engine initialization, `certificate.json`, the forwarding of 8443 and 8082 from Windows over IPv4 (IPv6 loopback attempts failed first), the HTTPS preflight (status 200) and `trust add` of the published harness succeeded. The first round printed `tls proxy: SSLEOFError`, then `round failed: JSONDecodeError`, with `consume_requests` 0; no `command.json` prompt appeared and the Hub process had ended.

What is established from the code and reproduced by running the driver of `88f8355`: the Hub driver had no error boundary, so any exception of a command was printed by the framework as console text on the channel and ended the process with status 0, which the Python side read as `JSONDecodeError`. **Which exception it was is not known.** The `tls proxy` line is printed by a separate thread from the Hub process; that it came from a port probe closing before its handshake is inferred (the earlier code used one handler for the handshake and what followed). A synthetic chain of three authorities with an ICP-Brasil-like holder passed the Engine's inspection and preparation in a local run (not in CI), so the shape of such a chain alone does not explain the failure. The diagnosis of §3.2 followed.

**Diagnosis on the workstation (14/12/2026), commit `bc11c85`** (the candidate of PR #72), Windows 10 and WSL2, synthetic policy. The complete command `p2_hardware.sh --reuse-vendor --diagnose` was run twice. Both runs verified the reused vendor tree (manifest 11464 entries, 125 installed packages equal to `composer.lock`), the PHP platform requirements, the licences, the Composer audit and the locked Engine dependencies, and initialized the Hub and the Engine.

| Certificate | Line printed |
|---|---|
| A: the initial test certificate | `{"diagnosis": "failed", "stage": "engine_preparation", "code": "refused", "engine_code": "CERTIFICATE_INVALID", "http_status": 422, "child_exit": 1}` |
| B: a real A1 used earlier in the P1 Engine interoperability, imported into `CurrentUser\My`, selected with the probe, its `certificate.json` saved anew by the test extension | `{"diagnosis": "passed"}` |

The `certificate.json` of A was kept apart.

- With B the integrated flow works up to an authorization on a real certificate: inspection, reservation, Engine preparation, the consent record written by test code and issuance, then revocation. No private key was used and no person consented.
- With A the Engine refused the preparation. This depends on the certificate or chain supplied; **which rule refused it is not known**. This is neither a finding that the certificate is defective nor evidence of a product defect.
- If the failed round of 13/12/2026 used A, this refusal explains it; that is an inference, not observed.

The investigation of A is deferred (§7, O-5). No certificate validation, chain processing, revocation or policy rule was changed.

Not observed at that point: consent by a person, consumption or a full signature (both followed, below).

### Synthetic-policy signing campaign (14/12/2026 UTC)

Reported by the maintainer. Windows 10 Pro x64 build 19045, interactive non-elevated session; .NET SDK 10.0.116, runtime and WindowsDesktop runtime 10.0.16; Chrome 158.0.8127.109; Edge 159.0.4402.55; harness published at `88f8355` (Desktop inputs unchanged since), with no machine-wide .NET runtime needed. Linux: Ubuntu 26.04 on WSL2, Docker Engine 29.10.2, Compose 5.8.1, Python 3.13.18, uv 0.13.10, the vendor tree verified and reused as above. 8443 and 8082 reached from Windows over IPv4 (IPv6 loopback failed first); the TLS preflight returned 200; `trust add` succeeded. Certificate B.

Six completed rounds, at 03:14:41, 03:18:08, 03:26:56, 03:27:36, 03:30:46 and 03:31:37, each with:

```json
{"outcome": "signed", "hub_status": "consumed", "raw_signature": "verified", "openssl_cms": "no chain supplied",
 "engine_decision": "indeterminate", "consume_requests": 1,
 "engine_checks": {"integrity": "passed", "coverage": "passed", "chain": "indeterminate",
   "validity_period": "indeterminate", "revocation": "indeterminate", "key_usage": "passed",
   "policy": "indeterminate", "timestamp": "not_applicable", "modifications": "passed"}}
```

Exercised: the extension page and the service worker in Chrome, the service worker with the 5 s delay in Chrome, and the extension page and service worker in Edge. The maintainer confirmed that the consent window was visible in these. Screenshots, not reproduced here, showed the window in Edge for both origins with: the trusted installation section, the pinned issuer and installation identifier, document purpose, version and SHA-256, installation-supplied information kept apart from the local certificate's, masked fiscal identifiers, the authorization expiry, and Sign and Cancel.

Also marked done by the maintainer, **without reported outcomes**: the Edge service worker with delay, Enter with the initial focus, the Cancel button, closing the window, and watching for provider windows and unexpected consoles.

Refusals:

| Case | Native response | Hub summary |
|---|---|---|
| cancellation | `CONSENT_DECLINED` | `issued`, 0 consume requests (03:22:46) |
| revocation | `AUTHORIZATION_REVOKED` | `revoked`, 1 consume request (03:23:33) |
| replay | `REPLAY` | none supplied |
| expiry | `AUTHORIZATION_EXPIRED` | none supplied |

All four responses had `success` false and `retryable` false. For replay and expiry, no Hub-side count was supplied. Two earlier rounds in which no response line was submitted ended `NO_RESPONSE`: one `issued` with 0 consume requests, one `revoked` with 1. They are not signature rounds and establish nothing more.

Not established by these rounds: independent CMS verification (`openssl_cms` was not run), a certificate path, normative validity, Windows 11, an official policy, VALIDAR, anything with A3.

### Finding: empty certificate chain (O-6)

The saved `certificate.json` of B had `chainDerB64` empty (read-only inspection by the maintainer), and the Engine could not build a path for lack of the intermediate.

From the code: `readCertificate` collects issuers with the Windows chain engine over the local user and machine stores, with downloads and revocation off; the result of the build is ignored, so issuers are **not** discarded for lack of trust or revocation data; the certificate itself is left out and at most ten are returned. An empty array is valid in the protocol. The Engine embeds in the CMS exactly the chain it was given, and does not fetch issuers. The most direct explanation is that Windows found no issuer locally (for instance a PFX imported without its chain): **inferred, not observed**, until `probe chain` (§3.5) is run. No product defect is established and no behaviour was changed.

**Remediation observed on the workstation** (reported by the maintainer). The maintainer obtained the matching official ICP-Brasil intermediate certificates and imported them **only** into `Cert:\CurrentUser\CA`; no root was installed. `probe chain` then reported:

| Fact | Before | After |
|---|---|---|
| included in `readCertificate` | 0 | 2 |
| intermediates found | 0 | 2 |
| root found | no | no |
| ordered, duplicates | | yes, 0 |
| build status | | `PartialChain` |
| issuer name in CurrentUser/CA | no | yes |
| issuer name in CurrentUser/Root, LocalMachine/CA, LocalMachine/Root | no | no |

The cause was environmental: the workstation lacked the intermediates. No defect of the Windows certificate provider is established. `PartialChain` is consistent with no root being available locally; the trust store is not to be changed for it and no validation is to be relaxed. The Engine judges the supplied intermediates against its own official trust basis. **Still to be confirmed**: a regenerated `certificate.json`, the CMS signature check, and path validation under the official basis.

### Finding: holder identity in Engine logs (O-7)

During the campaign the terminal showed a path-building error of pyHanko with the holder's full distinguished name, fiscal identifiers, the issuer's name and a traceback. The library writes the subject **into the message itself**, so dropping tracebacks is not enough. Reproduced with synthetic canaries (before any correction; the first row by a test against the real server process, the other two locally with the product's formatter class and levels in a script):

| Where | Holder name and number | Issuer and traceback |
|---|---|---|
| the campaign's test server (no logging configuration) | written | written |
| the configuration of the product HTTP process, `ENGINE_ISOLATION=inline` (refused in production) | **written**, in the JSON `event` | not written |
| the configuration of the isolated worker (default, mandatory in production) | not written | not written |

The campaign's test server writes only the logger, level and exception class of any record that is not the Engine's own, warnings and uvicorn's included; a test runs the real server process with a canary certificate.

**Product correction (implemented after PR #73)**. `api/logs.py` formats the log records of the HTTP process and of the isolated worker, which share one stderr (the worker's uncaught, thread and unraisable exceptions stay a plain line with the class only): content only for `signport_engine` and `signport_engine.*`; any other record is a `third_party_record` event with logger, level and exception class.

Worker exposure found before the correction, with synthetic canaries on the real worker process:

| Path | Status before | Known to carry holder data with the pinned libraries |
|---|---|---|
| third-party record at `CRITICAL` (and the arguments printed when it cannot be formatted) | written in full | no: no `CRITICAL` call was found in them |
| Python warning, during initialization or a job | written in full | no: the variable one found reports only a length |
| exception in a library thread, or unraisable | traceback written | not observed |
| third-party record below `CRITICAL` (pyHanko's path error) | not emitted | |

So these were reachable paths, not an observed leak. After the correction they report class or logger only. The worker's level for third-party records is unchanged (`CRITICAL`), so no diagnostic is newly suppressed. A startup failure of the HTTP process keeps its class (and Engine error code) in `startup_failed`; `runtime_initialized` says the runtime was built, not that the port is listening.

**Not covered** (this is privacy of log records, warnings and uncaught exceptions, not of all process output):

- a library writing straight to stdout or stderr (`print`, or native code) is not intercepted; in the worker such output reaches stderr, never the protocol;
- warnings raised while the entry modules are imported, before `main()` runs, are printed; no request or certificate exists at that point;
- a configuration error raised before logging is configured in the HTTP process prints its traceback;
- the Engine's own records are trusted: a source scan requires fixed messages and listed field names for loggers obtained with `logging.getLogger` in the module; it does not check the values of those fields.

Not observed: an official policy, VALIDAR, Windows 11, anything with A3.

### Smoke round after the log privacy correction (14/12/2026 05:02:25 UTC)

Reported by the maintainer: Windows 10 Pro x64, synthetic policy, real A1, commit `66fd929`. One browser-driven round, the seventh completed signature with the real A1 across the two synthetic-policy campaigns:

```json
{"outcome": "signed", "hub_status": "consumed", "raw_signature": "verified",
 "openssl_cms_signature": "verified; certificate path not checked",
 "openssl_cms": "not verified against the supplied chain", "engine_decision": "indeterminate", "consume_requests": 1,
 "engine_checks": {"integrity": "passed", "coverage": "passed", "chain": "indeterminate",
   "validity_period": "indeterminate", "revocation": "indeterminate", "key_usage": "passed",
   "policy": "indeterminate", "timestamp": "not_applicable", "modifications": "passed"}}
```

| Dimension | State after this round |
|---|---|
| chain discovery (O-6) | remediated on the workstation (above). `openssl_cms` was run, so the signature carried a non-empty chain |
| cryptographic CMS verification | **succeeded** (`openssl_cms_signature`), for the first time with the real A1 |
| certificate path | **not established**: the OpenSSL check against the supplied chain, which has no root, did not verify, as expected (§3.2). Not a demonstrated product defect |
| revocation | **not checked** to a conclusion (`indeterminate`) |
| ICP-Brasil policy | **not checked**: synthetic basis |
| external validation (VALIDAR) | **not submitted** |

**Logging.** The campaign's Engine server printed `WARNING pyhanko.sign.validation.generic_cms third-party record, content withheld (PathBuildingError)`; the holder's identity, fiscal identifiers and traceback seen before were not in it. This is real-certificate evidence for the logging of the **campaign test server** only. The product HTTP process and worker were not executed with a real certificate; their evidence is the regression tests with synthetic canaries.

The fingerprint, the intermediate count and the CA removal were not yet reported for this round; they were confirmed with the campaign below.

### Official-basis campaign (14/12/2026 05:31:10 UTC)

Reported by the maintainer. Windows 10 Pro x64 (**compatibility environment only**) and WSL2, baseline `cc5c878` on both as the procedure prescribes (the WSL wrapper refuses any other `HEAD`; the Windows revision was not reported separately). The first integrated Desktop → Hub → Engine signature with a real A1 on the official ICP-Brasil normative basis; the Engine-only interoperability of P1-E8 is separate, earlier evidence. Eighth successful browser-driven signature with the real A1: seven on the synthetic policy, one on the official policy.

**Workstation:** same certificate fingerprint as before, `True`; intermediates in `certificate.json`, **2**; temporary synthetic TLS CAs remaining after cleanup, **0**.

**Preparation:** the five pinned artifact hashes matched; the path of the AC Presidência da República v5 certificate verified; both CRLs verified (`nextUpdate` 2026-12-14T10:54:00Z and 2026-12-30T14:28:00Z). Composer toolchain and reviewed vendor tree reused (manifest 11464 entries, 125 packages equal to `composer.lock`; platform, licence and audit checks passed). `PREPARE OK` after `{"diagnosis": "passed"}` with the real certificate; the campaign printed `Basis: official`. Provision:

```json
{"online_revocation": true, "lpa_accepted": true, "lpa_next_update": "2027-01-01T00:00:00+00:00", "lpa_sequence": 1,
 "lpa_sha256": "ffb2404d4700cedd434ff663c8730c63ef0aa8c9bcea4a47fda50fbaa1583317",
 "policy_bundle_sha256": "bf82d0a25184f33197d1a310b54251789d82a4cfa4479f1a49174ee4f8f1ff85",
 "registry_sha256": "596faea9002c8fb4fb39963de8b84017a66e2ff61471cb5da7eb222b952633af",
 "trust_bundle_sha256": "77d2a8b95c9da2c88eca9ac3e6391ff8299301d01f888ff9af479e3f2cb3100f"}
```

**Round:**

```json
{"at": "2026-12-14T05:31:10+00:00", "outcome": "signed", "hub_status": "consumed", "raw_signature": "verified",
 "openssl_cms_signature": "verified; certificate path not checked",
 "openssl_cms": "not verified against the supplied chain", "engine_decision": "valid",
 "engine_checks": {"integrity": "passed", "coverage": "passed", "chain": "passed", "validity_period": "passed",
   "revocation": "passed", "key_usage": "passed", "policy": "passed", "timestamp": "not_applicable",
   "modifications": "passed"},
 "consume_requests": 1}
```

**Independent check** (no `FINDING`, no `STOP`): `CMS Verification successful`, against the two official roots given explicitly.

| Claim | Established by | Not established by it |
|---|---|---|
| raw RSA signature | driver (`raw_signature`) | CMS structure, path |
| CMS cryptographic verification | `openssl_cms_signature` | certificate path |
| certificate path to an approved official root | OpenSSL in the independent check | revocation, signature policy |
| revocation | Engine (`revocation`), online | an independent second check |
| ICP-Brasil normative policy (AD-RB 1.3) | Engine (`policy`, `chain`, `validity_period`) | external validation |
| external validation (ITI VALIDAR) | the report below, offline source | a fresh online revocation check |

`openssl_cms` stays "not verified against the supplied chain" because the supplied chain has no root; it does not contradict the check against the provisioned roots.

**Cleanup:** the campaign was left with `q`; the CA was removed (0 remaining); `signport_interop.py cleanup` removed the basis directory, reporting that files were unlinked and storage-level wiping is not guaranteed. The public artifacts remain on the workstation. Unregistration of the hardware host after this campaign **has not been reported**.

### ITI VALIDAR report for the official-basis PDF (14/12/2026 02:35:56 BRT)

Submitted by the maintainer (§3.7). Sanitized observations from the five-page *Relatório de conformidade*, as reported by the maintainer; the report and the PDF stay private and were not seen by the author of this note.

| Field | Reported |
|---|---|
| *Verificador de Conformidade* / *Validador de Documentos* | 2.33.2 / 3.5.5 |
| verification source | **Offline** |
| document | PDF; signatures 1, anchored 1 |
| file name | equals the PDF of the official-policy campaign |
| signature type / status | *Destacada* / *Aprovado* |
| certification path | *Aprovado* |
| structure | *Em conformidade com o padrão* |
| asymmetric cipher / message digest | *Aprovada* / `true` |
| signature date | 14/12/2026 02:30:36 BRT (05:30:36 UTC; the campaign row is 05:31:10 UTC) |
| mandatory attributes | *Aprovados*: `IdAaEtsSigPolicyId`, `IdContentType`, `IdAaSigningCertificateV2`, `IdMessageDigest`, `SignatureDictionary`, each *Valid* |
| alerts | *Nenhuma mensagem de alerta* |
| signature policy | `PA_PAdES_AD_RB_v1_3.der` (AD-RB 1.3) |

The signature date is the date declared in the signature, **not** a trusted timestamp.

**Certification path reported:** the holder's RSA A1 certificate, AC SAFEWEB RFB v5, AC Secretaria da Receita Federal do Brasil v4, Autoridade Certificadora Raiz Brasileira v5. Each reports signature `true` and `Expirado (LCR): false`. The source was offline: this is **not** evidence that VALIDAR checked revocation online.

**Three validators, each within its scope:**

| Property | SignPort Engine | OpenSSL (independent) | ITI VALIDAR |
|---|---|---|---|
| signature mathematics | `integrity`, `coverage`, `modifications` passed | raw RSA and CMS verified | cipher and digest approved |
| certification path | `chain`, `validity_period` passed | to an approved official root | *Aprovado* |
| revocation | `revocation` passed, online | not checked | `Expirado (LCR): false`, offline source |
| normative policy | `policy`, `key_usage` passed | not checked | structure compliant, attributes approved, AD-RB 1.3 identified |

The results are mutually consistent and positive. This is external conformance evidence for **this one PDF**, produced by the integrated Desktop, Hub and Engine campaign. It is not certification or homologation of SignPort, nor evidence about other configurations.

**Artifact binding, confirmed:** the file name matches, and the maintainer compared locally the SHA-256 of the original signed PDF with the one shown in the original report: `True`. Neither value is recorded here.

### Windows 11 x64 campaign (reported 17/12/2026)

**Status of this evidence:** supplied by the maintainer from the physical Windows 11 workstation; it was not executed or reproduced by the orchestrator on the Mac, and its raw material (certificate data, DER, signed PDFs, identity screenshots, logs with holder data) is **not** in the repository. Nothing here changes a formal acceptance count, `OperationalSigning` (false), the operational PKCS#11 allow-list (empty) or Protocol 1.

| Item | Reported result | Limit |
|---|---|---|
| Browsers | Chrome and **branded Microsoft Edge** exercised | one workstation, one A1 |
| Signatures | seven synthetic A1 signatures passed | synthetic policy; A1 only |
| A1-07 consent focus (D1 focus spike), A1-08 keyboard | passed | A1 path; the PIN-window part of O-4 needs A3 |
| A1-10 replay, revocation, expiration | passed (expiration closes the window by itself, F-4) | |
| A1-11 disconnect | passed | |
| A1-13 registration (A8) | **partial** until `getVersion` after `-Unregister` is confirmed | |
| A1-12 five-second start failure | conditional case **not observed** | not evidence that the bound holds |
| Official normative basis signing and A1-14 VALIDAR on Windows 11 | **pending**: blocked by the Guzzle advisory (F-5, PR #80) | |
| Physical A3 | **not tested** | D7c unchanged |

Findings and dispositions:

| Id | Finding | Classification | Disposition |
|---|---|---|---|
| F-1 | holder name visible in the page and in the consent window | informational, consistent with the approved P2-D8 and §14.1 (minimized holder common name in the consent window; CPF and other identifiers masked, nothing logged) | no change. A maintainer decision is needed only if the disclosure policy itself is to change (for example hiding the name on the campaign test page). To confirm on the next run: only the common name appears, with no CPF or other identifier |
| F-2 | missing intermediates resolved by installing the chain | workstation limitation (the host never downloads certificates) | prerequisite documented (§3.1); `probe chain` is the check |
| F-3 | preflight detected WSL and PATH tools inaccurately | tooling defect | corrected in `hardware-preflight.ps1` (bash kind, Git `openssl`, WSL distributions); not yet run on Windows by the orchestrator, the Windows CI job runs the existing preflight test |
| F-4 | expiry closes the consent window, so "approve after more than 2 minutes" cannot be done | test procedure defect (the product behaves as plan §4.5 designs) | A1-10 procedure corrected |
| F-5 | Guzzle HTTP_PROXY advisory failed `composer audit` | dependency advisory | PR #80 (guzzle 8.8.1, psr7 3.6.2) |
| F-6 | registration inside an isolated environment invisible to the branded browser | execution-environment limitation | prerequisite documented (§3.1) |
| F-7 | the governance guard needs `python3`, which Windows lacks | tooling defect | interpreter discovery added with tests; enforcement unchanged |
| F-8 | additional rejected requests with no signing | informational: refusals did not sign | none |

### Incremental Windows 11 campaign (reported 17/12/2026, after #81)

**Status of this evidence:** supplied by the maintainer from the physical Windows 11 workstation; not executed or reproduced by the orchestrator. No certificate data, DER, signed PDF, identity screenshot or holder log is in the repository. Nothing here changes a formal acceptance count, `OperationalSigning` (false), the operational PKCS#11 allow-list (empty) or Protocol 1. Functional validation, cleanup confirmation and formal acceptance are separate columns of the table below.

| Item | Reported result | Kind |
|---|---|---|
| Preflight on physical Windows 11 | passed | functional |
| Two additional synthetic-policy A1 signatures | passed | functional (synthetic) |
| A8 `getVersion`, registered and unregistered | both observed | functional; cleanup of the registration is a separate confirmation |
| F-1(a), F-1(c) | passed as reported | functional |
| F-1(b) signed manifest identity label | **unobserved** | open, see the checklist below |
| A1-12 conditional five-second case | **unobserved** | not evidence that the bound holds |
| Official-basis signing and A1-14 VALIDAR on Windows 11 | **pending**, now blocked by F-11 | |
| Physical A3 | **not tested** | D7c unchanged |
| Formal acceptance | none granted | counts unchanged |

| Id | Finding | Classification | Disposition |
|---|---|---|---|
| F-9 | `register-hardware-host.ps1 -Unregister` removes the harness `trust.json`, so a new registration has no trusted installation | intended behaviour (header of the script; `HardwareHarnessTests` asserts the removal), harness-only data directory. Trust boundaries are unchanged: registering never adds trust and the harness refuses without it | **Re-registration must repeat `trust add`** (§3.3 order: trust, then registration). The script now prints a reminder when `trust.json` is absent after registering. No automatic restore of trust |
| F-10 | the campaign session (`session.json`, 1-24 h) expired while a consumed authorization had lost its response | not a product defect. The session is checked **before** the pipeline (`OUTSIDE_CAMPAIGN` → `DRIVER_UNAVAILABLE`, no consume); it is not re-checked after consume. A consumed authorization whose result is lost is the ambiguous case of SPEC §8.5 *Regras de consumo do host* (C-04 a C-06): exactly one consume request, never repeated, `AUTHORIZATION_CONSUME_FAILED`, no key access | no change to product authorization. Existing automated coverage: `ConsumeTests` (a single request, ambiguous outcomes, never retried). Procedure: after a lost result or an expired session, create a **new** session and a **new** authorization; never retry the consumed one. Remaining evidence: none beyond the maintainer's report, no Hub-side count was supplied |
| F-11 | LPA republished (17/12/2026) | normative-basis update; authentic, format incompatible with the Engine | [P2-D7-lpa-republication-2026-12-17.md](P2-D7-lpa-republication-2026-12-17.md); **maintainer decision required** |
| F-12 | the browser reported `Specified native messaging host not found.` on the harness page for an unregistered host | harness presentation: the page prints `chrome.runtime.lastError.message` raw. The product extension normalizes exactly that text to `HOST_MISSING` (`apps/extension/src/lib/errors.ts`, tests in `transport.test.ts` and `failure-source.test.ts`) | no change; A1-13 procedure states both layers |
| F-1(b) | the label of the signed manifest identity was never observed | open evidence | add to the checklist below; observe locally, report only seen / not seen and the label *kind*, never raw manifest content or certificate identity |

**Remaining Windows checklist (official-basis continuation):** synchronize to the approved baseline; dependency and environment checks; minimum regression checks; trust initialization after registration (F-9); fresh campaign session (F-10); one official-basis A1 signature; Engine `valid` under the approved policy; local confirmation of the signed manifest identity label (F-1(b)); maintainer-controlled manual ITI VALIDAR submission; evidence collection and verified cleanup. The A1-12 conditional case stays conditional; A3 stays untested.

## 7. Open items

| Id | Question | What A1 can show | State |
|---|---|---|---|
| O-1 | key opening shows UI or exceeds 5 s | the A1 case only, informative | **open** (needs A3) |
| O-2 | legacy CAPI providers of the real tokens sign SHA-256 | nothing about tokens; the A1 provider is recorded | **open** (needs A3) |
| O-3 | middleware PIN caching across processes | nothing about middleware | **open** (needs A3) |
| O-4 | consent focus and PIN window parenting from Chrome and Edge | focus, visibility, console flash (A1-07); PIN parenting only if a provider window appears | **open** (focus part can be evidenced with A1) |
| O-5 | why the Engine refuses the preparation for certificate A (§6) | the A1 case itself; from the code, the candidates are the signer rules at preparation (Key Usage, Extended Key Usage, CA flag, validity period, parsing of the chain) | **deferred**: cause unknown |
| O-6 | why `chainDerB64` was empty on the workstation (§6) | the A1 case: `probe chain` | **closed for the tested workstation and certificate**: environmental (missing intermediates); two intermediates recovered, same fingerprint, CMS and path to an official root verified, Engine chain, validity, revocation and policy passed, VALIDAR certification path approved. No certificate provider defect established |
| O-7 | holder identity in Engine logs with `ENGINE_ISOLATION=inline` (§6) | reproduced with synthetic data | **corrected** in the HTTP process and the worker; limits in §6 |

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

### 9.1 D7b acceptance matrix (14/12/2026)

All observations are from **Windows 10**. D7b is defined on Windows 11 x64 (plan §14.5), so **no requirement is formally accepted**: each one still has to be run or repeated there. "Observed" below means on Windows 10 only; the remaining action is in addition to that.

| Requirement | Evidence source | Status | Remaining action besides Windows 11 |
|---|---|---|---|
| A1-01 machine | maintainer report | partial | hand back the preflight output |
| A1-02 enumeration, validity, compatibility | probe | partial | `listCertificates` in the page; masked names; no key or PIN window |
| A1-03 fingerprint and DER | probe, `certificate.json` | observed | none |
| A1-04 provider | probe | partial | whether a window appeared |
| A1-05 acquisition and `SignHash` | probe | partial | windows and repeated prompts |
| A1-06 independent raw verification | OpenSSL | observed | none |
| A1-07 browser-launched consent | maintainer, screenshots | partial | Edge delay outcome; foreground or taskbar; initial focus; console flash; provider window placement |
| A1-08 keyboard | maintainer | marked done, outcomes not reported | Tab and Space, Esc, Enter, closing |
| A1-09 full signature | `summary.jsonl`, OpenSSL | observed, synthetic and official basis | none |
| A1-10 refusals | native responses, Hub summary | partial | consume counts for replay and expiry |
| A1-11 disconnect | none | not reported | the whole experiment |
| A1-12 5 s signing start | none | not observed (conditional) | `host.log` lines, only if it occurs |
| A1-13 registration and cleanup | maintainer | partial | that the page stops reaching the host after `-Unregister` |
| A1-14 VALIDAR | ITI report (§6) | approved, byte-level binding confirmed | submit the PDF of a new official-basis campaign on Windows 11 too (decided by the maintainer, 14/12/2026) |

Also not handed back: `host.log`. The D1 focus spike and the focus part of O-4 also need Windows 11. D7b lists no concurrency experiment: replay across processes is automated D6 evidence.

### 9.2 By kind of evidence

| Kind | State |
|---|---|
| functional real-A1 interoperability (Desktop, Hub, Engine) | demonstrated on Windows 10 |
| ICP-Brasil normative validation (Engine, AD-RB 1.3) | `valid`, one signature |
| external VALIDAR approval | approved, the same PDF, offline source |
| Windows 10 compatibility | observed, compatibility only |
| Windows 11 formal acceptance | **not started** |
| browser and consent interface cases | **partial** (A1-07, A1-08, A1-11) |
| negative cases | refusals observed (A1-10, partial); disconnect not reported |
| anything with A3 | none (D7c) |
| product HTTP process and worker with a real certificate | not exercised (the campaign uses a test server) |

### 9.3 Blockers

- A Windows 11 x64 machine for D7b (and the D1 spike).
- The remaining actions of §9.1.
- F-11: the ITI republished the LPA on 17/12/2026 in a format the Engine refuses; official-basis signing and VALIDAR on Windows 11 wait for the maintainer's decisions in [P2-D7-lpa-republication-2026-12-17.md](P2-D7-lpa-republication-2026-12-17.md) §6.
- A3 hardware (D7c): blocks formal acceptance of D3, and therefore of D4 and D6, and closing D7.
- O-5 (certificate A refused at preparation) is deferred, cause unknown.
- Maintainer review. Then, separately, any decision about operational signing.

`OperationalSigning` stays `false` and the module list stays empty. The P1.5 conditions are unchanged; pre-alpha operation and production remain prohibited.
