# SignPort Desktop

Native Messaging host for Windows 11 x64. License: GPL-3.0-or-later. Plan: `docs/plans/P2-desktop-agent.md`.

**Current state: D1 (bootstrap).** The host answers `getVersion` and `getCapabilities`, validates every message against the closed schema of protocol 1 and refuses everything else. It reads no certificate, opens no key and signs nothing: `listCertificates`, `readCertificate` and `signHash` answer `DRIVER_UNAVAILABLE`. It is not installable or distributable.

## Layout

| Path | Content |
|---|---|
| `src/SignPort.Contracts` | closed validators and response envelope of protocol 1 |
| `src/SignPort.Security` | strict JSON |
| `src/SignPort.Core` | framing, dispatcher, caller policy, sanitized log, standard stream isolation |
| `src/SignPort.NativeHost` | Windows executable |
| `tests/` | xUnit projects, a test host, the focus spike and the native test library source |
| `dev/` | developer registration and the development extension identity |

`SignPort.Cryptography` and `SignPort.Consent` (plan §2.1) are created by the stages that give them code (D3, D4).

## Build and test

The SDK is pinned (10.0.116) and installed into the project; nothing is installed system-wide. From bash (Git Bash on Windows):

```bash
bash tools/ci/install-dotnet.sh apps/desktop/.dotnet      # from the repository root; verifies SHA-512 first
cd apps/desktop && . eng/env.sh
dotnet restore SignPort.Desktop.slnx --locked-mode
dotnet build SignPort.Desktop.slnx -c Release --no-restore
dotnet run --project tests/SignPort.Core.Tests -c Release --no-build
bash eng/check-packages.sh && bash eng/negative-controls.sh
```

Windows only:

```powershell
.\eng\build-native-test-library.ps1 -Output $env:TEMP\signport-native   # needs the MSVC build tools
$env:SIGNPORT_NATIVE_TEST_DIR = "$env:TEMP\signport-native"
$env:SIGNPORT_ALLOW_REGISTRATION = '1'    # lets a test register and remove the host for your user
```

then, from the shell above, `dotnet run --project tests/SignPort.Windows.Tests -c Release`.

**macOS.** The product projects and the test host (no packages) build and run. The xUnit projects do not restore: `eng/env.sh` keeps NuGet signature verification on, and macOS rejects the signatures of two old Microsoft dependencies of xUnit. Do not turn verification off; run those tests on Linux or Windows.

## Developer registration

After building on Windows:

```powershell
.\dev\register-dev-host.ps1 -HostPath .\src\SignPort.NativeHost\bin\Release\net10.0-windows\SignPort.NativeHost.exe
.\dev\unregister-dev-host.ps1
```

It registers the host for the current user (Chrome and Edge) and allows only the development extension ID in `dev/extension-id.txt`. An unpacked extension gets that ID when its manifest `key` is the content of `dev/extension-key.pub.b64`. The private key was not kept. No build embeds an extension ID; without `%LOCALAPPDATA%\SignPort\host.json` every caller is denied.

## Host behaviour

- Frames: 32-bit little-endian length, at most 262144 bytes, checked before allocation. A longer declared length gets one `INVALID_MESSAGE` and the port closes; a truncated frame ends the process without an answer.
- Exit codes: 0 end of input, 64 not started by a browser, 65 framing failure, 70 unexpected failure, 77 caller denied, 78 runtime dumps configured.
- At start-up the host takes the standard streams for itself and points the standard handles and UCRT descriptors 0-2 at `NUL`. This protects the frames from ordinary writes of later code. It is not a sandbox against code that goes looking for a handle, and a statically linked CRT already loaded before start-up is not covered.
- Diagnostics on standard error hold a fixed event id, the request id, exception type names, HResults and an outcome code. Nothing else.

## Crash and failure reporting

Measured on Windows Server 2025 by `CrashDiagnosticsTests`, with error reporting on and `LocalDumps` configured, against unprotected controls:

| Failure | What the host leaves |
|---|---|
| Managed exception on any thread | one sanitized record; nothing in the event log, no dump |
| Access violation, stack overflow | no dump; the runtime's event log record has no request data |
| Fail-fast | **its message is logged**; product code never calls it (checked), native modules and the runtime can |
| Runtime dump set by `DOTNET_DbgEnableMiniDump` / `COMPlus_DbgEnableMiniDump` | the host refuses to start (exit 78) |

The protection is the process error mode. The excluded-applications list of Windows Error Reporting does not stop `LocalDumps` and is no longer used. Nothing here resists an administrator, a debugger, an external memory capture, the diagnostic port available to the same user, or a module that resets the error mode (to be rechecked when D3 and D5 load middleware). Windows 11 was not measured.

## Not established

- Windows 11 x64 behaviour: hosted CI is Windows Server.
- Foreground and focus of a consent window started by Chrome or Edge, PIN dialog parenting and console flashing (plan open item O-4). `tests/SignPort.FocusSpike` only shows that an STA WPF window runs beside the pipe and closes on end of input.
- Any real token, smart card or certificate.
