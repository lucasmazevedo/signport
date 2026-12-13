# Desktop dependencies and provenance

Reviewed for D1 on 13/12/2026. Any new package needs maintainer approval (plan P2 §3) and a row here. Content hashes are in the `packages.lock.json` files, which are authoritative.

## SDK and runtimes

| Item | Version | Source | Verification |
|---|---|---|---|
| .NET SDK (win-x64, linux-x64, osx-arm64) | 10.0.116 | `https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.116/` | SHA-512 pinned in `tools/ci/install-dotnet.sh`, checked before extraction; Authenticode (Microsoft) on Windows; each run records expected and actual digest in `.dotnet/PROVENANCE.txt` |
| .NET runtime and Windows Desktop runtime | 10.0.16 | inside the SDK archive | version asserted by the installer |

## Product

| Package | Version | Licence | Publisher | Build-time code |
|---|---|---|---|---|
| `Pkcs11Interop` (direct, D5) | 5.3.0 | Apache-2.0 (`LICENSE.txt`, `NOTICE.txt` in the package) | Pkcs11Interop project (Jaroslav Imrich) | none (`lib` only) |

Verified for D5: `dotnet nuget verify` accepts the author signature (CN=Jaroslav IMRICH, timestamped) and the nuget.org repository signature of the trusted signer; the nuspec names source commit `dd551d5104d0a1ed06cea8b9988b86bd281b81cb`; no `build`, `analyzers` or `tools` folder. The managed wrapper has had no release since 02/2025 (plan §3).

Apart from it, the host uses only the .NET shared frameworks (`Microsoft.NETCore.App` and, for the consent window, `Microsoft.WindowsDesktop.App`) and Windows system libraries (`kernel32`, `ucrtbase`, `wer`). Key operations go through the platform CNG and CryptoAPI providers installed on the machine.

## Test only

| Package | Version | Licence | Publisher | Build-time code |
|---|---|---|---|---|
| `xunit.v3.mtp-off` (direct) | 4.0.4 | Apache-2.0 | xUnit.net | none |
| `xunit.v3.core.mtp-off` | 4.0.4 | Apache-2.0 | xUnit.net | `buildTransitive` MSBuild files |
| `xunit.v3.assert`, `.common`, `.extensibility.core`, `.runner.common`, `.runner.inproc.console` | 4.0.4 | Apache-2.0 | xUnit.net | none |
| `xunit.analyzers` | 2.4.0 | Apache-2.0 | xUnit.net | Roslyn analyzers, install scripts in `tools` |
| `Microsoft.Bcl.AsyncInterfaces` | 6.0.0 | MIT | Microsoft | none (`lib`, `ref`, `runtimes` only) |
| `Microsoft.Win32.Registry` | 5.0.0 | MIT | Microsoft | none (`lib`, `ref`, `runtimes` only) |
| `System.Security.AccessControl` | 6.0.1 | MIT | Microsoft | `buildTransitive` MSBuild files |

SoftHSM 2.6.1 is a test-only system package, installed in Linux CI from the Ubuntu archive (BSD-2-Clause, apt signature verification; `tools/ci/install-softhsm.sh` fails on another upstream version). It is not distributed and no product file refers to it.

## Implicit SDK package

| Package | Version | Licence | Pin |
|---|---|---|---|
| `Microsoft.WindowsDesktop.App.Ref` (WPF reference assemblies and analyzers; consent window, focus spike, Windows tests) | 10.0.16 | MIT | `eng/implicit-packages.txt`; `eng/check-packages.sh` fails on anything unpinned |

## Choices and limits

- `xunit.v3.mtp-off` replaces the `xunit.v3` candidate of the plan: same project and version, without Microsoft Testing Platform, whose default chain brings a telemetry extension and Application Insights. `Microsoft.NET.Test.Sdk` and `xunit.runner.visualstudio` are not used; test projects are run with `dotnet run`.
- Integrity comes from publisher hashes over TLS and nuget.org repository signatures. It is not an independent audit and does not close D-A15.
- Signature verification is enforced on Linux and Windows (negative control `NU3034` fails on both), which answers open item O-5 for these platforms. On macOS the signatures of the two Microsoft packages above are rejected by the platform trust store, so test projects are not restored there; verification is not disabled.
- For the two packages rejected on macOS, the file list of the published `.nupkg` was inspected on 13/12/2026: no `build`, `analyzers` or `tools` folder.
