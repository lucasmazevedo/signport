<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# P3-D5: physical audit of the trust directory on Windows 11

Status: procedure only; **not yet run**. It covers the physical evidence of items 1 and 2 of the [D5 readiness matrix](P3-D5-readiness-matrix.md) and one Windows build that CI does not run. It uses synthetic data only: no Hub, no certificate, no token. Signing stays closed.

## Rules
- Use a **dedicated test account** on a physical Windows 11 machine. `trust recover --confirm` deletes the trust store of the account that runs it.
- PowerShell, **not elevated**, unless a step says otherwise. Every step needs a person at the machine; "human" below marks those that also need a judgement, a settings screen or elevation.
- Record for each step: date, commit SHA, Windows edition and build, pass or fail, and the output with the account name and SID replaced. Do not record file contents.

## 0. Setup
Build the native host at the commit under test (`apps/desktop/README.md`), then:

```powershell
$exe  = (Resolve-Path .\apps\desktop\src\SignPort.NativeHost\bin\Release\net10.0-windows\SignPort.NativeHost.exe).Path
$dir  = Join-Path $env:LOCALAPPDATA 'SignPort'
$me   = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Check { & $exe trust list; "exit=$LASTEXITCODE" }
function Audit {
  foreach ($p in $dir, "$dir\trust.json", "$dir\trust.anchor", "$dir\trust.lock") {
    $a = Get-Acl -LiteralPath $p
    [pscustomobject]@{
      Item      = Split-Path $p -Leaf
      OwnerIsMe = $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $me
      Entries   = @($a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])).Count
      OnlyMe    = -not ($a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -ne $me })
      Protected = $a.AreAccessRulesProtected
      Reparse   = [bool]((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
    }
  }
}
```

## 1. Creation and access list
```powershell
& $exe trust recover --confirm   # an empty synthetic store
Audit | Format-Table
Check                            # exit=0
```
Expected: four rows with `OwnerIsMe`, `OnlyMe` true, `Entries` 1, `Reparse` false; `Protected` true for the directory and files.

## 2. Roaming, redirection and sync (human)
```powershell
$env:LOCALAPPDATA
(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders').'Local AppData'
Get-CimInstance Win32_UserProfile | Where-Object SID -eq $me | Select-Object RoamingConfigured, RoamingPath
$env:OneDrive
$p = $dir; while ($p) { "{0}  {1}" -f (Get-Item -LiteralPath $p -Force).Attributes, $p; $p = Split-Path $p -Parent }
```
Expected: the path is `%USERPROFILE%\AppData\Local`, on a local NTFS volume, not under `%OneDrive%`, with no `ReparsePoint` in the chain. In Settings and in any backup or sync client installed, confirm that none includes `AppData\Local\SignPort`. On a domain or managed machine, record the roaming profile and folder redirection policies (`gpresult /scope user /r`). A roaming profile or a redirected or synchronized folder is a **fail** to report; the host does not detect all of them.

**Known limitation (maintainer decision pending).** The host refuses any reparse point above the directory. A profile reached through one (FSLogix or VDI profile containers that redirect with a reparse point, a profile relocated by junction) is locked out: nothing is read or enrolled, and `trust recover --confirm` refuses it too. Record such a machine as affected and stop; do not remove the link, which the user or the organization depends on.

## 3. Refusals
After each refusal, `Check` must print "Inconsistency, possible tampering" and `exit=1`; after each undo, `exit=0`.

```powershell
# 3.1 another principal may read (repeat for trust.json, trust.anchor, trust.lock)
icacls $dir /grant '*S-1-1-0:(R)'; Check
icacls $dir /remove:g '*S-1-1-0'; Check

# 3.2 junction in place of the directory
Rename-Item $dir "SignPort.real"
cmd /c mklink /J "$dir" "$env:LOCALAPPDATA\SignPort.real"; Check
cmd /c rmdir "$dir"; Rename-Item "$env:LOCALAPPDATA\SignPort.real" 'SignPort'; Check

# 3.3 symbolic link in place of a file (needs Developer Mode or elevation: human)
Move-Item "$dir\trust.json" "$env:TEMP\trust.json.real"
New-Item -ItemType SymbolicLink -Path "$dir\trust.json" -Target "$env:TEMP\trust.json.real"; Check
Remove-Item "$dir\trust.json"; Move-Item "$env:TEMP\trust.json.real" "$dir\trust.json"; Check
```

3.4 Other owner (**elevated**, human): `icacls $dir /setowner '*S-1-5-32-544'`, then `Check` from the normal window; restore with `icacls $dir /setowner "*$me"`.

3.5 Existing installation without the access list: `icacls $dir /reset /T`, then `Check` (refused, nothing changed), then `& $exe trust recover --confirm` and `Audit` (as in step 1).

3.6 Elevated command (**elevated**, human): from an elevated window of the same account run `& $exe trust recover --confirm`, then `Audit` from the normal window: the owner is still the account.

## 4. Browser-launched host (human)
Register the development host (`apps/desktop/dev/register-dev-host.ps1`) with the development extension. With the store of step 1, ask the trust status of any HTTPS origin from the extension: not trusted. Apply the grant of 3.1 and ask again **without restarting the browser**: the request fails with an internal error, never "not trusted". Undo, ask again, then unregister.

## 5. Hub web build on Windows (no CI job runs it)
The `hub-web` job runs on Linux only. From a clean Windows checkout, with Node.js 22.19.0 and pnpm 12.4.2:

```powershell
cd apps\hub
pnpm install --frozen-lockfile
pnpm run deps:check
pnpm run build
pnpm run check:artifacts
```
Record the exit code of each command. All four are expected to succeed; report any failure as it is.

## Not covered
Software running as the same user, administrators, restoration of the whole directory and machine snapshots are outside the guarantee (ADR-0019, decision M4). This audit does not replace the installer review, code signing or the hardware gates.
