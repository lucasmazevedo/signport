# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# CI test, on a disposable Windows runner, of what a pilot killed at a known moment leaves, and that the ordinary commands
# recover it. Each run is another PowerShell that stops at the moment asked and is killed there, as by a closed window or a
# power switch; the real host is killed at moments spread over its work. Certificates are made here. Nothing is signed, and
# nothing is installed into Root. Not covered: a kill between the consent window and the signature, which needs a person.
param([string]$Point, [string]$Kind = 'cng', [string]$Folder, [int]$Number)
if ($env:CI -ne 'true' -or $env:OS -ne 'Windows_NT') { throw 'For a disposable Windows CI runner only.' }
. (Join-Path $PSScriptRoot 'pilot.ps1') functions
if (-not $Folder) { $Folder = Join-Path $env:RUNNER_TEMP "pilot-interrupted-test-$PID" }

# Its own folder; the real host keeps its own, which "authorize" uses. The services stay out: what is killed is around them.
$lab = $Folder
$stateFile = Join-Path $lab 'state.json'
$register = Join-Path $lab 'none.ps1'
$inventory = Join-Path $lab 'inventario.txt'
$marker = Join-Path $lab '.signport-pilot'
$realData = $hostData; $realBuilds = $hostBuilds
$hostData = Join-Path $lab 'host-data'
$binding = Join-Path $hostData 'binding'
$hostBuilds = @(Join-Path $lab 'build')
$signerKey = $Kind
$script:Basis = 'synthetic'
function docker { $global:LASTEXITCODE = 0 }
# Stands for the Engine only where it issues the certificate of the key that was just made.
function Compose {
    if ("$args" -notmatch 'lab_pki\.py issue') { return }
    $name = (Load-State).keyName
    $key = if ($Kind -eq 'capi') { Open-LabCapiKey $name 'UseExistingKey' } else { New-Object System.Security.Cryptography.RSACng([System.Security.Cryptography.CngKey]::Open($name)) }
    $sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256; $pkcs1 = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    $request = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Pilot test authority, OU=SIGNPORT-SYNTHETIC', [System.Security.Cryptography.RSA]::Create(2048), $sha256, $pkcs1)
    $request.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($true, $false, 0, $true)))
    $authority = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1), [DateTimeOffset]::UtcNow.AddDays(1))
    $leaf = (New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=Signer, OU=SIGNPORT-SYNTHETIC', $key, $sha256, $pkcs1)).Create(
        $authority, [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1), [guid]::NewGuid().ToByteArray())
    [System.IO.File]::WriteAllBytes("$lab/tls/signer.cer", $leaf.RawData)
}

# ---- the run that is killed
if ($Point) {
    function Reached { param([string]$moment)
        if ($moment -ne $Point) { return }
        [System.IO.File]::WriteAllText("$Folder\reached", $moment)
        Start-Sleep -Seconds 300
        [Environment]::Exit(9)      # nobody killed it
    }
    ${function:Real-Request} = ${function:New-LabKeyRequest}
    function New-LabKeyRequest { param([string]$KeyName) Reached 'signer-recorded'; Real-Request $KeyName; Reached 'signer-key' }
    ${function:Real-Install} = ${function:Install-LabSigner}
    function Install-LabSigner { param([string]$Path, [string]$KeyName) Real-Install $Path $KeyName; Reached 'signer-installed' }
    ${function:Real-Place} = ${function:Set-InPlace}
    function Set-InPlace { param([string]$new, [string]$path)
        if (Test-Path "$lab/tls/signer.cer") { Reached 'signer-saving' }
        if ($path -eq $inventory) { Reached 'inventory' }
        Real-Place $new $path
    }
    ${function:Real-RemoveCertificate} = ${function:Remove-LabCertificate}
    function Remove-LabCertificate { param([string]$Entry) Real-RemoveCertificate $Entry; Reached 'stop-certificate' }
    ${function:Real-RemoveKey} = ${function:Remove-LabKey}
    function Remove-LabKey { param([string]$KeyName) Real-RemoveKey $KeyName; Reached 'stop-key' }
    ${function:Real-Down} = ${function:Down}
    function Down { Real-Down; Reached 'stop-record' }
    ${function:Real-RemoveFolder} = ${function:Remove-Folder}
    function Remove-Folder { param([string]$path) Real-RemoveFolder $path; if ($path -eq $hostBuilds[0]) { Reached 'stop-build' } }
    ${function:Real-Host} = ${function:Invoke-HostOn}
    function Invoke-HostOn { param($Certificate, [string]$Command, [string[]]$More = @()) Real-Host $Certificate $Command $More; Reached 'authorize-made' }
    ${function:Real-Clear} = ${function:Clear-File}
    function Clear-File { param([string]$path)
        if ($path -eq $authorization[1]) { Reached 'conclude-between' }
        Real-Clear $path
        Reached 'conclude-cleared'
    }
    function Publish-Host { }
    switch -Wildcard ($Point) {
        'signer-*' { Issue-LabSigner; Reached 'signer-saved' }
        'inventory' { Save-Inventory }
        'stop-*' { Stop-Pilot }
        'authorize-*' { function Read-Host { 'AUTORIZAR' }; $script:Certificate = $Number; $script:ValidHours = 24; Authorize }
        'conclude-*' { function Read-Host { 'CONCLUIR' }; Conclude }
    }
    throw "The moment never came: $Point"
}

# ---- the test
function Assert { param([bool]$condition, [string]$what) if (-not $condition) { throw "FAILED: $what" } Write-Output "ok: $what" }
function Refusal { param([scriptblock]$of) try { $null = & $of; '' } catch { "$_" } }
$shell = (Get-Process -Id $PID).Path
function Cut { param([string]$moment, [int]$of = 0)
    [System.IO.File]::Delete("$Folder\reached")
    $child = Start-Process -FilePath $shell -PassThru -NoNewWindow -RedirectStandardOutput "$Folder.out" -RedirectStandardError "$Folder.err" -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Point', $moment, '-Kind', $Kind, '-Folder', "`"$Folder`"", '-Number', $of)
    $null = $child.Handle
    for ($i = 0; $i -lt 1200 -and -not (Test-Path "$Folder\reached"); $i++) {
        if ($child.HasExited) { Get-Content "$Folder.out", "$Folder.err" -Tail 20 | Out-Host; throw "FAILED: the run ended before $moment" }
        Start-Sleep -Milliseconds 100
    }
    Stop-Process -Id $child.Id -Force
    $child.WaitForExit()
    if (-not (Test-Path "$Folder\reached")) { throw "FAILED: $moment never came" }
    [System.IO.File]::Delete("$Folder\reached")
}
function Session {
    New-Item -ItemType Directory -Force -Path "$lab/tls", $hostBuilds[0] | Out-Null
    Write-Utf8 $marker "pilot`n"
    Save-State @{ started = 'x' }
    Save-Inventory
}
function Present { param([string]$keyName) @(Find-LabLeftovers | Where-Object { $_.Entry -like 'My/*' -and $_.KeyName -eq $keyName }).Count }
# What every recovery has to end in, and once more, since it may be repeated.
function Assert-Recovered { param([string]$keyName, [string]$what)
    $said = @(try { Stop-Pilot } catch { "$_" }) -join "`n"
    if ($said -match 'LEFT:') { Write-Output $said }
    Assert ($said -match 'VERIFIED: every certificate that was in Windows' -and (& $there)) "$what, the certificate of the person stays"
    Assert (-not (Present $keyName) -and -not (Test-LabKey $keyName)) "$what, nothing synthetic stays"
    $files = @(Get-ChildItem -LiteralPath $lab -Force | Where-Object { $_.FullName -ne $marker } | ForEach-Object { $_.Name })
    Assert (-not $files) "$what, no file of the session stays ($files)"
    $null = @(Stop-Pilot)
}

New-Item -ItemType Directory -Force -Path $Folder | Out-Null
# A validity of its own: "authorize" refuses two certificates that look the same, and the runner may hold another one of a year.
$personal = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject 'CN=Pessoa de Teste' -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddDays(130)
$there = { (Test-Path "Cert:\CurrentUser\My\$($personal.Thumbprint)") -and (Get-Item "Cert:\CurrentUser\My\$($personal.Thumbprint)").HasPrivateKey }
try {
    # While the synthetic signer is installed: key there, certificate there, both written down.
    $moments = [ordered]@{
        'signer-recorded' = $false, $false, $false; 'signer-key' = $true, $false, $false; 'signer-installed' = $true, $true, $false
        'signer-saving' = $true, $true, $false; 'signer-saved' = $true, $true, $true
    }
    foreach ($Kind in 'cng', 'capi') {
        foreach ($moment in $moments.Keys) {
            Session
            Cut $moment
            $state = Load-State
            $made, $installed, $written = $moments[$moment]
            Assert ($state.keyName -and (Test-LabKey $state.keyName) -eq $made -and [bool](Present $state.keyName) -eq $installed -and
                [bool]$state.signerThumbprint -eq $written) "$Kind killed at ${moment}: that is what is there"
            if ($moment -eq 'signer-saving') { Assert (Test-Path "$stateFile.new") 'with the new record written and not yet in its place' }
            Assert-Recovered $state.keyName "$Kind killed at $moment"
        }
        # And while the cleanup runs, between any two of its steps.
        foreach ($moment in 'stop-certificate', 'stop-key', 'stop-record', 'stop-build') {
            Session
            Cut 'signer-saved'
            $keyName = (Load-State).keyName
            Cut $moment
            Assert ((Test-Path $inventory) -and [bool](Present $keyName) -eq $false -and (Test-LabKey $keyName) -eq ($moment -eq 'stop-certificate')) "$Kind killed at ${moment}: that is what is there"
            Assert-Recovered $keyName "$Kind killed at $moment"
        }
    }
    $Kind = 'cng'
    New-Item -ItemType Directory -Force -Path $lab | Out-Null
    Write-Utf8 $marker "pilot`n"
    Cut 'inventory'
    Assert (-not (Test-Path $inventory) -and (Test-Path "$inventory.new")) 'killed while the inventory is written, there is none'
    $said = @(Stop-Pilot) -join "`n"
    Assert ($said -match 'NOT CHECKED: the certificates that were there before' -and -not (Test-Path "$inventory.new")) 'and the cleanup says so, and leaves no half of one'

    # The authorization, with the real host.
    $hostData = $realData
    Publish-Host
    $gone = { -not @(Get-ChildItem -LiteralPath $realData -Filter 'authorization*') }
    $all = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey } | ForEach-Object { $_.Thumbprint })
    function Read-Host { 'CONCLUIR' }
    Cut 'authorize-made' (1 + [array]::IndexOf($all, $personal.Thumbprint))
    Assert (Test-Path $authorization[0]) 'killed before the two public lines are shown, the private half is there'
    Assert ((Refusal { Authorize }) -match 'already an authorization') 'and is not taken for a new one'
    Assert ("$(Conclude)" -match 'VERIFIED' -and (& $gone)) 'and "conclude" removes it'

    foreach ($moment in 'conclude-cleared', 'conclude-between') {
        $null = Invoke-HostOn $personal 'authorize' @('24')
        [System.IO.File]::WriteAllBytes($authorization[1], [byte[]]@())
        Cut $moment
        if ($moment -eq 'conclude-cleared') {
            $bytes = [System.IO.File]::ReadAllBytes($authorization[0])
            Assert ($bytes.Length -and -not @($bytes | Where-Object { $_ })) 'killed between erasing and deleting, the secret is already zeros'
        }
        else { Assert (-not (Test-Path $authorization[0]) -and (Test-Path $authorization[1])) 'killed between the two files, the secret went first and the mark of use stays' }
        Assert ("$(Conclude)" -match 'VERIFIED' -and (& $gone)) 'and "conclude" ends it'
    }

    # The host itself, killed at moments spread over the time it takes.
    Write-Utf8 "$Folder\asked.txt" ([Convert]::ToBase64String($personal.RawData))
    function Start-Making { $one = Start-Process -FilePath $hostExe -ArgumentList 'authorize', '24' -PassThru -NoNewWindow -RedirectStandardInput "$Folder\asked.txt" -RedirectStandardOutput "$Folder\said.txt" -RedirectStandardError "$Folder\err.txt"; $null = $one.Handle; $one }
    foreach ($time in 1, 2) {
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        (Start-Making).WaitForExit()
        $takes = $clock.ElapsedMilliseconds
        $whole = (Get-Item -LiteralPath $authorization[0]).Length
        Remove-Authorization
    }
    $killed = 0; $partial = 0; $made = 0
    for ($i = 0; $i -le 24; $i++) {
        $one = Start-Making
        Start-Sleep -Milliseconds ([int]($takes * $i / 20))
        if (-not $one.HasExited) { try { $one.Kill(); $killed++ } catch { } }
        $one.WaitForExit()
        $lines = @(Get-Content -LiteralPath "$Folder\said.txt" | Where-Object { $_ -match '^Authorized' }).Count
        $size = if (Test-Path $authorization[0]) { (Get-Item -LiteralPath $authorization[0]).Length } else { -1 }
        if ($lines -and $size -ne $whole) { throw "FAILED: the public half was given without the private one ($size of $whole bytes)" }
        if ($size -eq $whole) { $made++ } elseif ($size -ge 0) { $partial++ }
        if ($size -ge 0 -and (Refusal { Authorize }) -notmatch 'already an authorization') { throw 'FAILED: what a killed host left was taken for nothing' }
        $null = Conclude
        if (-not (& $gone)) { throw 'FAILED: "conclude" did not clean what a killed host left' }
    }
    Assert ($killed -gt 5) "the host was killed $killed times in 25: $made left the private half whole, $partial left part of it, and every one was recovered"
    # The write itself is too short to be hit on purpose, so what it would leave is made here.
    $null = Invoke-HostOn $personal 'authorize' @('24')
    $secret = [System.IO.File]::ReadAllBytes($authorization[0])
    Remove-Authorization
    foreach ($size in 0, [int][Math]::Floor($secret.Length / 2)) {
        $part = New-Object byte[] $size
        [Array]::Copy($secret, $part, $size)
        [System.IO.File]::WriteAllBytes($authorization[0], $part)
        Assert ((Refusal { Authorize }) -match 'already an authorization') "a private half cut at $size bytes is not taken for nothing"
        Assert ("$(Conclude)" -match 'VERIFIED' -and (& $gone)) 'and "conclude" removes it'
    }
    (Start-Making).WaitForExit()
    Assert ((Get-Item -LiteralPath $authorization[0]).Length -eq $whole) 'and after them it makes one again'
    Assert (& $there) 'the certificate of the person is there at the end'
}
finally {
    Remove-Authorization
    foreach ($found in @(Find-LabLeftovers | Where-Object { $_.Entry -like 'My/*' })) { Remove-LabCertificate $found.Entry; Remove-LabKey $found.KeyName }
    Remove-Item "Cert:\CurrentUser\My\$($personal.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue
    $realBuilds | ForEach-Object { Remove-Folder $_ }
}
if (@($authorization + $realBuilds | Where-Object { Test-Path -LiteralPath $_ })) { throw 'FAILED: something of this test stays' }
exit 0
