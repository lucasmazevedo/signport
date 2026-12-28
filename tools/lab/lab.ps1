# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# D5-LAB on Windows 11 (ADR-0024): synthetic data only, no administrator rights. See README.md.
#   .\lab.ps1 check | up | accounts | desktop | extension | health | collect -Pdf FILE | diagnose | down | recover
# tools\pilot\pilot.ps1 loads these functions with "functions" and replaces the variables and the few that differ.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('check', 'up', 'accounts', 'desktop', 'extension', 'health', 'collect', 'diagnose', 'down', 'recover', 'functions')]
    [string]$Command,
    [string]$Pdf
)
$ErrorActionPreference = 'Stop'

# "up", "accounts", "health" and "down" also run on Linux, which is how CI exercises the services.
$onWindows = $env:OS -eq 'Windows_NT'
$userHome = if ($onWindows) { $env:USERPROFILE } else { $env:HOME }
$localData = if ($onWindows) { $env:LOCALAPPDATA } else { Join-Path $userHome '.local/share' }
. (Join-Path $PSScriptRoot 'lab-certs.ps1')

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$desktop = Join-Path $root 'apps\desktop'
$extension = Join-Path $root 'apps\extension'
$lab = Join-Path $userHome 'signport-lab'
$stateFile = Join-Path $lab 'state.json'
$hostExe = Join-Path $desktop 'tests\SignPort.AcceptanceHost\bin\Release\campaign\SignPort.AcceptanceHost.exe'
$register = Join-Path $desktop 'tests\SignPort.AcceptanceHost\register-acceptance-host.ps1'
$hostData = Join-Path $localData 'SignPort-SyntheticAcceptance'
$env:LAB_DIR = $lab -replace '\\', '/'
$composeFiles = @('-f', (Join-Path $PSScriptRoot 'compose.yaml'))
$hostName = 'org.signport.syntheticacceptance'
$script:labCommand = 'lab.ps1'
$recoverHint = 'Try "lab.ps1 recover".'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Compose { & docker compose @composeFiles @args; if ($LASTEXITCODE) { throw "docker compose $($args -join ' ') failed ($LASTEXITCODE)" } }
function Native { param($exe) & $exe @args; if ($LASTEXITCODE) { throw "$exe failed ($LASTEXITCODE)" } }
function Secret { param([int]$bytes = 32)
    $b = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    -join ($b | ForEach-Object { $_.ToString('x2') })
}
function Write-Utf8 { param($path, [string]$text) [System.IO.File]::WriteAllText($path, $text, $utf8) }
# Whole or not at all: a run cut off while writing leaves the version before, never half of one.
function Write-Whole { param([string]$path, [string]$text)
    $bytes = $utf8.GetBytes($text)
    $file = New-Object System.IO.FileStream("$path.new", [System.IO.FileMode]::Create)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    Set-InPlace "$path.new" $path
}
function Set-InPlace { param([string]$new, [string]$path)
    # A scanner or an indexer may hold either file for a moment. Two seconds of that is waited for; anything longer is an error.
    for ($try = 1; ; $try++) {
        try {
            if (Test-Path -LiteralPath $path) { [System.IO.File]::Replace($new, $path, [NullString]::Value) } else { [System.IO.File]::Move($new, $path) }
            return
        }
        catch {
            $cause = $_.Exception.GetBaseException()
            if ($try -ge 20 -or -not ($cause -is [System.IO.IOException] -or $cause -is [System.UnauthorizedAccessException])) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
}
function Load-State {
    $s = @{}
    if (Test-Path $stateFile) { (Get-Content $stateFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $s[$_.Name] = $_.Value } }
    $s
}
# Paths given to .NET use "/": it does not translate "\" outside Windows.
function Save-State { param($s) Write-Whole $stateFile ($s | ConvertTo-Json) }
# A clone made before .gitattributes keeps CRLF in files Git has not rewritten since, and a Linux shell cannot run
# them. Only a file whose sole difference is the line ending is checked out again, so no change is lost.
function Repair-ShellScripts {
    foreach ($name in & git -C $root ls-files '*.sh') {
        $path = Join-Path $root $name
        if ([System.IO.File]::ReadAllText($path).Contains("`r")) {
            & git -c core.safecrlf=false -C $root diff --quiet --ignore-cr-at-eol -- $name
            if ($LASTEXITCODE) { continue }   # a real change stays, and the clean-clone check reports it
            [System.IO.File]::Delete($path)
            Native git -C $root checkout -q -- $name
            Write-Output "line endings restored: $name"
        }
    }
}

function Check {
    $problems = @()
    $tools = if ($onWindows) { 'git', 'docker', 'node', 'pnpm' } else { 'git', 'docker' }
    foreach ($tool in $tools) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { $problems += "missing: $tool" }
    }
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        # Windows PowerShell turns redirected native warnings into errors under 'Stop'.
        & { $ErrorActionPreference = 'Continue'; & docker info *> $null }
        if ($LASTEXITCODE) { $problems += 'Docker Desktop is not running (Linux containers).' }
    }
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $sha = & git -C $root rev-parse HEAD
        Write-Output "SHA $sha"
        Repair-ShellScripts
        if (& git -C $root status --porcelain) { $problems += 'The clone has changes: use a clean one.' }
    }
    if ($onWindows) {
        if (-not (Test-Path (Join-Path $desktop '.dotnet\dotnet.exe'))) {
            $version = (Get-Content (Join-Path $desktop 'global.json') -Raw | ConvertFrom-Json).sdk.version
            $problems += "Project .NET SDK missing. Install it with Microsoft's dotnet-install.ps1: -Version $version -InstallDir apps\desktop\.dotnet"
        }
        if (-not (Test-Path $register)) { $problems += 'This SHA has no acceptance host (PR #135 is not in it).' }
        if (-not (Test-Path (Join-Path $root 'apps\hub\app\Http\Controllers'))) { $problems += 'Incomplete clone.' }
        if (-not (Select-String -Path (Join-Path $root 'apps\hub\config\signport.php') -Pattern 'SIGNPORT_LAB_FINALIZATION' -Quiet)) {
            $problems += 'This SHA cannot finalize a signature (the laboratory finalization binding is not in it).'
        }
        if (-not (Test-Path $stateFile)) {
            foreach ($port in 443, 8880, 8025) {
                if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { $problems += "port $port is in use" }
            }
            if (Test-Path "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$hostName") { $problems += "A registration of $hostName already exists." }
        }
    }
    if ($problems) { $problems | ForEach-Object { Write-Output "PROBLEM: $_" }; throw 'Prerequisites not met.' }
    Write-Output 'Prerequisites OK.'
}

function Up {
    Check
    if (Test-Path $stateFile) { throw "An environment already exists, complete or not. Run `"$labCommand down`" first." }
    New-Item -ItemType Directory -Force -Path $lab, "$lab/tls", "$lab/documentos", "$lab/evidencias" | Out-Null
    $db = Secret
    $appKey = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($appKey)
    Write-Utf8 "$lab/db.env" "POSTGRES_USER=signport_hub`nPOSTGRES_DB=signport_hub`nPOSTGRES_PASSWORD=$db`n"
    $hub = @(
        'APP_ENV=local', 'APP_DEBUG=false', "APP_KEY=base64:$([Convert]::ToBase64String($appKey))",
        'SIGNPORT_OPERATING_MODE=development', 'SIGNPORT_DEPLOYMENT=self_hosted', 'SIGNPORT_BROWSER_SELECTION=true',
        'SIGNPORT_LAB_FINALIZATION=true', 'SIGNPORT_ISSUER_ORIGIN=https://localhost', 'SIGNPORT_CONSOLE_ORIGIN=https://console.localhost', 'SIGNPORT_DISPLAY_NAME=SignPort D5-LAB',
        'SIGNPORT_SOURCE_CODE_URL=https://github.com/lucasmazevedo/signport', 'SIGNPORT_TRUSTED_PROXIES=127.0.0.1',
        'DB_HOST=127.0.0.1', 'DB_PORT=5432', 'DB_DATABASE=signport_hub', 'DB_USERNAME=signport_hub', "DB_PASSWORD=$db", 'DB_SSLMODE=disable',
        'SIGNPORT_AUTHZ_KEYRING_DIR=/signport/keyring', 'SIGNPORT_AUTHZ_KEYRING_PASSPHRASE_FILE=/signport/passphrase',
        'SIGNPORT_RECOVERY_STATE_DIR=/signport/recovery', 'SIGNPORT_RESPONSE_SEALING_KEYRING_DIR=/signport/sealing',
        'SIGNPORT_IDEMPOTENCY_HMAC_KEYRING_DIR=/signport/hmac', 'SIGNPORT_DOCUMENT_STORAGE_DIR=/signport/storage',
        'SIGNPORT_SIGNED_STORAGE_DIR=/signport/signed', 'SIGNPORT_ENGINE_ARTIFACT_DIR=/signport/storage',
        'ENGINE_BASE_URL=http://127.0.0.1:8080', 'SIGNPORT_REGISTRATION=closed', 'SIGNPORT_DEVELOPMENT_NOTICE=true',
        'MAIL_MAILER=smtp', 'MAIL_HOST=127.0.0.1', 'MAIL_PORT=1025', 'MAIL_FROM_ADDRESS=no-reply@signport.test', 'PHP_CLI_SERVER_WORKERS=4'
    )
    Write-Utf8 "$lab/hub.env" (($hub -join "`n") + "`n")
    Save-State @{ started = (Get-Date).ToUniversalTime().ToString('o'); sha = (& git -C $root rev-parse HEAD) }

    Native docker build -t signport-hub-base (Join-Path $root 'apps\hub\docker')
    Compose build hub
    # The one-off Engine container shares the network of "db", so "db" has to exist first.
    Compose up -d db
    # The laboratory's trust material, written by a one-off container; it also puts the Engine token in hub.env.
    Compose run --rm --no-deps -v "$($env:LAB_DIR):/lab" engine sh -c 'pip install -q --root-user-action=ignore uv==0.13.10 && uv sync --locked -q && /venv/bin/python /src/tools/lab/lab_pki.py init --state /signport/engine-state --hub-env /lab/hub.env && cp /signport/engine-state/tls/* /lab/tls/ && cp /signport/engine-state/root.cer /signport/engine-state/intermediate.cer /lab/tls/'
    Compose --profile build run --rm --no-deps web
    Compose run --rm hub sh /src/tools/lab/hub-setup.sh
    Compose up -d
    Write-Output 'Laboratory services are up. Next: lab.ps1 accounts, lab.ps1 desktop, lab.ps1 extension, lab.ps1 health.'
}

# Synthetic accounts of this laboratory only. The passwords are generated here, kept in the laboratory folder for the
# person to type at the sign-in page, and removed by "down".
function Accounts {
    $lines = @()
    foreach ($account in @(@('remetente@signport.test', 'Remetente'), @('signatario@signport.test', 'Signatario'))) {
        $password = 'lab-' + (Secret 8)
        "$password`n$password`n" | & docker compose @composeFiles exec -T hub php artisan signport:account:create $account[0] "--name=$($account[1])"
        if ($LASTEXITCODE) { throw "Could not create $($account[0])" }
        $lines += "$($account[0])  $password"
    }
    Write-Utf8 "$lab/credenciais.txt" (($lines -join "`n") + "`n")
    Write-Output "Synthetic accounts (also in $lab\credenciais.txt):"
    $lines
}

function Desktop-Host {
    $state = Load-State
    if (-not $state.started) { throw "Run `"$labCommand up`" first." }

    Write-Output "Trusting the laboratory TLS authority for your Windows user until `"$labCommand down`"."
    Write-Output 'Its private key was never stored: it can validate only the laboratory certificate for localhost.'
    Write-Output 'Windows will show one warning. Compare its name and thumbprint with these:'
    $shown = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("$lab/tls/lab-tls-root.cer")
    Write-Output "  $($shown.Subject)"
    Write-Output "  thumbprint $($shown.Thumbprint)"
    if ((Read-Host 'Type CONFIAR to continue') -cne 'CONFIAR') { throw 'Not confirmed; nothing was changed.' }
    $trusted = @(, @('Root', 'lab-tls-root.cer'))
    # The pilot on the official basis has no synthetic signer, and so no use for its authorities.
    if ($basis -ne 'official') { $trusted += @('CA', 'root.cer'), @('CA', 'intermediate.cer') }
    foreach ($item in $trusted) {
        $file = "$lab/tls/$($item[1])"
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($file)
        # Written down before it is installed, so that an interrupted run can still remove it.
        $state["trusted_$($item[1] -replace '\W', '_')"] = "$($item[0])/$($cert.Thumbprint)"
        Save-State $state
        $null = Add-LabCertificate $item[0] $file
    }
}

function Issue-Signer {
    $state = Load-State
    # The signer key is created here, not exportable, and never leaves this computer.
    $state.keyName = "$(if ($signerKey -eq 'capi') { $LabCapiPrefix } else { $LabKeyPrefix })$([guid]::NewGuid().ToString('N'))"
    Save-State $state
    Write-Utf8 "$lab/tls/signer.csr" (New-LabKeyRequest $state.keyName)
    Compose cp "$lab/tls/signer.csr" engine:/tmp/signer.csr
    Compose exec -T engine /venv/bin/python /src/tools/lab/lab_pki.py issue --state /signport/engine-state --csr /tmp/signer.csr --out /tmp/signer.cer
    Compose cp engine:/tmp/signer.cer "$lab/tls/signer.cer"
    $signer = Install-LabSigner "$lab/tls/signer.cer" $state.keyName
    $state.signer = $signer.sha256
    $state.signerThumbprint = $signer.thumbprint
    Save-State $state
}

# A failure or Ctrl+C half way leaves nothing trusted behind.
function Set-Up-Desktop {
    $before = Load-State
    if ($before.signer -or $before.keyName -or @($before.Keys | Where-Object { $_ -like 'trusted_*' }).Count) {
        throw "The desktop step already ran, or did not finish. Run `"$labCommand down`" to start over."
    }
    $done = $false
    try { Desktop-Host; Issue-Signer; Register-Host; $done = $true }
    finally {
        if (-not $done) {
            Write-Host 'The desktop step did not finish. Removing what it added...'
            Remove-Desktop
        }
    }
}

function Register-Host {
    $state = Load-State
    $dotnet = Join-Path $desktop '.dotnet\dotnet.exe'
    Push-Location $desktop
    try {
        Native $dotnet restore tests/SignPort.AcceptanceHost --locked-mode
        Native $dotnet publish tests/SignPort.AcceptanceHost -c Release --no-restore
    }
    finally { Pop-Location }
    & $register -Certificate $state.signer -Hours 12

    $lines = @(Compose exec -T hub php artisan signport:installation:show --no-ansi)
    $instance = ($lines | Where-Object { $_ -match '^instance_id ' }) -replace '^instance_id\s+', ''
    $keys = @($lines | Where-Object { $_ -match '^key \S+ active ' } | ForEach-Object { $p = $_ -split '\s+'; '--key'; "$($p[1])=$($p[3])" })
    if (-not $instance -or -not $keys) { throw 'Could not read the installation identity.' }
    Native $hostExe trust add --issuer https://localhost --instance-id $instance @keys
}

function Extension-Server {
    if (-not (Test-Path (Join-Path $hostData 'host.json'))) { throw 'Run "lab.ps1 desktop" first.' }
    Push-Location $extension
    try {
        Native pnpm install --frozen-lockfile
        Native pnpm run gen
        Write-Output 'Development server of the extension, connected to the synthetic host. Keep this window open; Ctrl+C ends it.'
        Write-Output 'In a NEW browser profile: chrome://extensions, developer mode, "Load unpacked", the folder under .output\ printed below.'
        $env:SIGNPORT_ACCEPTANCE_HOST = '1'
        & pnpm exec wxt -b chrome --mv3
    }
    finally { $env:SIGNPORT_ACCEPTANCE_HOST = $null; Pop-Location }
}

# An answer is not a usable page: a script or style from another origin is blocked by the page's own security policy.
function Test-LoginAssets {
    $ca = '/signport/engine-state/tls/lab-tls-root.pem'
    $html = (Compose exec -T hub curl -sf --cacert $ca https://localhost/entrar) -join "`n"
    $urls = @([regex]::Matches($html, '<(?:script|link)\b[^>]*?\s(?:src|href)="([^"]+)"') |
        ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notlike 'data:*' })
    if (-not $urls.Count) { throw '/entrar names no script or style' }
    foreach ($url in $urls) {
        if ($url -cnotmatch '^(https://localhost/|/(?!/))') { throw "/entrar loads $url, which its security policy blocks" }
        if ($url.StartsWith('/')) { $url = "https://localhost$url" }
        Compose exec -T hub curl -sf -o /dev/null --cacert $ca $url
    }
    Write-Output "/entrar loads $($urls.Count) files from https://localhost"
}

function Find-Browser {
    $found = if ($onWindows) {
        foreach ($base in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) {
            if ($base) { "$base\Google\Chrome\Application\chrome.exe"; "$base\Microsoft\Edge\Application\msedge.exe" }
        }
    }
    else { (Get-Command google-chrome, chromium -ErrorAction SilentlyContinue).Source }
    @($found | Where-Object { $_ -and (Test-Path -LiteralPath $_) })[0]
}

# Runs the page in a headless browser with a throwaway profile and looks for the password field, which only the script
# draws. Certificate errors are ignored here because trust is what curl checks above and what "desktop" installs.
function Test-LoginRender {
    $browser = Find-Browser
    if (-not $browser) { Write-Output 'SKIPPED render check (no Chrome or Edge found): open https://localhost/entrar and see the form'; return }
    $work = Join-Path ([System.IO.Path]::GetTempPath()) "signport-lab-render-$PID"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $arguments = '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
            '--ignore-certificate-errors', "--user-data-dir=`"$work/profile`"", '--virtual-time-budget=15000',
            '--dump-dom', 'https://localhost/entrar'
        $run = Start-Process -FilePath $browser -ArgumentList $arguments -PassThru `
            -RedirectStandardOutput "$work/dom.html" -RedirectStandardError "$work/browser.log"
        if (-not $run.WaitForExit(60000)) { $run.Kill(); throw 'the browser did not finish within 60 s' }
        if ([string](Get-Content -LiteralPath "$work/dom.html" -Raw) -notmatch 'type="password"') {
            throw 'the browser drew no sign-in form at https://localhost/entrar (blank page)'
        }
        Write-Output "the sign-in form is drawn by $(Split-Path -Leaf $browser)"
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function Health {
    $failed = @()
    Compose ps
    try { Compose exec -T hub php artisan signport:readiness } catch { $failed += 'hub readiness' }
    try { Compose exec -T hub curl -sf -o /dev/null --retry 60 --retry-delay 2 --retry-all-errors http://127.0.0.1:8080/health/ready } catch { $failed += 'engine' }
    try { Compose exec -T hub curl -sf -o /dev/null --retry 15 --retry-delay 2 --retry-all-errors --cacert /signport/engine-state/tls/lab-tls-root.pem https://localhost/entrar; Write-Output 'https://localhost answers' }
    catch { $failed += 'https://localhost' }
    try { Test-LoginAssets } catch { $failed += "sign-in page: $_" }
    try { Test-LoginRender } catch { $failed += "sign-in page: $_" }
    if ($failed) { throw "Unhealthy: $($failed -join '; ')" }
    Write-Output 'All components answer.'
}

function Collect {
    if (-not $Pdf -or -not (Test-Path -LiteralPath $Pdf)) { throw 'Give the downloaded file: lab.ps1 collect -Pdf <file>' }
    $state = Load-State
    $out = Join-Path "$lab/evidencias" (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $out | Out-Null

    Compose cp (Resolve-Path -LiteralPath $Pdf).Path engine:/tmp/baixado.pdf
    # On standard input: a command line is read by any other program.
    $OutputEncoding = [System.Text.Encoding]::ASCII
    $report = $state.signer | & docker compose @composeFiles exec -T engine /venv/bin/python /src/tools/lab/lab_pki.py verify --state /signport/engine-state --storage /signport/storage --pdf /tmp/baixado.pdf
    $valid = $LASTEXITCODE -eq 0
    Write-Utf8 "$out\revalidacao.json" (($report -join "`n") + "`n")

    $sql = "SELECT 'attempt', status, count(*) FROM signing_attempts GROUP BY 2 UNION ALL SELECT 'selection', a.status, count(*) FROM selection_receipts r JOIN selection_authorizations a ON a.jti = r.jti GROUP BY 2 UNION ALL SELECT 'validation', coalesce(decision, execution_status), count(*) FROM validation_reports GROUP BY 2"
    Compose exec -T db psql -U signport_hub -d signport_hub -At -F ' ' -c $sql | Set-Content -Encoding utf8 "$out\estados.txt"
    if (Test-Path (Join-Path $hostData 'host.log')) { Copy-Item (Join-Path $hostData 'host.log') "$out\host.log" }
    @(
        "sha $($state.sha)", "windows $([Environment]::OSVersion.Version)", "docker $(& docker version --format '{{.Server.Version}}')",
        "signer_sha256 $(if ($state.basis -eq 'official') { 'withheld' } else { $state.signer })", "pdf_sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $Pdf).Hash.ToLowerInvariant())",
        "collected $((Get-Date).ToUniversalTime().ToString('o'))", ''
    ) + (Compose images) | Set-Content -Encoding utf8 "$out\ambiente.txt"
    Copy-Item (Join-Path $PSScriptRoot 'etapas.md') "$out\etapas.md"
    Write-Output "Revalidation by the Engine: $(if ($valid) { if ($state.basis -eq 'official') { 'VALID (official basis)' } else { 'VALID (laboratory PKI)' } } else { 'NOT VALID' })"
    Write-Output "Evidence: $out  (fill etapas.md; check the files before sharing them)"
    if (-not $valid) { throw 'The downloaded PDF did not validate.' }
}

# Unregisters the host and removes certificates, key and trust. Each step runs even when an earlier one fails.
function Remove-Desktop {
    $state = Load-State
    $left = @()
    if ($onWindows) {
        if (Test-Path $register) { try { $null = & $register -Unregister } catch { $left += "host registration: $($_.Exception.Message)" } }
        # An entry is forgotten only after its removal worked, so that "down" can be repeated.
        if ($state.signerThumbprint) {
            try { Remove-LabCertificate "My/$($state.signerThumbprint)"; $state.Remove('signerThumbprint'); $state.Remove('signer') }
            catch { $left += 'signer certificate' }
        }
        if ($state.keyName) {
            try {
                # A run cut off between installing the signer and writing it down leaves the certificate behind.
                foreach ($cert in @(Find-LabLeftovers | Where-Object { $_.Entry -like 'My/*' -and $_.KeyName -eq $state.keyName })) { Remove-LabCertificate $cert.Entry }
                Remove-LabKey $state.keyName; $state.Remove('keyName')
            }
            catch { $left += "signer key $($state.keyName)" }
        }
        foreach ($entry in @($state.Keys | Where-Object { $_ -like 'trusted_*' })) {
            try { Remove-LabCertificate $state[$entry]; $state.Remove($entry) } catch { $left += "certificate $($state[$entry])" }
        }
    }
    if (Test-Path $stateFile) { Save-State $state }
    $left | ForEach-Object { Write-Host "LEFT: $_" }
    $script:leftover = $left
}

function Down {
    Remove-Desktop
    $left = @($script:leftover)
    # Compose reads both files even to remove: a run cut off before they were written must still be removable.
    New-Item -ItemType Directory -Force -Path $lab | Out-Null
    foreach ($file in 'hub.env', 'db.env') { if (-not (Test-Path -LiteralPath "$lab/$file")) { Write-Utf8 "$lab/$file" '' } }
    try { Compose --profile build down -v --remove-orphans } catch { $left += 'containers and volumes' }
    if ($left) { $left | ForEach-Object { Write-Output "LEFT: $_" }; throw "Cleanup incomplete; state.json is kept. $recoverHint" }
    foreach ($item in 'state.json', 'state.json.new', 'hub.env', 'db.env', 'credenciais.txt', 'tls') {
        $path = Join-Path $lab $item
        # A container writes the TLS files as root, so on Linux they look read-only here and Remove-Item refuses
        # them. Deleting through .NET needs only the folder, which is ours.
        if (Test-Path -LiteralPath $path -PathType Container) { [System.IO.Directory]::Delete($path, $true) }
        elseif (Test-Path -LiteralPath $path) { [System.IO.File]::Delete($path) }
    }
    Write-Output "Laboratory removed. Documents and evidence stay in $lab. Remove the unpacked extension from the browser by hand."
}

# For a run cut off with its state lost: finds by the marker what a laboratory may have left, shows it and asks.
function Recover {
    if (-not $onWindows) { throw 'recover is for Windows.' }
    $found = @(Find-LabLeftovers)
    if (-not $found) { Write-Output 'No certificate with OU=SIGNPORT-SYNTHETIC in Root, CA or My.' }
    else {
        $found | ForEach-Object { Write-Output "$($_.Entry)  $($_.Subject)" }
        Write-Output 'Other synthetic test certificates of yours carry the same marker: each one is asked about.'
        foreach ($item in $found) {
            if ((Read-Host "$($item.Entry)  $($item.Subject)  - type REMOVER to remove it, or Enter to keep it") -cne 'REMOVER') { continue }
            Remove-LabCertificate $item.Entry
            if ($item.KeyName) { Remove-LabKey $item.KeyName }
        }
    }
    Down
}

# Nothing secret: states, ports and the last lines of each service without the Engine's.
function Diagnose {
    foreach ($port in 443, 8880, 8025) {
        if ($onWindows) { $used = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue; Write-Output "port $port $(if ($used) { 'listening' } else { 'free' })" }
    }
    if ($onWindows) { @(Find-LabLeftovers) | ForEach-Object { Write-Output "laboratory certificate $($_.Entry)" } }
    if (Test-Path (Join-Path $hostData 'host.log')) { Get-Content (Join-Path $hostData 'host.log') -Tail 30 }
    # Last: these need the laboratory files, which may not exist after a cut-off start.
    try { Compose ps --all; Compose logs --tail 30 --no-color hub worker proxy db } catch { Write-Output "Docker: $($_.Exception.Message)" }
}

switch ($Command) {
    'check' { Check }
    'up' { Up }
    'accounts' { Accounts }
    'desktop' { Set-Up-Desktop }
    'extension' { Extension-Server }
    'health' { Health }
    'collect' { Collect }
    'diagnose' { Diagnose }
    'down' { Down }
    'recover' { Recover }
    'functions' { }
}
