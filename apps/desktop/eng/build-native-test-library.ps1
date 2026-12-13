# SPDX-License-Identifier: GPL-3.0-or-later
# Builds tests/native/noise.c with the installed MSVC toolchain, once against the shared UCRT and once
# with a statically linked CRT. Output is not committed.
param([Parameter(Mandatory = $true)][string]$Output)
$ErrorActionPreference = 'Stop'

$source = Join-Path $PSScriptRoot '..\tests\native\noise.c' | Resolve-Path
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'No MSVC toolchain found' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
foreach ($runtime in 'md', 'mt') {
    $target = Join-Path $Output "noise_$runtime.dll"
    $object = Join-Path $Output "noise_$runtime.obj"
    cmd /c "`"$vcvars`" >nul && cl /nologo /W4 /WX /$($runtime.ToUpper()) /LD `"$source`" /Fo`"$object`" /Fe`"$target`""
    if ($LASTEXITCODE -ne 0) { throw "cl failed for $runtime" }
}
