<#
Assemble the windows-evidence artifact consumed by .github/workflows/release.yml.
This script does not sign anything: signing must already have happened on the
WDK/WHCP/EV machine. It verifies the signatures, copies the MSI/driver/SBOM/
Sigstore/provenance files into the main evidence tree, and fails on any check.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BaseEvidence,
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$DriverDirectory,
    [Parameter(Mandatory = $true)][string]$WindowsProvenance,
    [Parameter(Mandatory = $true)][string]$SbomDirectory,
    [Parameter(Mandatory = $true)][string]$SignatureDirectory
)

$ErrorActionPreference = 'Stop'

function Require-File([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "missing required file: $Path"
    }
}

function Ensure-Dir([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path | Out-Null
    }
}

$metaPath = Join-Path $BaseEvidence 'meta.json'
Require-File $metaPath
$meta = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
$version = [string]$meta.tag
if ([string]::IsNullOrWhiteSpace($version)) {
    throw 'meta.json has no tag'
}

$dist = Join-Path $BaseEvidence 'dist'
$driverOut = Join-Path $BaseEvidence 'driver'
$sigOut = Join-Path $BaseEvidence 'sig'
$sbomOut = Join-Path $BaseEvidence 'sbom'
$msiOut = Join-Path $BaseEvidence 'msi'
Ensure-Dir $dist
Ensure-Dir (Join-Path $driverOut 'sign')
Ensure-Dir (Join-Path $sigOut 'attest')
Ensure-Dir $sbomOut
Ensure-Dir $msiOut

$sys = Join-Path $DriverDirectory 'cgcallout.sys'
$cat = Join-Path $DriverDirectory 'cgcallout.cat'
$inf = Join-Path $DriverDirectory 'cgcallout.inf'
foreach ($f in @($Msi, $sys, $cat, $inf, $WindowsProvenance)) { Require-File $f }

$msiName = 'CrossGuard-' + $version + '.msi'
Copy-Item -LiteralPath $Msi -Destination (Join-Path $dist $msiName) -Force
Copy-Item -LiteralPath $sys -Destination (Join-Path $dist 'cgcallout.sys') -Force
Copy-Item -LiteralPath $cat -Destination (Join-Path $dist 'cgcallout.cat') -Force
Copy-Item -LiteralPath $inf -Destination (Join-Path $dist 'cgcallout.inf') -Force
Copy-Item -LiteralPath $WindowsProvenance -Destination (Join-Path $BaseEvidence 'provenance-windows.intoto.jsonl') -Force

$windowsArtifacts = @($msiName, 'cgcallout.sys', 'cgcallout.cat', 'cgcallout.inf')
foreach ($name in $windowsArtifacts) {
    $sbom = Join-Path $SbomDirectory ($name + '.spdx.json')
    $bundle = Join-Path $SignatureDirectory ($name + '.sigstore.json')
    $attest = Join-Path $SignatureDirectory ('attest/' + $name + '.sigstore.json')
    Require-File $sbom
    Require-File $bundle
    Require-File $attest
    Copy-Item -LiteralPath $sbom -Destination (Join-Path $sbomOut ($name + '.spdx.json')) -Force
    Copy-Item -LiteralPath $bundle -Destination (Join-Path $sigOut ($name + '.sigstore.json')) -Force
    Copy-Item -LiteralPath $attest -Destination (Join-Path $sigOut ('attest/' + $name + '.sigstore.json')) -Force
}

Write-Host '== MSI Authenticode =='
& signtool.exe verify /pa /v $Msi 2>&1 | Tee-Object -FilePath (Join-Path $msiOut 'signtool.txt')
if ($LASTEXITCODE -ne 0) { throw 'MSI signature verification failed' }

Write-Host '== driver kernel-mode signature =='
& signtool.exe verify /kp /v /c $cat $sys 2>&1 | Tee-Object -FilePath (Join-Path $driverOut 'sign/signtool.txt')
if ($LASTEXITCODE -ne 0) { throw 'driver signature verification failed' }

Write-Host '== InfVerif =='
& InfVerif.exe /w $inf 2>&1 | Tee-Object -FilePath (Join-Path $driverOut 'infverif.txt')
if ($LASTEXITCODE -ne 0) { throw 'InfVerif failed' }

$hashLines = foreach ($name in $windowsArtifacts) {
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dist $name)
    $hash.Hash.ToLower() + '  dist/' + $name
}
Set-Content -LiteralPath (Join-Path $driverOut 'build.log') -Value ($hashLines -join [Environment]::NewLine)

# The main build wrote SHA256SUMS for the runtime binaries. Add the Windows
# chain to the same manifest so release-check can bind every artifact.
$sumPath = Join-Path $dist 'SHA256SUMS'
$kept = @()
if (Test-Path -LiteralPath $sumPath) {
    $kept = Get-Content -LiteralPath $sumPath | Where-Object {
        $_ -notmatch '  dist/(CrossGuard-.*\.msi|cgcallout\.(sys|cat|inf))$'
    }
}
Set-Content -LiteralPath $sumPath -Value ((@($kept) + $hashLines) -join [Environment]::NewLine)

$changelog = Join-Path $BaseEvidence 'changelog/CHANGELOG.md'
if (-not (Test-Path -LiteralPath $changelog)) {
    throw 'changelog/CHANGELOG.md is missing from the base evidence'
}

Write-Host 'windows-evidence assembled under' $BaseEvidence
