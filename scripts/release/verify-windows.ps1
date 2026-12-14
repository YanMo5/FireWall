#requires -Version 5.1
<#
Verifies the Windows half of a G4 release on the machine that will install it.
This is intentionally a verifier, not a signer: signing must happen on a WDK /
HSM machine with the Microsoft WHCP and EV identities. Running this against
unsigned artefacts must fail.
#>
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$DriverDir
)

$ErrorActionPreference = 'Stop'

function Require-File([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "missing required file: $Path"
    }
}

$sys = Join-Path $DriverDir 'cgcallout.sys'
$cat = Join-Path $DriverDir 'cgcallout.cat'
$inf = Join-Path $DriverDir 'cgcallout.inf'
Require-File $Msi
Require-File $sys
Require-File $cat
Require-File $inf

Write-Host '== MSI Authenticode (user mode) =='
& signtool.exe verify /pa /v $Msi
if ($LASTEXITCODE -ne 0) { throw 'MSI signature verification failed' }

Write-Host '== driver signature (kernel mode policy) =='
& signtool.exe verify /kp /v /c $cat $sys
if ($LASTEXITCODE -ne 0) { throw 'driver signature verification failed' }

Write-Host '== catalog chain (offline-capable) =='
& certutil.exe -verify -urlfetch $cat
if ($LASTEXITCODE -ne 0) { throw 'catalog chain verification failed' }

Write-Host '== INF validation =='
& InfVerif.exe /w $inf
if ($LASTEXITCODE -ne 0) { throw 'InfVerif failed' }

Write-Host 'Windows G4 artefacts verified'
