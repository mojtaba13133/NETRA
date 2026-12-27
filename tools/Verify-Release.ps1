#requires -Version 7.2
# Validate against a fingerprint obtained independently of the downloaded files.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$SignerSha256
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$base = (Resolve-Path -LiteralPath $Directory).Path
$manifest = Join-Path $base 'SHA256SUMS.txt'
$bytes = [IO.File]::ReadAllBytes($manifest)
$info = [Security.Cryptography.Pkcs.ContentInfo]::new($bytes)
$signature = [Security.Cryptography.Pkcs.SignedCms]::new($info, $true)
$signature.Decode([IO.File]::ReadAllBytes("$manifest.p7s"))
# Chain trust is separate. This verifies the signature and pins the supplied certificate.
$signature.CheckSignature($true)
if ($signature.SignerInfos.Count -ne 1) { throw 'Unexpected signer count' }
$certificate = $signature.SignerInfos[0].Certificate
if ($certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ne $SignerSha256) {
    throw 'Signing certificate differs from the expected fingerprint.'
}
$version = $null
$seen = @{}
foreach ($line in [Text.Encoding]::ASCII.GetString($bytes).TrimEnd().Split([char]10)) {
    if ($line.TrimEnd() -cnotmatch '^([0-9a-f]{64})  (NETRA-(\d+\.\d+\.\d+)-(Setup-x64\.exe|Portable-x64\.zip|Source\.zip))$') {
        throw 'Invalid checksum entry.'
    }
    $digest, $name, $build, $edition = $Matches[1], $Matches[2], $Matches[3], $Matches[4]
    if ($seen[$edition] -or ($version -and $version -ne $build)) { throw 'Duplicate or mixed release entries.' }
    $version = $build
    $seen[$edition] = $true
    if ((Get-FileHash -LiteralPath (Join-Path $base $name) -Algorithm SHA256).Hash -ne $digest) {
        throw "Checksum mismatch for $name"
    }
    "Verified $name"
}
if ($seen.Count -ne 3) { throw 'Incomplete release manifest.' }
"Certificate SHA-256 $SignerSha256"
if ($certificate.Subject -eq $certificate.Issuer) {
    Write-Warning 'Self-signed certificate. The signature does not establish a CA-verified publisher identity.'
}
