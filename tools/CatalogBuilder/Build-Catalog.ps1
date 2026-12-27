#requires -Version 7.4
# Maintainer-side preparation. Candidate data is never added to trust automatically.
[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
    [Parameter(ParameterSetName='Fetch',Mandatory)][switch]$FetchMicrosoft365,
    [Parameter(ParameterSetName='Fetch',Mandatory)][guid]$ClientRequestId,
    [Parameter(ParameterSetName='Extract',Mandatory)][string]$EndpointJson,
    [Parameter(ParameterSetName='Windows',Mandatory)][uri]$LearnPage,
    [Parameter(ParameterSetName='Sign',Mandatory)][string]$ApprovedCatalog,
    [Parameter(ParameterSetName='Sign',Mandatory)][string]$SigningCertificateThumbprint,
    [Parameter(ParameterSetName='Inspect')][switch]$Inspect,
    [string]$Directory=(Join-Path $PWD 'catalog-build')
)
$ErrorActionPreference='Stop'
$root=New-Item -ItemType Directory -Path $Directory -Force
$source='https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service'
if ($FetchMicrosoft365) {
    $EndpointJson=Join-Path $root 'office365.json'
    if ((Test-Path -LiteralPath $EndpointJson) -and (Get-Item -LiteralPath $EndpointJson).LastWriteTimeUtc -gt [datetime]::UtcNow.AddHours(-1)) {
        throw 'Use -EndpointJson for the recent local snapshot.'
    }
    # No automatic retries. Respect rate-limit responses.
    Invoke-WebRequest -Uri "https://endpoints.office.com/endpoints/worldwide?clientrequestid=$ClientRequestId" -OutFile $EndpointJson -MaximumRedirection 0 -TimeoutSec 45
}
if ($EndpointJson) {
    $sets=Get-Content -Raw -LiteralPath $EndpointJson | ConvertFrom-Json
    $candidate=foreach ($set in $sets) {
        foreach ($url in $set.urls) {
            $name=$url.TrimStart('*.').ToLowerInvariant()
            $classification=if ($url.StartsWith('*.') -or $name -match '(^|\.)(sharepoint\.com|azureedge\.net|azurewebsites\.net|blob\.core\.windows\.net|onedrive\.com)$') {'multi_tenant'}else{'review'}
            [ordered]@{name=$name;wildcard=$url.StartsWith('*.');tenancy=$classification;set=$set.id;category=$set.category;required=$set.required;source=$source;checked=[datetime]::UtcNow.ToString("yyyy-MM-dd")}
        }
    }
    ConvertTo-Json -InputObject @($candidate) | Set-Content -LiteralPath (Join-Path $root 'candidates.json') -Encoding utf8NoBOM
    return
}
if ($LearnPage) {
    if ($LearnPage.Scheme -ne 'https' -or $LearnPage.Host -ne 'learn.microsoft.com') { throw 'Expected Microsoft Learn HTTPS page.' }
    $page=Invoke-WebRequest -Uri $LearnPage -Headers @{Accept='text/markdown'} -MaximumRedirection 0 -TimeoutSec 45
    $names=[regex]::Matches($page.Content,'(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org)\b').Value | Sort-Object -Unique
    [ordered]@{source=$LearnPage.AbsoluteUri; checked=[datetime]::UtcNow.ToString("yyyy-MM-dd"); candidates=$names} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'learn-candidates.json') -Encoding utf8NoBOM
    return
}
if (!$ApprovedCatalog) {$ApprovedCatalog=Join-Path $PSScriptRoot '../../src/NetWatch/trust/catalog.json'}
$catalog=Get-Content -Raw -LiteralPath $ApprovedCatalog | ConvertFrom-Json
if ($catalog.version -lt 1 -or $catalog.entries.Count -lt 1) {throw 'Expected versioned non-empty catalog.'}
$ids=@{}
foreach ($entry in $catalog.entries) {
    if (!$entry.id -or $ids.ContainsKey($entry.id) -or $entry.source -notmatch '^https://' -or
        $entry.checked -notmatch '^\d{4}-\d\d-\d\d$' -or $entry.tenancy -notin 'single_vendor','multi_tenant','dual_use' -or
        ($entry.tenancy -ne 'dual_use' -and (!$entry.process.signers -or !$entry.process.path_prefixes -or !$entry.process.names)) -or
        ($entry.match.cidrs -and ($entry.id -ne 'ms-entra' -or $entry.tenancy -ne 'single_vendor'))) { throw "Invalid entry $($entry.id)" }
    $ids[$entry.id]=$true
}
if (!$SigningCertificateThumbprint) { "Reviewed structure · $($ids.Count) entries · version $($catalog.version)"; return }
if ($SigningCertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$') {throw 'Expected signing certificate thumbprint.'}
$cert=Get-Item -LiteralPath "Cert:\CurrentUser\My\$SigningCertificateThumbprint"
$key=[System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
if (!$key -or $key.KeySize -ne 256) {throw 'A P-256 signing certificate is required.'}
try {
    $data=[IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ApprovedCatalog).Path)
    $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data))
    $manifest=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject ([ordered]@{version=$catalog.version;sha256=$hash})))
    $sig=$key.SignData($manifest,[Security.Cryptography.HashAlgorithmName]::SHA256)
    [IO.File]::WriteAllBytes((Join-Path $root 'catalog.json'),$data)
    [IO.File]::WriteAllBytes((Join-Path $root 'manifest.json'),$manifest)
    Set-Content -LiteralPath (Join-Path $root 'manifest.sig') -Value ([Convert]::ToBase64String($sig)) -NoNewline -Encoding utf8NoBOM
    "Publisher SPKI for the release build · "+[Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo())
} finally { $key.Dispose() }
