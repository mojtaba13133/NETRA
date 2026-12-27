#requires -Version 7.2
[CmdletBinding()]
param(
    [string]$DotNet = 'dotnet',
    [string]$Compiler,
    [switch]$VerifySetup,
    [string]$PackageSource,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CodeSigningThumbprint,
    [string]$SignTool = 'signtool.exe',
    [uri]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$DotNet = (Get-Command $DotNet -CommandType Application -ErrorAction Stop).Source
$version = ([xml](Get-Content "$root\src\NetWatch\NetWatch.csproj" -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected a three-part release version.' }
$name = "NETRA-$version"
$work = Join-Path $root ('artifacts\stage-' + [guid]::NewGuid().ToString('N'))
$payload = Join-Path $work 'NETRA'
$out = Join-Path $root "artifacts\$name"
if ($CodeSigningThumbprint) {
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CodeSigningThumbprint"
    if (!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or
        '1.3.6.1.5.5.7.3.3' -notin $cert.EnhancedKeyUsageList.ObjectId) {
        throw 'A current code signing certificate with a private key is required.'
    }
    if ($TimestampServer.Scheme -notin 'http','https') { throw 'Expected an RFC 3161 timestamp service.' }
    $SignTool = (Get-Command $SignTool -CommandType Application -ErrorAction Stop).Source
}
[void][IO.Directory]::CreateDirectory($work)
[void][IO.Directory]::CreateDirectory($out)
if (!$Compiler) { $Compiler = & "$PSScriptRoot\Get-InstallerCompiler.ps1" -DotNet $DotNet }
$Compiler = (Resolve-Path -LiteralPath $Compiler).Path
$language = Join-Path $root 'artifacts/release-tools/Farsi.isl'
if (!(Test-Path -LiteralPath $language)) {
    [void][IO.Directory]::CreateDirectory((Split-Path $language))
    $url = 'https://raw.githubusercontent.com/jrsoftware/issrc/2e0e2d7abff09c81de67daf4c2dcba10c5ff32ab/Files/Languages/Unofficial/Farsi.isl'
    Invoke-WebRequest $url -OutFile $language
}
if ((Get-FileHash $language).Hash -ne '9D8C569388478D71702AC9E17461F24F1842B9AC1EE6CC146BA6D14964E66520') {
    throw 'Persian translation checksum mismatch.'
}
function Invoke-NETRASdk {
    & $DotNet @args
    if ($LASTEXITCODE) { throw "dotnet failed with exit code $LASTEXITCODE" }
}
function Set-NETRASignature([string]$File) {
    if (!$CodeSigningThumbprint) { return }
    & $SignTool sign /sha1 $CodeSigningThumbprint /s My /fd SHA256 /tr $TimestampServer.AbsoluteUri /td SHA256 /d NETRA $File
    if ($LASTEXITCODE) { throw "Signing failed for $File" }
    $auth = Get-AuthenticodeSignature -LiteralPath $File
    $testCertificate = $cert.Subject -eq $cert.Issuer
    if ($auth.SignerCertificate.Thumbprint -ne $CodeSigningThumbprint -or !$auth.TimeStamperCertificate -or
        ($auth.Status -ne 'Valid' -and !($testCertificate -and $auth.Status -in 'NotTrusted','UnknownError'))) {
        throw "Unexpected Authenticode result for $File ($($auth.Status))"
    }
}
function New-NETRAArchive([string]$Base, [string[]]$Paths, [string]$File) {
    $archive = [IO.Compression.ZipFile]::Open($File, 'Create')
    try {
        foreach ($entry in ($Paths | Sort-Object -Unique)) {
            if ($entry -match '(^|/)(bin|obj|artifacts|ServiceData|evidence|\.git|\.\.)(/|$)|(^|/)(settings|collector|status|ip-ranges)\.json$|\.(db(-wal|-shm)?|pcap(ng)?|dat\.lock|etl|log|pfx|key|tmp|credentials\.dat)$|/npcap[^/]*\.exe$') {
                throw "Unsafe payload entry $entry"
            }
            $source = Get-Item -LiteralPath (Join-Path $Base $entry)
            if ($source.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Link in input $entry" }
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $source.FullName, "NETRA/$entry", 'Optimal')
        }
    } finally { $archive.Dispose() }
}
function Invoke-NETRACompiler([string[]]$Options) {
    & $Compiler '/Q' "/DPayload=$payload" "/DPersian=$language" "/DVersion=$version" "/O$work" @Options "$root\packaging\NETRA.iss"
    if ($LASTEXITCODE) { throw 'Setup compilation failed.' }
}

Push-Location $root
try {
    $restore = @('restore', 'NetWatch.sln', '--locked-mode')
    if ($PackageSource) { $restore += @('--source', $PackageSource) }
    Invoke-NETRASdk @restore
    Invoke-NETRASdk test NetWatch.sln -c Release --no-restore
    Invoke-NETRASdk publish src/NetWatch/NetWatch.csproj -c Release -r win-x64 --self-contained true --no-restore -o $payload '-p:DebugType=None' '-p:DebugSymbols=false'
    foreach ($entry in 'NETRA.exe','NETRA.dll','NETRA.deps.json','NETRA.runtimeconfig.json','Resources/public_suffix_list.dat','rules/process_rules.json','trust/manifest.sig','coreclr.dll') {
        if (!(Test-Path -LiteralPath "$payload\$entry")) { throw "Missing $entry" }
    }
    Copy-Item -LiteralPath 'LICENSE','README.md','README.fa.md','README.ar.md','CHANGELOG.md','SECURITY.md','docs' -Destination $payload -Recurse
    $licenses = Join-Path $payload 'licenses'
    [void][IO.Directory]::CreateDirectory($licenses)
    $cache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { "$HOME\.nuget\packages" }
    $packages = (Get-Content "$payload\NETRA.deps.json" -Raw | ConvertFrom-Json -AsHashtable).libraries.Keys
    foreach ($package in $packages) {
        $id,$v = ($package -replace '^runtimepack\.','').Split('/')
        if ($id -in 'NETRA','NetWatch') { continue }
        $folder = Join-Path $cache "$id\$v"
        if (!(Test-Path -LiteralPath $folder)) { throw "Missing local NuGet metadata for $package" }
        foreach ($file in Get-ChildItem $folder -File | Where-Object Name -Match '^(license.*|third-party-notices.*|.*\.nuspec)$') {
            Copy-Item -LiteralPath $file.FullName -Destination "$licenses\$id-$($file.Name)"
        }
    }
    Copy-Item -LiteralPath (Join-Path (Split-Path $Compiler) 'license.txt') -Destination "$licenses\InnoSetup.txt"
    $binaries = @(Get-ChildItem $payload -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/') })
    if ($binaries -match '(^|/)(settings\.json|.*\.credentials\.dat|npcap.*\.exe|.*\.db|.*\.pcapng|portable\.flag)$') { throw 'Unexpected runtime file' }
    Set-NETRASignature "$payload\NETRA.exe"
    Set-NETRASignature "$payload\NETRA.dll"
    Invoke-NETRACompiler @()
    Set-NETRASignature "$work\$name-Setup-x64.exe"
    if ($VerifySetup) {
        Invoke-NETRACompiler @('/DTestPackage')
        & "$PSScriptRoot\Test-Installer.ps1" -Staging $work -DotNet $DotNet
    }
    Set-Content -LiteralPath "$payload\portable.flag" -Value 'NETRA portable edition' -Encoding ascii
    New-NETRAArchive $payload ($binaries + 'portable.flag') "$work\$name-Portable-x64.zip"

    # Explicit roots, extensions and exclusions also allow rebuilding from the source ZIP without Git.
    $sources = @('.gitattributes','.gitignore','NetWatch.sln','Directory.Build.props','LICENSE','CONTRIBUTING.md','SECURITY.md','README.md','README.fa.md','README.ar.md','CHANGELOG.md')
    foreach ($dir in 'src','tests','tools','docs','packaging','.github') {
        $sources += @(Get-ChildItem -LiteralPath $dir -File -Recurse -Force | ForEach-Object {
            $entry = [IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/')
            if ($entry -notmatch '/(bin|obj|TestResults|\.vs)/|_wpftmp' -and
                $entry -match '\.(cs|xaml|csproj|manifest|iss|ps1|py|md|html|txt|png|svg|ico|ttf|cidr|tsv|geojson|sig|ya?ml)$|/packages\.lock\.json$|^src/NetWatch/(Resources/(countries\.json|public_suffix_list\.dat)|(trust|rules)/[^/]+\.json)$') {
                $entry
            }
        })
    }
    New-NETRAArchive $root $sources "$work\$name-Source.zip"
    $files = @("$name-Setup-x64.exe","$name-Portable-x64.zip","$name-Source.zip")
    $sums = foreach ($file in $files) {
        $digest = (Get-FileHash -LiteralPath "$work\$file").Hash.ToLowerInvariant()
        "$digest  $file"
    }
    $manifest = "$work\SHA256SUMS.txt"
    Set-Content -LiteralPath $manifest -Value $sums -Encoding ascii
    $files += 'SHA256SUMS.txt'
    if ($CodeSigningThumbprint) {
        Add-Type -AssemblyName System.Security.Cryptography.Pkcs
        $data = [Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifest))
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new($data, $true)
        $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($cert)
        $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        $cms.ComputeSignature($signer)
        [IO.File]::WriteAllBytes("$manifest.p7s", $cms.Encode())
        $files += 'SHA256SUMS.txt.p7s'
        $fingerprint = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        & "$PSScriptRoot\Verify-Release.ps1" -Directory $work -SignerSha256 $fingerprint
    } elseif (Test-Path -LiteralPath "$out\SHA256SUMS.txt.p7s") {
        throw 'Refusing to overwrite a signed release with an unsigned build.'
    }
    foreach ($file in $files) { Copy-Item -LiteralPath "$work\$file" -Destination $out -Force }
    Write-Output $sums
    Write-Output "Release output $out"
} finally { Pop-Location }
