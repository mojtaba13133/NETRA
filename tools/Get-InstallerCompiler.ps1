# Obtain a build-only compiler without registering anything on the workstation.
[CmdletBinding()]
param([string]$DotNet = 'dotnet')
$ErrorActionPreference = 'Stop'
$root = Join-Path $PSScriptRoot '..\artifacts\release-tools'
[void][IO.Directory]::CreateDirectory($root)
$version = '6.7.3'
$name = "tools.innosetup.$version.nupkg"
$package = Join-Path $root $name
$hash = 'F780898E402FF80612CC8D9FCB8C6E02932BD1CB4C900FFDAA31F9341CFB49F4'
if (!(Test-Path -LiteralPath $package)) {
    Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/tools.innosetup/$version/$name" -OutFile $package
}
if ((Get-FileHash -LiteralPath $package).Hash -ne $hash) { throw 'Inno Setup package checksum mismatch.' }
& $DotNet nuget verify $package --all | Out-Host
if ($LASTEXITCODE) { throw 'Inno Setup NuGet signature verification failed.' }
$directory = Join-Path $root ("compiler-" + [guid]::NewGuid().ToString('N'))
[IO.Compression.ZipFile]::ExtractToDirectory($package, $directory)
Join-Path $directory 'tools\ISCC.exe'
