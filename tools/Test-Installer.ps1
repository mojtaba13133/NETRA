# Verify the same files/installer script in a separate, non-admin test directory.
# TestPackage omits service, shortcut, registry, autostart and GUI launch actions.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Staging, [Parameter(Mandatory)][string]$DotNet)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\artifacts").Path
$work = (Resolve-Path -LiteralPath $Staging).Path
if ((Split-Path -Parent $work) -ne $root -or (Split-Path -Leaf $work) -notmatch '^stage-[a-f0-9]{32}$') {
    throw 'Expected an isolated build stage.'
}
$dest = Join-Path $work 'qa-install'
if (Test-Path -LiteralPath $dest) { throw 'Test directory already in use.' }
function Invoke-NETRATestProcess([string]$File, [string[]]$Arguments) {
    $job = Start-Process -FilePath $File -ArgumentList $Arguments -WorkingDirectory $work -PassThru -WindowStyle Hidden
    if (!$job.WaitForExit(180000) -or $job.ExitCode -ne 0) { throw "Package check failed for $File" }
}
$setup = Join-Path $work 'NETRA-PackageCheck.exe'
$options = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',('/DIR="' + $dest + '"'))
Invoke-NETRATestProcess $setup $options
Invoke-NETRATestProcess $setup $options
if (Test-Path -LiteralPath "$dest\portable.flag") { throw 'Portable flag in installed version.' }
$payload = Join-Path $work 'NETRA'
foreach ($file in Get-ChildItem -LiteralPath $payload -Recurse -File) {
    $name = [IO.Path]::GetRelativePath($payload, $file.FullName)
    if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath "$dest\$name").Hash) {
        throw "Installed bytes differ for $name"
    }
}
& "$PSScriptRoot\..\tests\Replay-Phase3.ps1" -DotNet $DotNet -Build $dest -Output $work
Invoke-NETRATestProcess "$dest\unins000.exe" @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART')
if (Test-Path -LiteralPath "$dest\NETRA.exe") { throw 'Uninstall left the desktop executable.' }
'Setup, repeat install, payload, replay and uninstall checks passed.'
