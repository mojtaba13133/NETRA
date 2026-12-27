# Input is a separately obtained LOLBAS JSON inventory. Copy names only.
# Keep the analyst's existing tiers and put new reviewed names in the supplied tier.
param([Parameter(Mandatory)][string]$Inventory,
      [Parameter(Mandatory)][string[]]$Approved,
      [ValidateSet('A','B','C')][string]$Tier='C')
$path = Join-Path $PSScriptRoot '../src/NetWatch/rules/lolbins.json'
$tiers = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
$items = Get-Content -LiteralPath $Inventory -Raw | ConvertFrom-Json
foreach($item in $items) {
    if($item.Name -notmatch '^[a-z0-9._-]+\.exe$') { continue }
    $name = [IO.Path]::GetFileNameWithoutExtension($item.Name).ToLowerInvariant()
    if($name -in $Approved -and $name -notin ($tiers.A+$tiers.B+$tiers.C)) {
        $tiers.$Tier += $name
    }
}
$tiers | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding utf8
