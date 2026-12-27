# Offline acceptance run for a published NetWatch build. Only local JSONL files are generated.
[CmdletBinding()]
param(
    [string] $DotNet = 'dotnet',
    [string] $Build = (Join-Path $PSScriptRoot '..\artifacts\NetWatch-Phase3'),
    [string] $Output = (Join-Path $PSScriptRoot '..\artifacts\phase3')
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath $Build).Path
[void][System.IO.Directory]::CreateDirectory($Output)
$bucket=Join-Path $Output "day-$([Guid]::NewGuid().ToString('N'))"
$end=1800000000000L
$browser=@{path='C:\Apps\chrome.exe';signature='Valid';pid=7}
$sample=@{path='C:\Temp\sample.exe';signature='Unsigned';pid=11}
$normal=[Collections.Generic.List[object]]::new()
$extra=[Collections.Generic.List[object]]::new()
$r=[Random]::new(420)
$normal.Add(@{flow=@{timeMs=$end-950400000;process=$browser;port=443;remoteIp='192.0.2.3';domain='browser.example';sent=120;closed=$true}})
for($i=0;$i -lt 480;$i++){
  $time=$end-86400000+$r.Next(86400000)
  $normal.Add(@{flow=@{timeMs=$time;process=$browser;port=443;remoteIp='192.0.2.3';domain="site$($i%14).example";sent=$r.Next(100,30000);received=$r.Next(4000,300000);closed=$true}})
}
for($i=0;$i -lt 230;$i++){
  $extra.Add(@{flow=@{timeMs=$end-13900000+60000*$i+$r.Next(-4900,4900);process=$sample;port=443;remoteIp='192.0.2.28';domain='relay.example';sent=400;received=240;closed=$true}})
  $extra.Add(@{dns=@{timeMs=$end-3600000+14000*$i;process=$sample;qName="a6fe2b79416d5cd4523f65bef82c72af$i.tunnel.example";qType=16;rcode='NOERROR';answers=@()}})
}
for($i=0;$i -lt 300;$i++){
  $extra.Add(@{flow=@{timeMs=$end-18000000+60000*$i;process=$sample;port=3001;remoteIp='192.0.2.25';domain='persistent.example';sent=80;received=64}})
}
for($i=0;$i -lt 28;$i++){
  $extra.Add(@{dns=@{timeMs=$end-255000+3500*$i;process=$sample;qName="abcdefghijklmnopqrstuvw12345$i.test";qType=1;rcode='NXDOMAIN';answers=@()}})
  $extra.Add(@{flow=@{timeMs=$end-320000+1700*$i;process=$sample;port=2400+$i;remoteIp='192.0.2.67';sent=0;closed=$true}})
}
$extra.Add(@{flow=@{timeMs=$end-150000;process=$sample;port=443;remoteIp='192.0.2.17';domain='files.example';sent=70000000;received=1024;closed=$true}})
$extra.Add(@{flow=@{timeMs=$end-90000;process=$sample;port=853;remoteIp='192.0.2.9';sent=100;closed=$true}})
$extra.Add(@{flow=@{timeMs=$end-50000;process=$sample;port=445;remoteIp='10.1.1.4';sent=100;closed=$true}})
$normal.Add(@{flow=@{timeMs=$end;process=$browser;port=443;remoteIp='192.0.2.2';domain='finish.example';sent=77;closed=$true}})
foreach($mode in 'benign','mixed'){
  $case="$bucket-$mode.jsonl"
  $events=if($mode -eq 'benign'){$normal.ToArray()}else{$normal.ToArray()+$extra.ToArray()}
  $events|Sort-Object {if($_.dns){$_.dns.timeMs}else{$_.flow.timeMs}} | ForEach-Object {ConvertTo-Json -Compress -Depth 7 -InputObject $_} | Set-Content -LiteralPath $case -Encoding utf8
  & $DotNet "$root\NETRA.dll" --replay "$case"
  if($LASTEXITCODE -ne 0){throw "Replay failed $LASTEXITCODE"}
  $report = Get-Item -Path "$case.replay-*\alerts.jsonl"
  if(!$report){throw 'Missing replay results'}
  $rows=@(Get-Content -LiteralPath $report.FullName | ConvertFrom-Json | Where-Object { !$_.learning })
  $medium=@($rows|Where-Object severity -eq 'medium').Count
  $high=@($rows|Where-Object severity -In 'high','critical').Count
  $ids=@($rows|ForEach-Object {$_.detector}|Sort-Object -Unique)
  "$mode · $($events.Count) inputs · $($rows.Count) groups · $medium medium · $high high or critical · $($ids -join ', ')"
  if($mode -eq 'benign' -and ($medium -gt 2 -or $high -gt 0)){throw "Benign threshold exceeded"}
  if($mode -eq 'mixed'){
    foreach($rule in 'beacon','dns_tunnel','dns_random','dns_nxdomain','port_scan','upload_single','upload_ratio','dns_dot','lateral','long_flow'){
      if($rule -notin $ids){throw "Missing $rule"}
    }
  }
}
