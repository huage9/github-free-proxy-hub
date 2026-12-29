#requires -Version 5.1
[CmdletBinding()]
param(
  [string]$NodesUrl="https://huage9.github.io/github-free-proxy-hub/tested-nodes.json",
  [int]$TcpTimeoutMs=8000,
  [string]$OutputDirectory="",
  [string]$XrayPath="",
  [switch]$ResetReport
)
$ErrorActionPreference="Stop"
$ProgressPreference="Continue"
if([string]::IsNullOrWhiteSpace($OutputDirectory)){
  $OutputDirectory=Split-Path -Parent $PSCommandPath
  if([string]::IsNullOrWhiteSpace($OutputDirectory)){
    $OutputDirectory=[Environment]::GetFolderPath("Desktop")
  }
}
if([string]::IsNullOrWhiteSpace($OutputDirectory)){
  throw "OutputDirectory is empty. Pass -OutputDirectory with a valid folder path."
}
function ConvertTo-Canonical($value) {
  if($null -eq $value){return $null}
  if($value -is [System.Collections.IDictionary]) {
    $sorted=[ordered]@{}
    foreach($key in @($value.Keys | Sort-Object -CaseSensitive)){$sorted[$key]=ConvertTo-Canonical $value[$key]}
    return $sorted
  }
  if($value -is [System.Management.Automation.PSCustomObject]) {
    $sorted=[ordered]@{}
    foreach($key in @($value.PSObject.Properties.Name | Sort-Object -CaseSensitive)){$sorted[$key]=ConvertTo-Canonical $value.$key}
    return $sorted
  }
  if($value -is [System.Array]) { return ,@($value | ForEach-Object { ConvertTo-Canonical $_ }) }
  return $value
}
function Get-Fingerprint($n) {
  $fields=@("type","server","server_port","tag","method","password","uuid","alter_id","security","encryption","flow","tls","transport")
  $o=[ordered]@{}
  foreach($k in $fields){$p=$n.PSObject.Properties[$k];if($null -ne $p){$o[$k]=ConvertTo-Canonical $p.Value}}
  $canonical=ConvertTo-Canonical $o
  $json=ConvertTo-Json -InputObject $canonical -Depth 40 -Compress
  $bytes=[Text.Encoding]::UTF8.GetBytes($json)
  $sha=[Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-","").ToLowerInvariant() }
  finally {$sha.Dispose()}
}
function Test-Tcp($hostName,[int]$port) {
  $c=New-Object Net.Sockets.TcpClient
  try {$a=$c.BeginConnect($hostName,$port,$null,$null);if(-not $a.AsyncWaitHandle.WaitOne($TcpTimeoutMs,$false)){return $false};$c.EndConnect($a);return $c.Connected}
  catch{return $false}
  finally{$c.Close();$c.Dispose()}
}
function Get-XrayPath {
  if($XrayPath -and (Test-Path -LiteralPath $XrayPath -PathType Leaf)){return (Resolve-Path $XrayPath).Path}
  $cmd=Get-Command xray.exe -ErrorAction SilentlyContinue
  if($cmd){return $cmd.Source}
  throw "xray.exe not found. Pass -XrayPath with its full path."
}
function Get-FreePort {
  $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
  $listener.Start()
  try{return ([Net.IPEndPoint]$listener.LocalEndpoint).Port}finally{$listener.Stop()}
}
function New-XrayOutbound($n) {
  $type=[string]$n.type;$hostName=[string]$n.server;$port=[int]$n.server_port
  if($type -eq "shadowsocks"){return @{protocol="shadowsocks";settings=@{address=$hostName;port=$port;method=[string]$n.method;password=[string]$n.password}}}
  $tr=$n.transport;if(-not $tr){$tr=@{}}
  $net=[string]$tr.type;if(-not $net){$net="tcp"}
  if($net -notin @("tcp","ws","grpc")){throw "Unsupported transport: $net"}
  $tls=$n.tls;if(-not $tls){$tls=@{}}
  $stream=@{network=$net}
  if($tls.reality -and $tls.reality.enabled){
    $rs=@{serverName=[string]$tls.server_name;publicKey=[string]$tls.reality.public_key}
    if($tls.reality.short_id){$rs.shortId=[string]$tls.reality.short_id}
    if($tls.utls -and $tls.utls.fingerprint){$rs.fingerprint=[string]$tls.utls.fingerprint}
    $stream.security="reality";$stream.realitySettings=$rs
  }elseif($tls.enabled){
    $ts=@{};if($tls.server_name){$ts.serverName=[string]$tls.server_name}
    if($tls.utls -and $tls.utls.fingerprint){$ts.fingerprint=[string]$tls.utls.fingerprint}
    $stream.security="tls";$stream.tlsSettings=$ts
  }else{$stream.security="none"}
  if($net -eq "ws"){
    $ws=@{};if($tr.path){$ws.path=[string]$tr.path}
    if($tr.headers -and $tr.headers.Host){$ws.headers=@{Host=[string]$tr.headers.Host}}
    $stream.wsSettings=$ws
  }elseif($net -eq "grpc"){
    $gs=@{};if($tr.service_name){$gs.serviceName=[string]$tr.service_name};$stream.grpcSettings=$gs
  }
  if($type -eq "vless"){
    $u=@{id=[string]$n.uuid;encryption="none"};if($n.encryption){$u.encryption=[string]$n.encryption};if($n.flow){$u.flow=[string]$n.flow}
    return @{protocol="vless";settings=@{vnext=@(@{address=$hostName;port=$port;users=@($u)})};streamSettings=$stream}
  }
  if($type -eq "vmess"){
    $u=@{id=[string]$n.uuid;alterId=[int]$n.alter_id;security=[string]$n.security};if(-not $u.security){$u.security="auto"}
    return @{protocol="vmess";settings=@{vnext=@(@{address=$hostName;port=$port;users=@($u)})};streamSettings=$stream}
  }
  if($type -eq "trojan"){return @{protocol="trojan";settings=@{servers=@(@{address=$hostName;port=$port;password=[string]$n.password})};streamSettings=$stream}}
  throw "Unsupported protocol: $type"
}
function Test-XrayHttps($n,$exe) {
  $port=Get-FreePort
  $dir=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $dir|Out-Null
  $proc=$null
  try {
    $outbound=New-XrayOutbound $n
    $cfg=@{log=@{loglevel="warning"};inbounds=@(@{listen="127.0.0.1";port=$port;protocol="socks";settings=@{auth="noauth";udp=$false}});outbounds=@($outbound,@{protocol="freedom";tag="direct"})}
    $cfgFile=Join-Path $dir "config.json"
    [IO.File]::WriteAllText($cfgFile,(ConvertTo-Json -InputObject $cfg -Depth 40),(New-Object Text.UTF8Encoding($false)))
    $stdout=Join-Path $dir "stdout.log";$stderr=Join-Path $dir "stderr.log"
    $proc=Start-Process -FilePath $exe -ArgumentList ('run -c "'+$cfgFile+'"') -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Start-Sleep -Milliseconds 900
    if($proc.HasExited){$err="";if(Test-Path $stderr){$err=[IO.File]::ReadAllText($stderr)};return @{ok=$false;detail=("Xray startup failed: "+$err)}}
    $curl=Get-Command curl.exe -ErrorAction SilentlyContinue
    if(-not $curl){return @{ok=$false;detail="curl.exe not found"}}
    $result=& $curl.Source --silent --show-error --output NUL --write-out "%{http_code}" --proxy ("socks5h://127.0.0.1:"+$port) --connect-timeout 5 --max-time 9 "https://www.gstatic.com/generate_204" 2>&1
    $code=[string]($result|Select-Object -Last 1)
    if($LASTEXITCODE -eq 0 -and $code.Trim() -in @("200","204")){return @{ok=$true;detail=("HTTP "+$code.Trim())}}
    $detailText=(@($result | Select-Object -First 2) -join " ")
    return @{ok=$false;detail=("HTTPS failed; curl exit="+$LASTEXITCODE+"; "+$detailText)}
  }catch{return @{ok=$false;detail=$_.Exception.Message}}
  finally{if($proc -and -not $proc.HasExited){Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue};Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue}
}
$ErrorActionPreference="Stop"
if(-not(Test-Path -LiteralPath $OutputDirectory -PathType Container)){
  New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}
$path=Join-Path $OutputDirectory "local-network-audit.csv"
if($ResetReport -and (Test-Path -LiteralPath $path)){
  Remove-Item -LiteralPath $path -Force
  Write-Host "Existing report removed because -ResetReport was specified."
}
Write-Host "Fetching candidate nodes: $NodesUrl"
$data=Invoke-RestMethod -Uri $NodesUrl -TimeoutSec 45
$nodes=@($data.outbounds|Where-Object{$_.type -in @("shadowsocks","vless","vmess","trojan") -and $_.server -and $_.server_port -gt 0 -and $_._xray_test.result -eq "pass"})
if($nodes.Count -eq 0){throw "No cloud-Xray-passed Xray-compatible nodes found."}
$xray=Get-XrayPath
$xrayVersion=(& $xray version 2>&1 | Select-Object -First 1)
Write-Host "Xray: $xray"
Write-Host "Xray version: $xrayVersion"
Write-Host "Candidates: $($nodes.Count)"
Write-Host "Report: $path"
$done=New-Object 'System.Collections.Generic.HashSet[string]'
if(Test-Path -LiteralPath $path){
  try {
    foreach($oldRow in @(Import-Csv -LiteralPath $path)){
      if($oldRow.config_sha256 -and $oldRow.server -and $oldRow.port -and $oldRow.type){
        [void]$done.Add(([string]$oldRow.type+"|"+[string]$oldRow.server+"|"+[string]$oldRow.port+"|"+[string]$oldRow.config_sha256))
      }
    }
  } catch {
    throw "Existing CSV cannot be read. Move it aside or run with -ResetReport. Details: $($_.Exception.Message)"
  }
}
$total=$nodes.Count
$skipped=0
$completed=0
$tcpPassed=0
$httpsPassed=0
$started=Get-Date
Write-Host "Resume enabled: existing completed rows will be skipped."
for($index=0;$index -lt $total;$index++){
  $n=$nodes[$index]
  $fingerprint=Get-Fingerprint $n
  $key=([string]$n.type+"|"+[string]$n.server+"|"+[string]$n.server_port+"|"+$fingerprint)
  if($done.Contains($key)){
    $skipped++
    Write-Progress -Activity "Local network audit" -Status "Skipping already completed $($index+1)/$total" -PercentComplete ((($index+1)/$total)*100)
    continue
  }
  $number=$index+1
  $percent=[math]::Round(($number/$total)*100,1)
  Write-Progress -Activity "Local network audit" -Status "Testing $number/$total : $($n.server):$($n.server_port)" -PercentComplete $percent
  Write-Host "[$number/$total] Testing $($n.type) $($n.server):$($n.server_port)"
  $tcp=$false
  $xr=@{ok=$false;detail="Not attempted"}
  $tcpDetail="connect timeout or failure"
  try {
    $tcp=Test-Tcp ([string]$n.server) ([int]$n.server_port)
    if($tcp){$tcpDetail="connected"}
  } catch {
    $tcpDetail=$_.Exception.Message
  }
  try {
    $xr=Test-XrayHttps $n $xray
  } catch {
    $xr=@{ok=$false;detail=$_.Exception.Message}
  }
  $row=[pscustomobject]@{
    tested_at=(Get-Date).ToString("o")
    tag=[string]$n.tag
    type=[string]$n.type
    server=[string]$n.server
    port=[int]$n.server_port
    config_sha256=$fingerprint
    tcp_reachable=[bool]$tcp
    tcp_detail=$tcpDetail
    xray_test_attempted=$true
    xray_https_pass=[bool]$xr.ok
    xray_https_detail=[string]$xr.detail
    xray_version=[string]$xrayVersion
  }
  if(Test-Path -LiteralPath $path){
    $row | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -Append
  } else {
    $row | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
  }
  [void]$done.Add($key)
  $completed++
  if($tcp){$tcpPassed++}
  if($xr.ok){$httpsPassed++}
  Write-Host "[$number/$total] Saved | TCP=$tcp | Xray HTTPS=$($xr.ok) | $($xr.detail)"
}
Write-Progress -Activity "Local network audit" -Completed
$elapsed=(Get-Date)-$started
$allRows=@(Import-Csv -LiteralPath $path)
$allTcp=@($allRows|Where-Object{$_.tcp_reachable -eq "True"}).Count
$allHttps=@($allRows|Where-Object{$_.xray_https_pass -eq "True"}).Count
Write-Host ""
Write-Host "===== Local network audit finished ====="
Write-Host "Candidates this run: $total"
Write-Host "Newly tested: $completed"
Write-Host "Skipped from previous report: $skipped"
Write-Host "Rows saved in report: $($allRows.Count)"
Write-Host "TCP passed in report: $allTcp"
Write-Host "Independent Xray HTTPS passed in report: $allHttps"
Write-Host ("Elapsed: "+$elapsed.ToString())
Write-Host "Report: $path"
Write-Host "Each completed node is saved immediately. Re-running resumes from the existing report."
Write-Host "No source nodes or subscription files were modified."
