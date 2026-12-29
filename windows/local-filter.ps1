#requires -Version 5.1
[CmdletBinding()]
param([string]$XrayPath="",[string]$NodesUrl="https://huage9.github.io/github-free-proxy-hub/tested-nodes.json",[int]$TcpTimeoutMs=3500,[int]$HttpTimeoutSec=15,[string]$OutputDirectory=$PSScriptRoot)
$ErrorActionPreference="Stop"
$ProgressPreference="SilentlyContinue"
function Find-Xray {
 if($XrayPath -and (Test-Path -LiteralPath $XrayPath -PathType Leaf)){return (Resolve-Path -LiteralPath $XrayPath).Path}
 $paths=@((Join-Path $PSScriptRoot "xray.exe"),(Join-Path (Split-Path $PSScriptRoot -Parent) "bin\xray.exe"),(Join-Path $env:APPDATA "v2rayN\bin\xray.exe"),(Join-Path $env:LOCALAPPDATA "v2rayN\bin\xray.exe"))
 foreach($p in $paths){if($p -and (Test-Path -LiteralPath $p -PathType Leaf)){return (Resolve-Path -LiteralPath $p).Path}}
 $c=Get-Command xray.exe -ErrorAction SilentlyContinue;if($c){return $c.Source}
 throw "xray.exe not found. Use -XrayPath to specify its full path."
}
function Test-Tcp([string]$h,[int]$p){
 $c=New-Object System.Net.Sockets.TcpClient
 try{$t=$c.ConnectAsync($h,$p);if(-not $t.Wait($TcpTimeoutMs)){return $false};return $c.Connected}
 catch{return $false}
 finally{$c.Close();$c.Dispose()}
}
function Free-Port{
 $l=New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0);$l.Start()
 try{return ([Net.IPEndPoint]$l.LocalEndpoint).Port}finally{$l.Stop()}
}
function New-XrayOutbound($n){
 $type=[string]$n.type;$host=[string]$n.server;$port=[int]$n.server_port
 if($type -eq "shadowsocks"){return @{protocol="shadowsocks";settings=@{address=$host;port=$port;method=[string]$n.method;password=[string]$n.password}}}
 $tr=$n.transport;if(-not $tr){$tr=@{}}
 $net=[string]$tr.type;if(-not $net){$net="tcp"};if($net -notin @("tcp","ws","grpc")){throw "Unsupported transport: $net"}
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
 if($net -eq "ws"){$ws=@{};if($tr.path){$ws.path=[string]$tr.path};if($tr.headers -and $tr.headers.Host){$ws.headers=@{Host=[string]$tr.headers.Host}};$stream.wsSettings=$ws}
 if($net -eq "grpc"){$gs=@{};if($tr.service_name){$gs.serviceName=[string]$tr.service_name};$stream.grpcSettings=$gs}
 if($type -eq "vless"){
  $u=@{id=[string]$n.uuid;encryption="none"};if($n.encryption){$u.encryption=[string]$n.encryption};if($n.flow){$u.flow=[string]$n.flow}
  return @{protocol="vless";settings=@{vnext=@(@{address=$host;port=$port;users=@($u)})};streamSettings=$stream}
 }
 if($type -eq "vmess"){
  $u=@{id=[string]$n.uuid;alterId=[int]$n.alter_id;security=[string]$n.security};if(-not $u.security){$u.security="auto"}
  return @{protocol="vmess";settings=@{vnext=@(@{address=$host;port=$port;users=@($u)})};streamSettings=$stream}
 }
 if($type -eq "trojan"){return @{protocol="trojan";settings=@{servers=@(@{address=$host;port=$port;password=[string]$n.password})};streamSettings=$stream}}
 throw "Unsupported Xray protocol: $type"
}
function Test-XrayProxy($n,[string]$exe){
 $port=Free-Port;$dir=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString("N"));New-Item -ItemType Directory -Path $dir|Out-Null;$proc=$null
 try{
  $outbound=New-XrayOutbound $n
  $cfg=@{log=@{loglevel="warning"};inbounds=@(@{listen="127.0.0.1";port=$port;protocol="socks";settings=@{auth="noauth";udp=$false}});outbounds=@($outbound,@{protocol="freedom";tag="direct"})}
  $cfgFile=Join-Path $dir "config.json";$json=ConvertTo-Json -InputObject $cfg -Depth 40
  [IO.File]::WriteAllText($cfgFile,$json,(New-Object System.Text.UTF8Encoding($false)))
  $proc=Start-Process -FilePath $exe -ArgumentList ('run -c "'+$cfgFile+'"') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir "stdout.log") -RedirectStandardError (Join-Path $dir "stderr.log")
  Start-Sleep -Milliseconds 1200
  if($proc.HasExited){$err="";$ef=Join-Path $dir "stderr.log";if(Test-Path $ef){$err=[IO.File]::ReadAllText($ef)};return @{ok=$false;detail=("Xray startup failed: "+$err)}}
  $curl=Get-Command curl.exe -ErrorAction SilentlyContinue;if(-not $curl){return @{ok=$false;detail="curl.exe not found"}}
  foreach($url in @("https://www.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204")){
   $result=& $curl.Source --silent --show-error --output NUL --write-out "%{http_code}" --proxy ("socks5h://127.0.0.1:"+$port) --connect-timeout 8 --max-time $HttpTimeoutSec $url 2>&1
   $code=[string]($result|Select-Object -Last 1)
   if($LASTEXITCODE -eq 0 -and $code.Trim() -in @("200","204")){return @{ok=$true;detail=("HTTP "+$code.Trim())}}
  }
  return @{ok=$false;detail="Xray HTTPS request failed or timed out"}
 }catch{return @{ok=$false;detail=$_.Exception.Message}}
 finally{if($proc -and -not $proc.HasExited){Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue};Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue}
}
function Enc([string]$v){return [Uri]::EscapeDataString($v)}
function Make-ShareUri($n){
 $type=[string]$n.type;$host=[string]$n.server;$port=[int]$n.server_port;$tag=Enc([string]$n.tag)
 $tr=$n.transport;if(-not $tr){$tr=@{}};$net=[string]$tr.type;if(-not $net){$net="tcp"};$tls=$n.tls;if(-not $tls){$tls=@{}}
 $p=[ordered]@{}
 if($net -eq "ws"){$p.type="ws";if($tr.headers -and $tr.headers.Host){$p.host=[string]$tr.headers.Host};if($tr.path){$p.path=[string]$tr.path}}
 elseif($net -eq "grpc"){$p.type="grpc";if($tr.service_name){$p.serviceName=[string]$tr.service_name}}else{$p.type="tcp"}
 if($type -eq "shadowsocks"){$raw=[string]$n.method+":"+[string]$n.password;$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($raw)).TrimEnd("=").Replace("+","-").Replace("/","_");return "ss://"+$b+"@"+$host+":"+$port+"#"+$tag}
 if($type -eq "vless"){
  if($tls.reality -and $tls.reality.enabled){$p.security="reality";$p.pbk=[string]$tls.reality.public_key;if($tls.reality.short_id){$p.sid=[string]$tls.reality.short_id};if($tls.utls -and $tls.utls.fingerprint){$p.fp=[string]$tls.utls.fingerprint}}
  elseif($tls.enabled){$p.security="tls";if($tls.utls -and $tls.utls.fingerprint){$p.fp=[string]$tls.utls.fingerprint}}else{$p.security="none"}
  if($tls.server_name){$p.sni=[string]$tls.server_name};if($n.flow){$p.flow=[string]$n.flow}
  $q=(@($p.Keys|ForEach-Object{(Enc([string]$_))+"="+(Enc([string]$p[$_]))}) -join "&")
  return "vless://"+(Enc([string]$n.uuid))+"@"+$host+":"+$port+"?"+$q+"#"+$tag
 }
 if($type -eq "trojan"){
  $p.security="tls";if($tls.server_name){$p.sni=[string]$tls.server_name};$q=(@($p.Keys|ForEach-Object{(Enc([string]$_))+"="+(Enc([string]$p[$_]))}) -join "&")
  return "trojan://"+(Enc([string]$n.password))+"@"+$host+":"+$port+"?"+$q+"#"+$tag
 }
 if($type -eq "vmess"){
  $path="";$wsHost="";if($net -eq "ws"){$path=[string]$tr.path;if($tr.headers -and $tr.headers.Host){$wsHost=[string]$tr.headers.Host}};if($net -eq "grpc"){$path=[string]$tr.service_name}
  $vm=@{v="2";ps=[string]$n.tag;add=$host;port=[string]$port;id=[string]$n.uuid;aid=[string]$n.alter_id;scy=[string]$n.security;net=$net;type="none";host=$wsHost;path=$path;tls=$(if($tls.enabled){"tls"}else{""});sni=[string]$tls.server_name}
  return "vmess://"+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $vm -Compress -Depth 10)))
 }
 throw "Unsupported share URI type: $type"
}
try{
 $xray=Find-Xray;Write-Host ("Using Xray Core: "+$xray);Write-Host "Downloading candidate nodes..."
 $data=Invoke-RestMethod -Uri $NodesUrl -TimeoutSec 30
 $nodes=@($data.outbounds|Where-Object{$_.type -in @("shadowsocks","vless","vmess","trojan") -and $_.server -and $_.server_port -ge 1 -and $_.server_port -le 65535 -and $_._xray_test.result -eq "pass"})
 if($nodes.Count -eq 0){throw "No Xray-compatible cloud-passing nodes found in tested-nodes.json."}
 $rows=New-Object System.Collections.Generic.List[object];$uris=New-Object System.Collections.Generic.List[string]
 $tcpCount=0;$passCount=0;$i=0
 foreach($n in $nodes){
  $i++;$name=[string]$n.tag;if(-not $name){$name=[string]$n.server+":"+[string]$n.server_port}
  Write-Progress -Activity "Testing local proxy nodes" -Status ($i.ToString()+"/"+$nodes.Count+" "+$name) -PercentComplete (100*$i/$nodes.Count)
  $tcp=Test-Tcp ([string]$n.server) ([int]$n.server_port);$ok=$false;$detail="TCP connection failed or timed out"
  if($tcp){$tcpCount++;$r=Test-XrayProxy $n $xray;$ok=[bool]$r.ok;$detail=[string]$r.detail;if($ok){$passCount++;$uris.Add((Make-ShareUri $n))}}
  $rows.Add([pscustomobject]@{tag=$name;type=[string]$n.type;server=[string]$n.server;port=[int]$n.server_port;tcp_reachable=$tcp;cloud_xray_pass=$true;local_xray_https_pass=$ok;detail=$detail})
  $state="TCP unreachable";if($tcp -and -not $ok){$state="TCP reachable; proxy test failed"};if($ok){$state="Xray HTTPS passed"}
  Write-Host ("["+$i+"/"+$nodes.Count+"] "+$name+": "+$state)
 }
 Write-Progress -Activity "Testing local proxy nodes" -Completed
 if(-not (Test-Path -LiteralPath $OutputDirectory)){New-Item -ItemType Directory -Path $OutputDirectory -Force|Out-Null}
 $csvPath=Join-Path $OutputDirectory "local-test-report.csv";$jsonPath=Join-Path $OutputDirectory "local-test-report.json";$subPath=Join-Path $OutputDirectory "v2rayn-local.txt"
 $rows|Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
 $json=ConvertTo-Json -InputObject @($rows.ToArray()) -Depth 20
 [IO.File]::WriteAllText($jsonPath,$json,(New-Object System.Text.UTF8Encoding($false)))
 $plain=[string]::Join([Environment]::NewLine,[string[]]$uris.ToArray())
 $base64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain))
 [IO.File]::WriteAllText($subPath,$base64,[Text.Encoding]::ASCII)
 Write-Host "";Write-Host ("Cloud Xray-pass candidates: "+$nodes.Count+"; local TCP reachable: "+$tcpCount+"; local HTTPS passed: "+$passCount)
 Write-Host ("Subscription: "+$subPath);Write-Host ("Report: "+$csvPath)
 Write-Host "Results are saved locally only; nothing is uploaded to GitHub."
 if($passCount -eq 0){Write-Warning "No node passed local HTTPS validation. The local subscription is empty; cloud candidates are unchanged."}
}catch{Write-Error $_;exit 1}
