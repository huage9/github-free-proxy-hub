#requires -Version 5.1
param([string]$XrayPath="",[string]$NodesUrl="https://huage9.github.io/github-free-proxy-hub/tested-nodes.json",[int]$TcpTimeoutMs=3500,[int]$HttpTimeoutSec=12,[string]$OutputDirectory=$PSScriptRoot)
$ErrorActionPreference="Stop"
function Find-Xray {
 if($XrayPath -and (Test-Path $XrayPath)){return (Resolve-Path $XrayPath).Path}
 $paths=@((Join-Path $PSScriptRoot "xray.exe"),(Join-Path (Split-Path $PSScriptRoot -Parent) "bin\xray.exe"),(Join-Path $env:APPDATA "v2rayN\bin\xray.exe"),(Join-Path $env:LOCALAPPDATA "v2rayN\bin\xray.exe"))
 foreach($p in $paths){if($p -and (Test-Path $p)){return (Resolve-Path $p).Path}}
 $c=Get-Command xray.exe -ErrorAction SilentlyContinue;if($c){return $c.Source}
 throw "找不到 xray.exe，请使用 -XrayPath 指定完整路径。"
}
function Tcp([string]$h,[int]$p){
 $c=[Net.Sockets.TcpClient]::new();try{$t=$c.ConnectAsync($h,$p);if(-not $t.Wait($TcpTimeoutMs)){return $false};return $c.Connected}catch{return $false}finally{$c.Dispose()}
}
function FreePort{$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$l.Start();try{return ([Net.IPEndPoint]$l.LocalEndpoint).Port}finally{$l.Stop()}}
function Esc($v){[Uri]::EscapeDataString([string]$v)}
function Build-Outbound($n){
 $h=[string]$n.server;$p=[int]$n.server_port
 if($n.type -eq "shadowsocks"){return @{protocol="shadowsocks";settings=@{address=$h;port=$p;method=$n.method;password=$n.password}}}
 if($n.type -ne "vless"){return $null}
 $tls=$n.tls;$tr=$n.transport;$net="tcp";if($tr.type){$net=$tr.type}
 $s=@{network=$net;security="none"}
 if($tls.reality.enabled){$r=@{};if($tls.server_name){$r.serverName=$tls.server_name};if($tls.utls.fingerprint){$r.fingerprint=$tls.utls.fingerprint};if($tls.reality.public_key){$r.publicKey=$tls.reality.public_key};if($tls.reality.short_id){$r.shortId=$tls.reality.short_id};$s.security="reality";$s.realitySettings=$r}
 elseif($tls.enabled){$t=@{};if($tls.server_name){$t.serverName=$tls.server_name};if($tls.insecure){$t.allowInsecure=$true};if($tls.utls.fingerprint){$t.fingerprint=$tls.utls.fingerprint};$s.security="tls";$s.tlsSettings=$t}
 if($net -eq "ws"){$w=@{};if($tr.path){$w.path=$tr.path};if($tr.headers.Host){$w.headers=@{Host=$tr.headers.Host}};$s.wsSettings=$w}
 if($net -eq "grpc"){$g=@{};if($tr.service_name){$g.serviceName=$tr.service_name};$s.grpcSettings=$g}
 $u=@{id=[string]$n.uuid;encryption="none"};if($n.flow){$u.flow=$n.flow}
 return @{protocol="vless";settings=@{vnext=@(@{address=$h;port=$p;users=@($u)})};streamSettings=$s}
}
function Build-Uri($n){
 $h=[string]$n.server;if($h.Contains(":") -and -not $h.StartsWith("[")){$h="["+$h+"]"};$p=[int]$n.server_port;$tag=Esc $n.tag
 if($n.type -eq "shadowsocks"){$raw=[string]$n.method+":"+[string]$n.password;$u=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($raw)).TrimEnd("=").Replace("+","-").Replace("/","_");return "ss://"+$u+"@"+$h+":"+$p+"#"+$tag}
 if($n.type -ne "vless"){return $null}
 $tls=$n.tls;$tr=$n.transport;$net="tcp";if($tr.type){$net=$tr.type};$q=[ordered]@{type=$net}
 if($net -eq "ws"){if($tr.headers.Host){$q.host=$tr.headers.Host};if($tr.path){$q.path=$tr.path}}
 if($net -eq "grpc" -and $tr.service_name){$q.serviceName=$tr.service_name};if($n.flow){$q.flow=$n.flow}
 if($tls.reality.enabled){if(-not $tls.reality.public_key){return $null};$q.security="reality";$q.pbk=$tls.reality.public_key;if($tls.reality.short_id){$q.sid=$tls.reality.short_id};if($tls.utls.fingerprint){$q.fp=$tls.utls.fingerprint}}
 elseif($tls.enabled){$q.security="tls";if($tls.utls.fingerprint){$q.fp=$tls.utls.fingerprint}}else{$q.security="none"}
 if($tls.server_name){$q.sni=$tls.server_name};if($tls.insecure){$q.allowInsecure="1"}
 $query=(@($q.Keys|ForEach-Object{(Esc $_)+"="+(Esc $q[$_])}) -join "&")
 return "vless://"+(Esc $n.uuid)+"@"+$h+":"+$p+"?"+$query+"#"+$tag
}
function Test-Proxy($n,$exe){
 $out=Build-Outbound $n;if(-not $out){return @{ok=$false;detail="Unsupported type"}}
 $port=FreePort;$cfg=@{log=@{loglevel="warning"};inbounds=@(@{listen="127.0.0.1";port=$port;protocol="socks";settings=@{auth="noauth";udp=$false}});outbounds=@($out,@{protocol="freedom";tag="direct"})}
 $dir=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString("N"));New-Item -ItemType Directory $dir|Out-Null;$proc=$null
 try{
  $file=Join-Path $dir "config.json";[IO.File]::WriteAllText($file,($cfg|ConvertTo-Json -Depth 80),(New-Object System.Text.UTF8Encoding($false)))
  $argsLine='run -c "'+$file+'"';$proc=Start-Process -FilePath $exe -ArgumentList $argsLine -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir "out.log") -RedirectStandardError (Join-Path $dir "err.log")
  Start-Sleep -Milliseconds 900;if($proc.HasExited){return @{ok=$false;detail="Xray启动失败"}}
  foreach($url in @("https://www.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204")){
   $r=& curl.exe --silent --show-error --output NUL --write-out "%{http_code}" --proxy ("socks5h://127.0.0.1:"+$port) --connect-timeout 6 --max-time $HttpTimeoutSec $url 2>&1
   if($LASTEXITCODE -eq 0 -and ([string]($r|Select-Object -Last 1)).Trim() -in @("200","204")){return @{ok=$true;detail="HTTPS通过"}}
  }
  return @{ok=$false;detail="Xray HTTPS请求失败/超时"}
 }catch{return @{ok=$false;detail=$_.Exception.Message}}
 finally{if($proc -and -not $proc.HasExited){Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue};Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue}
}
try{
 $exe=Find-Xray;Write-Host ("Xray Core: "+$exe) -ForegroundColor Cyan
 $data=Invoke-RestMethod -Uri $NodesUrl -TimeoutSec 30
 $nodes=@($data.outbounds|Where-Object{$_.type -in @("shadowsocks","vless") -and $_.server -and $_.server_port -ge 1 -and $_.server_port -le 65535})
 if($nodes.Count -eq 0){throw "候选数据中没有 VLESS/Shadowsocks 节点。"}
 $rows=[Collections.Generic.List[object]]::new();$uris=[Collections.Generic.List[string]]::new();$tcpN=0;$passN=0;$i=0
 foreach($n in $nodes){
  $i++;$name=[string]$n.tag;if(-not $name){$name=[string]$n.server+":"+$n.server_port}
  Write-Progress -Activity "Windows 本地代理检测" -Status ("{0}/{1} {2}" -f $i,$nodes.Count,$name) -PercentComplete (100*$i/$nodes.Count)
  $tcp=Tcp ([string]$n.server) ([int]$n.server_port);$ok=$false;$detail="TCP连接失败或超时"
  if($tcp){$tcpN++;$r=Test-Proxy $n $exe;$ok=[bool]$r.ok;$detail=[string]$r.detail;if($ok){$passN++;$uri=Build-Uri $n;if($uri){$uris.Add($uri)}}}
  $rows.Add([pscustomobject]@{tag=$name;type=$n.type;server=$n.server;port=$n.server_port;tcp_reachable=$tcp;xray_https_pass=$ok;detail=$detail})
  $state=if($ok){"Xray HTTPS通过"}elseif($tcp){"TCP通但代理失败"}else{"TCP不可达"};Write-Host ("[{0}/{1}] {2}: {3}" -f $i,$nodes.Count,$name,$state)
 }
 Write-Progress -Activity "Windows 本地代理检测" -Completed
 New-Item -ItemType Directory -Path $OutputDirectory -Force|Out-Null
 $rows|Export-Csv (Join-Path $OutputDirectory "local-test-report.csv") -NoTypeInformation -Encoding UTF8
 $rows|ConvertTo-Json -Depth 20|Set-Content (Join-Path $OutputDirectory "local-test-report.json") -Encoding UTF8
 $b64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($uris -join [Environment]::NewLine)))
 Set-Content (Join-Path $OutputDirectory "v2rayn-local.txt") $b64 -Encoding ASCII
 Write-Host ("候选 {0}；TCP可达 {1}；Xray HTTPS通过 {2}" -f $nodes.Count,$tcpN,$passN) -ForegroundColor Cyan
 Write-Host ("订阅："+(Join-Path $OutputDirectory "v2rayn-local.txt"))
 Write-Host ("报告："+(Join-Path $OutputDirectory "local-test-report.csv"))
 Write-Host "所有结果仅保存在本机，不会上传 GitHub。"
 if($passN -eq 0){Write-Warning "没有节点通过本地 HTTPS 验证，订阅为空，不会把仅 TCP 可达节点误报为可用。"}
}catch{Write-Error $_;exit 1}
