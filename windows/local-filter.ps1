#requires -Version 5.1
[CmdletBinding()]
param([string]$XrayPath="",[string]$NodesUrl="https://huage9.github.io/github-free-proxy-hub/tested-nodes.json",[int]$TcpTimeoutMs=3500,[int]$HttpTimeoutSec=12,[string]$OutputDirectory=$PSScriptRoot)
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
function Test-Shadowsocks($n,[string]$exe){
 $port=Free-Port
 $outbound=@{protocol="shadowsocks";settings=@{address=[string]$n.server;port=[int]$n.server_port;method=[string]$n.method;password=[string]$n.password}}
 $cfg=@{log=@{loglevel="warning"};inbounds=@(@{listen="127.0.0.1";port=$port;protocol="socks";settings=@{auth="noauth";udp=$false}});outbounds=@($outbound,@{protocol="freedom";tag="direct"})}
 $dir=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString("N"));New-Item -ItemType Directory -Path $dir|Out-Null
 $proc=$null
 try{
  $cfgFile=Join-Path $dir "config.json";$json=ConvertTo-Json -InputObject $cfg -Depth 40
  [IO.File]::WriteAllText($cfgFile,$json,(New-Object System.Text.UTF8Encoding($false)))
  $argsLine='run -c "'+$cfgFile+'"'
  $proc=Start-Process -FilePath $exe -ArgumentList $argsLine -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir "stdout.log") -RedirectStandardError (Join-Path $dir "stderr.log")
  Start-Sleep -Milliseconds 900
  if($proc.HasExited){$err="";$ef=Join-Path $dir "stderr.log";if(Test-Path $ef){$err=[IO.File]::ReadAllText($ef)};return @{ok=$false;detail=("Xray startup failed: "+$err)}}
  $curl=Get-Command curl.exe -ErrorAction SilentlyContinue;if(-not $curl){return @{ok=$false;detail="curl.exe not found"}}
  $proxy="socks5h://127.0.0.1:"+$port
  foreach($url in @("https://www.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204")){
   $result=& $curl.Source --silent --show-error --output NUL --write-out "%{http_code}" --proxy $proxy --connect-timeout 6 --max-time $HttpTimeoutSec $url 2>&1
   $code=[string]($result|Select-Object -Last 1)
   if($LASTEXITCODE -eq 0 -and $code.Trim() -in @("200","204")){return @{ok=$true;detail=("HTTP "+$code.Trim())}}
  }
  return @{ok=$false;detail="Xray HTTPS request failed or timed out"}
 }catch{return @{ok=$false;detail=$_.Exception.Message}}
 finally{if($proc -and -not $proc.HasExited){Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue};Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue}
}
function Make-ShareUri($n){
 $plain=[string]$n.method+":"+[string]$n.password
 $enc=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain)).TrimEnd("=").Replace("+","-").Replace("/","_")
 $tag=[Uri]::EscapeDataString([string]$n.tag)
 return "ss://"+$enc+"@"+[string]$n.server+":"+[int]$n.server_port+"#"+$tag
}
try{
 $xray=Find-Xray;Write-Host ("Using Xray Core: "+$xray);Write-Host "Downloading candidate nodes..."
 $data=Invoke-RestMethod -Uri $NodesUrl -TimeoutSec 30
 $nodes=@($data.outbounds|Where-Object{$_.type -eq "shadowsocks" -and $_.server -and $_.server_port -ge 1 -and $_.server_port -le 65535 -and $_.method -and ($null -ne $_.password)})
 if($nodes.Count -eq 0){throw "No supported Shadowsocks nodes found in tested-nodes.json."}
 $rows=New-Object System.Collections.Generic.List[object];$uris=New-Object System.Collections.Generic.List[string]
 $tcpCount=0;$passCount=0;$i=0
 foreach($n in $nodes){
  $i++;$name=[string]$n.tag;if(-not $name){$name=[string]$n.server+":"+[string]$n.server_port}
  Write-Progress -Activity "Testing local proxy nodes" -Status ($i.ToString()+"/"+$nodes.Count+" "+$name) -PercentComplete (100*$i/$nodes.Count)
  $tcp=Test-Tcp ([string]$n.server) ([int]$n.server_port);$ok=$false;$detail="TCP connection failed or timed out"
  if($tcp){$tcpCount++;$r=Test-Shadowsocks $n $xray;$ok=[bool]$r.ok;$detail=[string]$r.detail;if($ok){$passCount++;$uris.Add((Make-ShareUri $n))}}
  $rows.Add([pscustomobject]@{tag=$name;type=[string]$n.type;server=[string]$n.server;port=[int]$n.server_port;tcp_reachable=$tcp;xray_https_pass=$ok;detail=$detail})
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
 Write-Host "";Write-Host ("Candidates: "+$nodes.Count+"; TCP reachable: "+$tcpCount+"; Xray HTTPS passed: "+$passCount)
 Write-Host ("Subscription: "+$subPath);Write-Host ("Report: "+$csvPath)
 Write-Host "Results are saved locally only; nothing is uploaded to GitHub."
 if($passCount -eq 0){Write-Warning "No node passed local HTTPS validation. An empty subscription was generated."}
}catch{Write-Error $_;exit 1}
