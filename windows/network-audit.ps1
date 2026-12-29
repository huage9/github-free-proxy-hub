#requires -Version 5.1
[CmdletBinding()]
param(
  [string]$NodesUrl="https://huage9.github.io/github-free-proxy-hub/tested-nodes.json",
  [int]$TcpTimeoutMs=8000,
  [string]$OutputDirectory=$PSScriptRoot
)
$ErrorActionPreference="Stop"
$ProgressPreference="SilentlyContinue"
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
$data=Invoke-RestMethod -Uri $NodesUrl -TimeoutSec 45
$nodes=@($data.outbounds|Where-Object{$_.type -in @("shadowsocks","vless","vmess","trojan") -and $_.server -and $_.server_port -gt 0 -and $_._xray_test.result -eq "pass"})
if($nodes.Count -eq 0){throw "No cloud-Xray-passed Xray-compatible nodes found."}
$results=foreach($n in $nodes){
  $tcp=Test-Tcp ([string]$n.server) ([int]$n.server_port)
  [pscustomobject]@{
    tag=[string]$n.tag;type=[string]$n.type;server=[string]$n.server;port=[int]$n.server_port
    config_sha256=Get-Fingerprint $n
    tcp_reachable=$tcp
    tcp_detail=$(if($tcp){"connected"}else{"connect timeout or failure"})
    xray_test_attempted=$false
    xray_https_pass=$null
    xray_https_detail="Not run by this TCP-only companion script; do not interpret as Xray failure"
  }
}
if(-not(Test-Path $OutputDirectory)){New-Item -ItemType Directory -Path $OutputDirectory -Force|Out-Null}
$path=Join-Path $OutputDirectory "local-network-audit.csv"
$results|Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
Write-Host "Candidates: $($results.Count); TCP passed: $( @($results|Where-Object tcp_reachable).Count )"
Write-Host "Report: $path"
Write-Host "No source nodes or subscription files were modified."
