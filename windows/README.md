# Windows local node tester

This Windows PowerShell 5.1 tool performs a second-stage test from the user's own network. It downloads the cloud-tested candidate list, selects only nodes that passed the repository's Xray Core HTTPS test, checks TCP reachability, then runs each candidate through a local Xray SOCKS5 inbound and makes a real HTTPS request.

## Supported locally

- Shadowsocks
- VLESS (TCP, WebSocket, gRPC; TLS and Reality)
- VMess (TCP, WebSocket, gRPC; TLS)
- Trojan (TCP, WebSocket, gRPC; TLS)

Hysteria2 and TUIC are not tested or exported by this Xray-based tool because they are not Xray outbound protocols. They remain in the cloud candidate data and are not marked as local failures.

## Run

1. Download and extract the repository ZIP: https://github.com/huage9/github-free-proxy-hub/archive/refs/heads/main.zip
2. Make sure v2rayN is installed and its Xray Core is available.
3. Open Windows PowerShell in the extracted repository directory and run:

   Set-ExecutionPolicy -Scope Process Bypass
   .\windows\local-filter.ps1

4. If Xray is not found automatically, pass its full path:

   .\windows\local-filter.ps1 -XrayPath "C:\v2rayN\bin\xray.exe"

Run with TUN disabled for a physical-network test. You can run it once on home broadband and again on a mobile hotspot; each run produces a report for that network.

## Output files

- v2rayn-local.txt: Base64 subscription containing only nodes that passed local Xray HTTPS testing.
- local-test-report.csv: spreadsheet-friendly report.
- local-test-report.json: full report.

Import the Base64 content from v2rayn-local.txt into v2rayN. The reports and local subscription are saved on this PC only; they are not uploaded to GitHub.

## Result meanings

- cloud_xray_pass: the node passed Xray HTTPS testing from the GitHub-hosted runner.
- tcp_reachable: this Windows network could establish a TCP connection to the node endpoint.
- local_xray_https_pass: local Xray successfully reached an HTTPS test endpoint through the node. Only these nodes are written to v2rayn-local.txt.

Cloud pass does not guarantee reachability from a particular ISP or location. A TCP success alone is not considered a working proxy. If no node passes locally, the local subscription is empty while cloud candidate files remain unchanged.
