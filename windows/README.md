# Windows local node tester

This PowerShell 5.1-compatible script downloads the repository candidate list, checks TCP reachability from your own Windows network, then tests each reachable Shadowsocks node with your local Xray Core through SOCKS5 and an HTTPS request. Only nodes passing the local HTTPS test are written to the local subscription. Nothing is uploaded to GitHub.

## Run

1. Download and extract the repository ZIP: https://github.com/huage9/github-free-proxy-hub/archive/refs/heads/main.zip
2. Make sure v2rayN is installed. The script tries common locations for xray.exe.
3. Open Windows PowerShell in the extracted repository directory and run:

   Set-ExecutionPolicy -Scope Process Bypass
   .\windows\local-filter.ps1

4. If Xray is not found automatically, pass its full path:

   .\windows\local-filter.ps1 -XrayPath "C:\v2rayN\bin\xray.exe"

## Output files

The script creates these files in the windows directory:

- v2rayn-local.txt: Base64 subscription containing nodes that passed local Xray HTTPS testing.
- local-test-report.csv: spreadsheet-friendly report.
- local-test-report.json: full report.

Import the Base64 content from v2rayn-local.txt into v2rayN using its share-link clipboard import, or use the local-file import option if available in your v2rayN version.

## Scope and result meanings

This version locally validates Shadowsocks nodes from tested-nodes.json.

- tcp_reachable=False: this Windows network could not establish a TCP connection to the node endpoint.
- tcp_reachable=True and xray_https_pass=False: TCP connected, but the Xray proxy/HTTPS test failed.
- xray_https_pass=True: local Xray successfully reached an HTTPS test endpoint through the node. This does not guarantee every website is accessible.

If every node fails TCP, the generated subscription is empty; the CSV/JSON reports still contain the test results. You can run it separately on home broadband and a mobile hotspot to compare results.
