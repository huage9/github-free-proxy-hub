# Windows 本地节点检测

此脚本在你的 Windows 网络中下载候选节点，先测试 TCP，再对 TCP 可达的 Shadowsocks/VLESS 节点启动本机 Xray Core，通过 SOCKS5 访问 HTTPS 测试地址。只有 HTTPS 测试通过的节点才写入本地订阅。检测报告不会上传 GitHub。

## 使用方法

1. 下载并解压仓库 ZIP：https://github.com/huage9/github-free-proxy-hub/archive/refs/heads/main.zip
2. 确认电脑已安装 v2rayN。脚本会尝试自动查找 xray.exe。
3. 在 PowerShell 进入解压目录，运行：

   Set-ExecutionPolicy -Scope Process Bypass
   .\\windows\\local-filter.ps1

4. 如自动查找失败，指定 Xray 路径：

   .\\windows\\local-filter.ps1 -XrayPath "C:\\v2rayN目录\\bin\\xray.exe"

## 输出

脚本在 windows 文件夹生成：
- v2rayn-local.txt：通过本机 Xray HTTPS 测试的分享链接（Base64）。
- local-test-report.csv：可用 Excel 打开。
- local-test-report.json：完整检测报告。

在 v2rayN 中使用“从剪贴板导入分享链接”或本地文件导入功能；也可打开订阅文件，复制完整 Base64 内容后从剪贴板导入。

## 结果说明

- tcp_reachable=False：当前 Windows 网络无法与节点端口建立 TCP 连接。
- TCP 为 True、xray_https_pass=False：端口可连接，但代理协议、认证、TLS 或转发验证失败。
- xray_https_pass=True：本机 Xray 已经通过该节点访问 HTTPS 测试地址，不保证所有网站都可访问。

当前脚本验证 Shadowsocks 和 VLESS。VMess、Trojan、Hysteria2、TUIC、SSR、AnyTLS 不在当前版本范围内。如果所有节点 TCP 均失败，订阅会为空，报告仍保留失败原因。可分别在家庭宽带和手机热点运行并比较。
