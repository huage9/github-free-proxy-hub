# GitHub Free Proxy Hub

自动汇总公开发布的 sing-box 节点配置，去重并生成包含自动测速组的 sing-box JSON 订阅。

## 订阅地址

部署 GitHub Pages 后：
`https://huage9.github.io/github-free-proxy-hub/sing-box.json`

状态报告：
`https://huage9.github.io/github-free-proxy-hub/status.json`

## 当前来源

- Au1rxx/free-vpn-subscriptions
- Free Nodes Radar（radarhub.top）

来源可能随时变更或失效。所有节点均来自第三方公开订阅，非本项目运营或保证。

## 检测说明

- VLESS、VMess、Trojan、Shadowsocks 等 TCP 协议：构建时检查目标 TCP 端口是否可连接。
- Hysteria、Hysteria2、TUIC 等 UDP 协议：不能用 TCP 探测冒充有效性检查，会保留给 sing-box 客户端的 urltest 进行实际连通性测试。
- TCP 端口可连接不代表代理握手、登录、访问目标网站或长期可用；公共节点可能随时失效。
- 客户端的“自动选择”组每 5 分钟测试一次；GitHub Actions 计划每 30 分钟重新抓取和构建一次（GitHub 可能延迟执行）。

## GitHub Pages 设置

仓库 Settings → Pages → Build and deployment：
- Source: Deploy from a branch
- Branch: main
- Folder: /docs
- Save

## 手动运行

Actions → Update proxy subscription → Run workflow。

## 隐私与安全

本项目只读取公开订阅源，不需要你的 VPS 密码、私钥或个人订阅链接。公开免费节点由不可信第三方运营，请勿通过它们传输敏感信息。
