# GitHub Free Proxy Hub

自动聚合公开发布的 sing-box 节点，优先采用上游已经做过真实 HTTPS 代理测试或 curated/alive 筛选的订阅源，去重后生成 sing-box JSON，并由客户端从你的网络环境执行 urltest 自动选择。

## 订阅地址

- sing-box：`https://huage9.github.io/github-free-proxy-hub/sing-box.json`
- 构建状态：`https://huage9.github.io/github-free-proxy-hub/status.json`

## 来源与排序

1. Free Nodes Radar：其推荐列表说明通过代理实际加载 HTTPS 页面进行测试，测试服务器位于德国和新加坡。
2. Au1rxx：使用其 curated/alive sing-box 节点列表。

优先发布第一个来源的节点，再补充第二个来源；全局去重，最多发布 1000 个节点。两个上游聚合器本身也会从多个公开来源收集节点。

## 检测边界

- 不再把“TCP 端口能连接”误当成“代理可用”。TCP 端口开放无法证明 TLS、认证、Reality、WebSocket 或代理转发成功。
- 上游的真实测试也不等于你所在国家、运营商和设备上必然可用。最终请使用客户端中的“自动选择”组，让 sing-box 从你的本地网络每 3 分钟测试一次。
- 如果你所在网络无法访问测试目标，urltest 结果也可能不准确；可在客户端手动测速或切换测试 URL。
- 免费节点会被多人共享，可能随时失效、限速或封禁。

## 自动更新

GitHub Actions 每小时第 17、47 分触发一次（约每 30 分钟）；GitHub 可能延迟或漏跑。客户端订阅更新与节点测速是两件事：前者获取新节点，后者从本地网络筛选可连接节点。

## GitHub Pages

仓库 Settings → Pages → Build and deployment：
- Source: Deploy from a branch
- Branch: main
- Folder: /docs

## 安全提示

节点由不可信第三方运营。避免通过免费节点登录银行、邮箱、社交账号或传输敏感信息；不要安装节点运营者提供的根证书或不明客户端。
