# PocketMCP v2.1.0

面向 OPPO Find X3 中国版（`PEDM00` / `arm64-v8a`）的无 Root 原生 Android MCP 服务端（MIT）。

## 3 步部署与接入

1. 在 GitHub Actions 运行 **Build PocketMCP ARM64 APK**，下载 `PocketMCP-FindX3-arm64` 产物并安装。
2. 打开 PocketMCP，填入 Cloudflare Tunnel Token（4-HA `http2`），选择权限档位并启动。
3. 客户端连接 `https://mcp.limuyo.loc.cc/mcp`（支持 OAuth 2.1 自动发现，或静态 Header `Authorization: Bearer <YOUR_ACCESS_TOKEN>`）。

## 真机避坑

- **ColorOS 保活**：开启允许完全后台行为与自启动（电池无限制），并在最近任务下拉锁定后台。
- **v2rayNG 代理**：开启 VPN/TUN 模式，分应用代理**切勿**将 PocketMCP 放进绕过名单，否则连不上 Cloudflare 边缘。

## 契约校验

```bash
python3 scripts/verify_contract.py
```
