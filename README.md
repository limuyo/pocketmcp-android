# PocketMCP v2.0.0

零 Termux 的原生 Android MCP（Model Context Protocol）服务器。单安装包集成原生本地 MCP 引擎、4-HA Cloudflare Tunnel 内置穿透、26 项高速工具与 3 档细粒度安全权限体系，专为移动设备低延迟远程调用而设计。

## 核心能力

- **零依赖原生运行**：无需安装 Termux 或执行命令行，内置官方 `cloudflared`（`arm64-v8a`），安装 APK 即可启动服务。
- **26 项高速工具**：覆盖文件读写、目录检索、批量/并行文件操作、设备状态与剪贴板等高频场景。
- **3 档权限体系**：随时热切换运行策略，兼顾安全性与自动化效率。
  - **需要审核**：每次工具调用均触发本地确认，适合高敏感操作。
  - **文件读写**：在授权目录范围内放行文件读取与写入，适合日常资料管理。
  - **完全访问**：放行全部已启用工具，适合连续自动化工作流。

## 架构与性能亮点

| 模块 | 关键实现 | 工程收益 |
| --- | --- | --- |
| 传输层 | HTTP/1.1 Keep-Alive + `TCP_NODELAY` | 复用长连接，消除小包 Nagle 延迟 |
| 缓存层 | 内存热缓存 + 目录 TTL 缓存 | 降低重复磁盘 I/O 与元数据扫描开销 |
| 文件引擎 | 批量接口 + 协程并行处理 | 多文件读写与搜索吞吐显著提升 |
| 穿透与容错 | 4-HA Cloudflare Tunnel + 网络切换自愈 | Wi-Fi 与蜂窝网络切换时自动重建连接 |
| 凭据安全 | AndroidX Security Crypto 硬件级加密存储 | Tunnel Token 与鉴权凭据本地加密落盘 |

## 获取 APK（3 步云端构建）

无需本地安装 Android Studio，仓库内置 GitHub Actions 工作流自动拉取官方 `cloudflared-linux-arm64`、运行单元测试并打包仅含 `arm64-v8a` 的精简安装包：

1. 将本仓库推送至你的 GitHub（公开或私有均可），或直接 Fork 本仓库。
2. 进入仓库顶部的 **Actions** 页面，推送后将自动触发 **Build PocketMCP ARM64 APK**（也可点击 **Run workflow** 手动触发）。
3. 构建通过后，在任务详情页底部 **Artifacts** 下载 `PocketMCP-FindX3-arm64`，解压得到 `PocketMCP-FindX3-arm64.apk` 并传至手机安装。

## 连接 Gemini 与 MCP 客户端

### 1. 启动端侧服务

打开 PocketMCP，粘贴 Cloudflare Zero Trust 后台生成的 Tunnel Token，选择权限档位并点击 **启动**。确认本地 MCP 服务与 4-HA 隧道均处于在线状态。

### 2. Streamable HTTP 客户端配置

公网端点默认采用 MCP Streamable HTTP 协议，可直接填入 Gemini 或任意兼容 MCP 的客户端：

```json
{
  "mcpServers": {
    "pocketmcp": {
      "transport": "streamable-http",
      "url": "https://mcp.limuyo.loc.cc/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_ACCESS_TOKEN>"
      }
    }
  }
}
```

- **OAuth 2.1 / Bearer 鉴权**：服务端同时支持标准 OAuth 2.1 授权流与静态 `Authorization: Bearer <token>` 请求头；若在 Gemini 等支持 OAuth 发现的客户端中接入，直接填写端点 URL 并完成授权即可。

### 3. OPPO Find X3 / ColorOS 与 v2rayNG 运行要点

- **ColorOS 后台保活**：前往 **设置 > 应用 > 应用管理 > PocketMCP > 耗电管理**，开启 **允许完全后台行为** 与 **允许自启动**；在最近任务列表下拉锁定 PocketMCP，防止锁屏后被系统冻结。
- **v2rayNG 代理模式**：在国内网络环境下请开启 v2rayNG 的 VPN/TUN 代理模式，**不要**在分应用代理中将 PocketMCP 设为绕过代理，确保 `cloudflared` 经代理稳定连接 Cloudflare 边缘节点。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
