# mi-health-worker

零服务器成本、运行在 **Cloudflare Workers 免费版** 上的国行小米运动健康（Mi Fitness / `com.mi.health`）**MCP & REST 中转服务**。无需卸载官方小米运动健康 App，即可让 Meta Muse、Claude、ChatGPT 等支持 MCP 的 AI 助理按需查询心率、血氧、睡眠、步数与运动记录。

- **零第三方运行时依赖**：单文件 ESM Worker（`src/worker.js`）+ 零依赖 Python 3 本地扫码脚本（`scripts/login_local.py`）。
- **安全边界**：外连域名白名单仅允许小米官方域名（`account.xiaomi.com`、`sts-hlth.io.mi.com`、`hlth.io.mi.com`）；所有数据与会话接口强制鉴权，凭据仅存于你自己的 Cloudflare Secrets 与 KV。
- **致谢与许可**：协议实现参考 [Zhou-Ruichen/mi-health-mcp](https://github.com/Zhou-Ruichen/mi-health-mcp) 与 [Misty02600/mi-fitness-python](https://github.com/Misty02600/mi-fitness-python)，沿用 **GPL-3.0** 许可证。

---

## 快速部署（Cloudflare 免费版）

1. **克隆仓库并创建 KV 命名空间**
   ```bash
   git clone https://github.com/error404e2/mi-health-worker.git
   cd mi-health-worker
   npx wrangler login
   npx wrangler kv namespace create MI_HEALTH_KV
   ```
   将输出中的 KV `id` 填入 `wrangler.toml` 的 `id = "<YOUR_KV_NAMESPACE_ID>"`。

2. **设置访问令牌并部署**
   ```bash
   # 生成一个随机 32 字节令牌作为 AUTH_TOKEN
   npx wrangler secret put AUTH_TOKEN
   npx wrangler deploy
   ```

3. **本地国内 IP 扫码登录（绕过海外边缘节点异地风控）**
   ```bash
   python3 scripts/login_local.py
   ```
   脚本在小米扫码阶段自动绕过系统代理走国内直连，换取会话后自动通过系统代理推送到你的 Cloudflare Worker。如需隔离小米主账号，推荐使用**小米小号 + 亲友共享**方式扫码。

---

## 接口与 MCP 工具

- `GET /health`：公开健康检查。
- `POST /mcp`：Streamable HTTP MCP 入口（支持 `Authorization: Bearer <AUTH_TOKEN>`、`X-API-Key` 等请求头）。
- `GET /api/latest`：快捷只读 JSON 接口（需鉴权，可选 `?target=relative&relative_uid=<uid>`）。
- `POST /api/session`：本地脚本写入小米会话接口（需鉴权）。

### 内置 MCP 工具（10 个）
- **登录管理**：`health_login_start`、`health_login_poll`、`health_me`
- **健康数据**：`health_latest`、`health_heart`、`health_sleep`、`health_steps`、`health_spo2`、`health_workouts`、`health_relatives`
