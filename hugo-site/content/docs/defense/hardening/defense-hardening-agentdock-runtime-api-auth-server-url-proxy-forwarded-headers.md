---
id: defense-hardening-agentdock-runtime-api-auth-server-url-proxy-forwarded-headers
title: AgentDock 1.2.0 修复机制与加固：升级≠安全（不配 AGENTDOCK_SERVER_URL 仍被裸反代打穿）；开 AGENTDOCK_AUTH_TOKEN 或 OAuth + 把 AGENTDOCK_SERVER_URL 配成真实对外地址让 403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE 生效；代理层注入 X-Forwarded-For/Forwarded 并校验 Host/Origin；servers.json 查 stdio 条目；不用免密 sudo 账号运行
type: scenario
domain: defense
path: defense/hardening
technique: agentdock-runtime-api-auth-server-url-proxy-forwarded-headers-hardening
tags:
- defense
- hardening
- agentdock
- reverse-proxy
- auth
- mcp
- stdio
- cve-2026-138077
cve:
- CVE-2026-138077
severity: medium
confidence: high
status: draft
affected_versions: AgentDock 1.1.1 及之前（1.2.0 修复）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/hardening/defense-hardening-agentdock-runtime-api-auth-server-url-proxy-forwarded-headers/
draft: false
kb_aliases:
- AgentDock 1.2.0 加固
- 升级不等于安全
- AGENTDOCK_SERVER_URL 闸门
- AGENTDOCK_AUTH_TOKEN
- AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE
- 反代注入 X-Forwarded-For
- 415 Unsupported Media Type 修复
- servers.json stdio 检查
---

## 一句话结论

CVE-2026-138077 的修复分三处（1.2.0，补丁 69cc02fa）：变更类 POST 强制 `application/json`（否则 415）、配置了对外地址而认证未开时未认证请求一律 `403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE`（只看配置不看来源）、认证分支新增 Host/Origin 校验并收紧代理头拒绝逻辑——但**升级本身不等于安全**：不配 `AGENTDOCK_SERVER_URL` 也不开认证时，裸反代照样打穿 1.2.0。正确加固是：开 `AGENTDOCK_AUTH_TOKEN` 或 OAuth + 把 `AGENTDOCK_SERVER_URL` 配成真实对外地址，再从外面请求 `/internal/runtime/status` 拿到 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` 才算生效；代理层主动注入 `X-Forwarded-For`/`X-Forwarded-Proto`/`Forwarded` 并校验 `Host` 与 `Origin`；检查 `servers.json` 里有无不认识的 `stdio` 条目；不要用带免密 sudo 的账号或日常登录账号跑 AgentDock。

## 原理

- **补丁三处（1.2.0）**：
  1. **强制 JSON Content-Type**：v1.1.1 对请求体类型随意，`Content-Type: text/plain` 也能提交 `add`；1.2.0 在同一路径强校验，非 JSON 类型直接 `415 Unsupported Media Type`。这一条挡的是「简单跨站请求」：浏览器在 `text/plain` 下不发预检，页面里一个 form 就能打过去；强制 JSON 后跨站要走 CORS 预检。
  2. **配置了公网地址就强制认证**（最关键）：修复后处理器新增判断——配置里填了对外可达地址（`AGENTDOCK_SERVER_URL` / OAuth 服务地址）而认证未开 → 未认证的运行时请求一律拒绝，返回 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE`（403）。这道闸门不看请求从哪来，只看配置，所以挂在反代后面从外部打同样拦下；启动日志还会打一条安全告警。认证分支另新增 `validateRuntimeRequestOriginAndHost` 校验 Host 与 Origin，并收紧 `isDirectLoopbackRequest` 对代理转发头的拒绝逻辑。
  3. **启动护栏没覆盖反代**：1.1.1 会拒绝 `-host 0.0.0.0`（`non-loopback host "0.0.0.0" requires AGENTDOCK_AUTH_TOKEN or OAuth`），它假设「暴露 = 监听非回环地址」；反代是「监听回环但外部可达」，护栏因此没覆盖到——这也是 6.2 把判据从「监听地址」改成「配置里写明的对外地址」的原因。
- **升级≠安全**：只把二进制换成 1.2.0、不配 `AGENTDOCK_SERVER_URL`、也不开认证，裸 nginx 反代依然能打通：`status` 返回 200、`auth_enabled=false`、`version=1.2.0`，`add` 依然成功。修复版本给的是机制，机制要人去开。
- **响应指纹**：`/internal/runtime/status`：`200` 且 `auth_enabled=false` → 6.2 未触发；`403` 且 `code=AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` → 已知道暴露但认证未开；`401` 且 `code=UNAUTHORIZED` → 认证已开；`version` 只证明二进制换过；向 `/internal/runtime/mcp` POST `text/plain` 返回 `415` 说明 6.1 生效——三件事互不相关，守方不能靠版本号自证安全，得逐条验。
- **为什么还要代理层配合**：在代理层注入 `X-Forwarded-For`、`X-Forwarded-Proto`、`Forwarded` 并校验 `Host` 与 `Origin`，不会让漏洞消失，但能让「请求不是本机来的」这个事实不被抹掉，也方便在日志里分辨来源（1.1.1 的 `isDirectLoopbackRequest` 见到这些代理头就会拒绝）。
- **落盘配置与账号**：`AGENTDOCK_HOME/mcp/servers.json` 的 `stdio` 条目 `command` 正常不会是 `/bin/sh`、`args` 不会带 `sudo`/`base64`/`curl`；AgentDock 不要用带免密 sudo 的账号（`sudo -n true` 静默返回 0 即危险）或日常登录账号运行。
- **已暴露过则按已被入侵处理**：查 `servers.json` 的 mtime（晚于任何一次合法配置操作的时间点即可疑）、shell 历史与 cron、运行时的演化记录与技能目录新增条目，再决定是否重置。

## 触发条件

- 部署了 AgentDock（≤ 1.1.1，或已升 1.2.0 但未配 `AGENTDOCK_SERVER_URL` / 未开认证）；
- 运行时经反向代理、公网隧道或端口映射对外可达；
- 需要给现有部署做修复/加固，或评估「升级是否已经够」。

## 加固步骤

1. **不要用裸反代暴露 127.0.0.1 管理端口**：确实要远程用，开 `AGENTDOCK_AUTH_TOKEN` 或 OAuth，并把 `AGENTDOCK_SERVER_URL` 配成真实对外地址（OAuth 服务地址同理）。
2. **验证闸门生效**：配完从外面再请求一次 `/internal/runtime/status`，拿到 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` 才算生效；仍是 200 就说明没配对。
3. **代理层配合**：在 nginx 侧主动注入 `X-Forwarded-For`、`X-Forwarded-Proto`、`Forwarded`，并校验 `Host` 与 `Origin`。
4. **升级到 1.2.0 及以上**：同时检查 `AGENTDOCK_HOME/mcp/servers.json` 有没有不认识的 `stdio` 条目（`command` 是否 `/bin/sh`、`args` 是否带 `sudo`/`base64`/`curl`）。
5. **账号降权**：不要用带免密 sudo 的账号跑 AgentDock，也不要用日常登录账号跑；判据是 `sudo -n true` 是否静默返回 0。
6. **若曾对外暴露**：按已被入侵处理——查 `servers.json` 的 mtime、shell 历史与 cron、运行时的演化记录与技能目录里有没有新增条目，再决定是否重置。

## PoC

```nginx
# 反代侧：注入转发头，让「请求不是本机来的」不被抹掉（并配合 Host/Origin 校验）
location / {
    proxy_pass http://127.0.0.1:8765;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Forwarded "for=$remote_addr;proto=$scheme";
}
```

```bash
# 1) 带认证 + 对外地址启动（示意）
AGENTDOCK_HOME=$PWD/home AGENTDOCK_AUTH_TOKEN='<随机长 token>' \
AGENTDOCK_SERVER_URL='https://<真实对外地址>' \
  ./bin120/bin/agentdock -port 8765 -host 127.0.0.1
# 2) 从外面验证闸门生效：期望 403 + AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE
curl -s -m 6 -i http://<对外地址>/internal/runtime/status | head -5
# 3) 检查落盘配置里的 stdio 条目
python3 -c 'import json;d=json.load(open("home/mcp/servers.json"));print([s for s in d["servers"] if s.get("transport")=="stdio"])'
# 4) 检查运行账号是否免密 sudo
sudo -n true && echo "passwordless sudo available"
```

## 变体与关联

- [[ai-security-agent-security-agentdock-loopback-trust-proxy-unauth-mcp-stdio-rce-cve-2026-138077]]：被修复的漏洞与利用链
- [[defense-detection-agentdock-runtime-api-bare-proxy-exposure-fingerprint-triage]]：暴露排查与响应指纹判读
- [[ai-security-agent-security-openclaw-trusted-proxies-localhost-auth-bypass]]：同类反代回环信任绕过的另一 Agent Gateway（trustedProxies 配置）
- [[web-generic-auth-xforwarded-for-ip-whitelist-bypass]]、[[web-generic-auth-forward-proxy-loopback-xff-whitelist-bypass]]：回环/代理头信任类通用 Web 绕过
- [[ai-security-mcp-security-librechat-stdio-server-create-rce-cve-2026-22252]]：MCP stdio 注册授权缺陷的同类场景

## 检测与防御

- 把「升级 + 开认证 + 配 `AGENTDOCK_SERVER_URL` + 代理注入转发头」作为一组变更同时落地，并保留验证步骤（403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE）；
- 巡检 `servers.json` 的 `stdio` 条目与 mtime；审计代理日志 `POST /internal/runtime/mcp`；
- 监控运行时账号的 `sudo -n true` 结果与登录历史。
