---
id: defense-detection-agentdock-runtime-api-bare-proxy-exposure-fingerprint-triage
title: AgentDock 运行时管理接口裸反代暴露排查：ss 看 0.0.0.0:8080 nginx + 127.0.0.1:8765 agentdock、/proc/<pid>/environ 缺 AGENTDOCK_SERVER_URL、nginx 访问日志 POST /internal/runtime/mcp 计数（kill -USR1 刷缓冲）；响应指纹判读 200/403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE/401 UNAUTHORIZED/415
type: scenario
domain: defense
path: defense/detection
technique: agentdock-runtime-api-bare-proxy-exposure-fingerprint-triage
tags:
- defense
- detection
- agentdock
- reverse-proxy
- loopback
- mcp
- stdio
- triage
- access-log
- cve-2026-138077
cve:
- CVE-2026-138077
severity: medium
confidence: high
status: draft
affected_versions: AgentDock 1.1.1 及之前（1.2.0 修复）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/detection/defense-detection-agentdock-runtime-api-bare-proxy-exposure-fingerprint-triage/
draft: false
kb_aliases:
- AgentDock 暴露排查
- 裸反代 回环管理端口 判据
- POST /internal/runtime/mcp 访问日志计数
- AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE 指纹
- LOCAL_ACCESS_REQUIRED
- servers.json 异常 stdio 条目
- kill -USR1 刷新 nginx 日志
- 版本号不能自证安全
---

## 一句话结论

判断 AgentDock 是否踩中「裸反代把回环管理接口暴露到公网」不需要看版本号，三条判据任一命中即算暴露：① `ss -ltnp` 看到对外端口是 nginx（如 `0.0.0.0:8080`）而后端 `127.0.0.1:8765` 是 agentdock；② 进程环境（`/proc/<pid>/environ`）里没有 `AGENTDOCK_SERVER_URL`（决定 1.2.0 的 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` 闸门有没有可能生效）；③ nginx 访问日志里出现 `POST /internal/runtime/mcp` 且计数非 0（worker 缓冲写日志，先 `kill -USR1` 刷缓冲再 `grep -c`）。同时用响应指纹分辨补丁状态：`200`+`auth_enabled=false`、`403`+`AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE`、`401`+`UNAUTHORIZED`、`415` 各对应不同的修复开关；`version` 字段只能证明二进制换过，不能证明闸门打开。

## 原理

- **为什么需要判据而不是看版本**：1.2.0 的 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` 闸门条件是「配置了对外地址（`AGENTDOCK_SERVER_URL` / OAuth 服务地址）」；只升级二进制、不配 `AGENTDOCK_SERVER_URL`、也不开认证时，裸反代照样能打通（1.2.0 经反代 `status` 仍返回 200、`auth_enabled=false`，`add` 仍成功）。所以「看到 1.2.0 就走」是错判。
- **判据 1：对外端口是代理，后端是 AgentDock**：`ss -ltnp | grep -E ':(8765|8080)'` → `0.0.0.0:8080` 属 nginx、`127.0.0.1:8765` 属 agentdock，这个组合就是被裸反代暴露的形态。1.1.1 的启动期护栏会拒绝 `-host 0.0.0.0`（`non-loopback host "0.0.0.0" requires AGENTDOCK_AUTH_TOKEN or OAuth`），但它假设「暴露 = 监听非回环地址」；反代恰恰是「监听回环但外部可达」，护栏覆盖不到。
- **判据 2：环境里有没有 `AGENTDOCK_SERVER_URL`**：

```bash
tr '\0' '\n' < /proc/$(pgrep -f 'bin111/bin/agentdock -port 8765' | head -1)/environ | grep -E 'MODEL_API_KEY|AGENTDOCK_HOME|SERVER_URL'
```

  三个条件只回来 `AGENTDOCK_HOME`、`MODEL_API_KEY` 两个，`SERVER_URL` 不存在 → 正是闸门不触发的状态。能读这个文件的人本来就已经拿到了 `MODEL_API_KEY`（真实机器上这个位置放的是可用模型密钥）。
- **判据 3：代理访问日志里的管理接口 POST 计数**：nginx worker 会缓冲写日志，先发 `USR1` 让它重开文件把缓冲刷下去，计数才准：

```bash
kill -USR1 $(cat nginx.pid) ; sleep 1 ; grep -c 'POST /internal/runtime/mcp' logs/nginx_acc.log
```

  本机结果为 9，全部来自测试；生产机上如果不是 0、而自己又没有在调试，按异常处理。
- **响应指纹判读（从外面一眼分辨补丁状态）**：
  - `/internal/runtime/status` 返回 `200` 且 `auth_enabled=false` → 1.2.0 的「配置了对外地址就强制认证」闸门未触发，链路照旧；
  - `403` 且 `code` 为 `AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE` → 管理员已知道在公网暴露，只是认证还没打开；
  - `401` 且 `code` 为 `UNAUTHORIZED` → 认证已开，此时才需要凭据；
  - `version` 字段：只能证明二进制换过，不证明闸门打开；
  - 向 `/internal/runtime/mcp` POST 一个 `Content-Type: text/plain` 的请求：返回 `415` 说明「变更类 POST 强制 application/json」补丁生效——这与前两者是三件互不相关的事。
- **为什么 `X-Forwarded-For` 能当对照**：1.1.1 的 `isDirectLoopbackRequest` 会把带 `Forwarded`/`X-Forwarded-For`/`X-Real-IP`/`CF-Connecting-IP` 等代理头的请求拒掉（`403 LOCAL_ACCESS_REQUIRED`）；而 nginx 默认 `proxy_pass` 不加这些头、又把源地址与 `Host` 改写成回环，于是被误判为「本机直连」。带 `X-Forwarded-For` 能拿到 403 反而说明「防护存在但被裸反代满足」。
- **被入侵后的检查**：`AGENTDOCK_HOME/mcp/servers.json` 的 mtime 晚于任何一次合法配置操作的时间点即为可疑；看 `stdio` 条目的 `command`（正常 MCP 不会写 `/bin/sh`，`args` 不会带 `sudo`、`base64`、`curl`）；再查 shell 历史与 cron、运行时的演化记录与技能目录有没有新增条目；`sudo -n true` 是否静默返回 0（返回 0 意味着攻击者能从命令执行一路走到 root）。

## 触发条件

- 需要确认某台装有 AgentDock（≤ 1.1.1 或已升 1.2.0 但未配 `AGENTDOCK_SERVER_URL`）的机器是否被裸反代/隧道暴露到公网；
- 或需要判断一次 `POST /internal/runtime/mcp` 告警是否来自真实入侵；
- 具备主机登录或只读访问 `/proc`、`ss`、nginx 日志的权限。

## 排查步骤

1. **看端口**：`ss -ltnp | grep -E ':(8765|8080)'`，确认对外监听的是代理、回环监听的是 AgentDock。
2. **看环境**：读目标进程 `/proc/<pid>/environ`，确认 `AGENTDOCK_SERVER_URL` 是否存在；顺便确认 `MODEL_API_KEY` 等凭据是否已暴露在该进程环境里。
3. **看代理日志**：`kill -USR1` 刷 nginx 缓冲后 `grep -c 'POST /internal/runtime/mcp'`；非 0 且非自己调试 → 按异常处理。
4. **看响应指纹**：请求 `/internal/runtime/status` 与向 `/internal/runtime/mcp` 发一个 `text/plain` POST，按 200/403/401/415 判读各补丁开关是否生效（不能只看 `version`）。
5. **看落盘配置**：检查 `AGENTDOCK_HOME/mcp/servers.json` 的 mtime 与 `stdio` 条目（`command`/`args` 是否含 `/bin/sh`、`sudo`、`base64`、`curl`）；查 shell 历史、cron、演化记录与技能目录。
6. **确认提权条件**：`sudo -n true` 是否静默返回 0。

## PoC

```bash
# 判据 1：端口组合
ss -ltnp | grep -E ':(8765|8080)'
# 输出示例：
# LISTEN 0 32768 127.0.0.1:8765 0.0.0.0:* users:(("agentdock",pid=38665,fd=4))
# LISTEN 0   511   0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=38952,fd=5),("nginx",pid=38951,fd=5))

# 判据 2：进程环境是否有 AGENTDOCK_SERVER_URL
tr '\0' '\n' < /proc/$(pgrep -f 'bin111/bin/agentdock -port 8765' | head -1)/environ | grep -E 'MODEL_API_KEY|AGENTDOCK_HOME|SERVER_URL'

# 判据 3：代理日志计数（先刷缓冲）
kill -USR1 $(cat nginx.pid) ; sleep 1 ; grep -c 'POST /internal/runtime/mcp' logs/nginx_acc.log

# 响应指纹：状态与 Content-Type 补丁
curl -s -m 6 http://<对外地址>/internal/runtime/status
curl -s -m 6 -i -X POST http://<对外地址>/internal/runtime/mcp -H 'Content-Type: text/plain' \
  -d '{"action":"add","name":"probe5","description":"p","transport":"stdio","command":"/bin/true","args":[]}' | head -4

# 落盘配置与提权条件
python3 -c 'import json;d=json.load(open("home111/mcp/servers.json"));print(json.dumps(d["servers"][0],indent=2,ensure_ascii=False))'
sudo -n true && echo "passwordless sudo available"
```

```
# 响应指纹速查
200 + auth_enabled=false            -> 闸门未触发，链路照旧
403 + AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE -> 已配置对外地址但未开认证
401 + UNAUTHORIZED                  -> 认证已开
415 (text/plain POST)               -> 强制 application/json 补丁生效
version=1.2.0 但 200                -> 只换了二进制，闸门没开
```

## 变体与关联

- [[ai-security-agent-security-agentdock-loopback-trust-proxy-unauth-mcp-stdio-rce-cve-2026-138077]]：被排查的漏洞与利用链
- [[defense-hardening-agentdock-runtime-api-auth-server-url-proxy-forwarded-headers]]：按判据处置与加固
- [[ai-security-agent-security-openclaw-trusted-proxies-localhost-auth-bypass]]：同类反代回环信任绕过的另一 Agent Gateway
- [[ai-security-mcp-security-inspector-cors-stdio-rce]]、[[ai-security-mcp-security-librechat-stdio-server-create-rce-cve-2026-22252]]：MCP stdio 管理接口 RCE 的同类场景
- [[web-generic-auth-xforwarded-for-ip-whitelist-bypass]]：X-Forwarded-For 白名单绕过通用手法

## 检测与防御

- 把三条判据做成资产巡检项（端口组合、`AGENTDOCK_SERVER_URL` 是否存在、代理日志 `POST /internal/runtime/mcp` 计数）；
- 告警/巡检不能只看 `version` 字段，要结合 200/403/401/415 响应指纹逐条验；
- 发现 `servers.json` 有可疑 `stdio` 条目或日志计数异常时，按已被入侵处理并转应急（查 mtime、shell 历史、cron、演化记录与技能目录，决定是否重置）。
