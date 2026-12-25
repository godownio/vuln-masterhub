---
title: WebSocket
weight: 1
---

# WebSocket

## 这层是什么

跨站 WebSocket 劫持、认证与消息注入。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [browser-tools-mcp /extension-ws 无 Origin 校验 CSWSH 替换 Chrome 扩展连接，经 fullPath 拼接 AppleScript 命令注入 RCE](web-generic-websocket-browser-tools-mcp-cswsh-osascript-rce/) | verified | high | 2026-11-06 |
| [Cloud CLI（Claude Code UI）WebSocket Shell 命令注入：默认 JWT 密钥伪造 + projectPath/initialCommand 直拼 bash（CVE-2026-31975）](web-generic-websocket-claudecodeui-ws-shell-command-injection/) | verified | high | 2026-11-06 |
| [Dokploy v0.26.6 修复遗漏 /docker-container-logs：tail/since 未校验导致 WebSocket 命令注入](web-generic-websocket-dokploy-container-logs-tail-since-injection/) | verified | high | 2026-11-05 |
| [Dokploy 容器终端 WebSocket 的 containerId/activeWay 直拼 shell：认证用户经 docker.sock 逃逸到宿主机（CVE-2026-24841）](web-generic-websocket-dokploy-container-terminal-command-injection/) | verified | high | 2026-11-05 |
| [Socket.io 强制 HTTP 轮询降级：Burp 匹配替换改写 socket.io.js 的 transports 默认值（字面量版 + 正则版覆盖应用显式传参），把 WS 消息变成可 Repeater/Intruder/Scanner 的 HTTP 请求](web-generic-websocket-socketio-force-polling-transport-match-replace/) | verified | high | 2026-12-20 |
| [Vite 开发服务器 WebSocket 免 Origin 免 Token 调用 fetchModule 任意文件读取（CVE-2026-39363）](web-generic-websocket-vite-invoke-fetchmodule-file-read/) | verified | high | 2026-11-05 |
| [VMware Fusion amsrv 本地 WebSocket 无鉴权跨站访问：menu.refresh 枚举 VM，menu.selectIndex/menu.onAction(launchGuestApp) 在 guest 内启动任意应用（CVE-2019-5514）](web-generic-websocket-vmware-fusion-amsrv-launchguestapp-guest-rce/) | verified | high | 2026-12-17 |
| [WebSocket 升级阻断降级：按 RFC 6455 §4.1 的作废条件改 101 握手响应（101→200 OK、删 Upgrade/Connection/Sec-WebSocket-* 头），客户端必须放弃 WebSocket 连接，迫使库回退 HTTP](web-generic-websocket-upgrade-abort-rfc6455-response-match-replace/) | verified | high | 2026-12-20 |
| [WebSocket 消息篡改测试：Burp 拦截改帧打聊天 XSS，sqlmap 直连 ws 或 HTTP→WS 中转让注入工具可用](web-generic-websocket-message-tamper-xss-sqli/) | verified | high | 2026-11-15 |
| [WebSocket 计分游戏把惩罚做成“下发 error 帧、等客户端回传确认才回滚”：拦截丢弃 error 帧即可保留越界分数并触发奖励](web-generic-websocket-score-penalty-client-ack-drop/) | verified | medium | 2026-12-13 |
| [某即时通讯 Web 端 E2EE 加密流量解密重加密与消息伪造：用 Web 端 Curve25519 私钥 + WebSocket 握手 secret 导出 HKDF/HMAC/AES-CBC 会话密钥，重编码 protobuf2 节点帧篡改 participant/fromMe/remote_resource 冒充发送者或制造群内私聊](web-generic-websocket-whatsapp-web-e2ee-decrypt-reencrypt-message-spoofing/) | verified | medium | 2026-12-21 |
| [跨站 WebSocket 劫持（CSWSH）：握手仅凭 Cookie 认证且无 CSRF Token/Origin 校验时，攻击页冒用受害者会话双向收发并外带消息](web-generic-websocket-cswsh-cookie-handshake-message-exfil/) | verified | high | 2026-11-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
