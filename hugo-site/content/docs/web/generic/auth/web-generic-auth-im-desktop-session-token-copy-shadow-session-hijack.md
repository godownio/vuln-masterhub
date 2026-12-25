---
id: web-generic-auth-im-desktop-session-token-copy-shadow-session-hijack
title: IM 桌面客户端本地会话状态复制即影子会话：Telegram/Signal/WhatsApp 桌面把会话 token 搬到攻击机即可接管
type: scenario
domain: web
path: web/generic/auth
technique: im-desktop-session-state-copy-shadow-session-hijack
tags:
- session-hijack
- desktop
- telegram
- signal
- whatsapp
- shadow-session
- credential-theft
- talos
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1383
  verified_at: '2026-12-19T11:38:32+08:00'
  notes: 已对照原文全文核对：Talos Telegrab 复制会话 token 即 hijack、Telegram/Signal/WhatsApp 桌面三者表现（Telegram 无提示、Signal 竞争条件/跨平台/删除触发重链接、WhatsApp 弹通知但第二会话已实时可用 TALOS-2018-0643）、Sesame 协议引用均与原文一致；原文无本地图(img 为空，图均为外链未抓取)，卡片未依赖图；移动端 shadow 会话原文用可能且流程图缺失，未成卡并仅作变体合理；affected_versions 原文未给，未填正确；dedup 判 new 核实无同链；无比赛名/URL/文章ID泄漏。
url: /docs/web/generic/auth/web-generic-auth-im-desktop-session-token-copy-shadow-session-hijack/
draft: false
kb_aliases:
- Telegram 桌面会话劫持
- Signal 桌面会话劫持
- WhatsApp 桌面会话劫持
- shadow session
- TALOS-2018-0643
- 会话状态复制劫持
---

## 一句话结论

IM 桌面客户端把已登录会话状态（会话 token/密钥等本地状态）存在用户主机上；攻击者只要能读取或复制这份本地会话数据，在另一台机器用同款客户端启动即可得到一个与受害者并存的"影子会话"（shadow session）：直接读取联系人与历史消息、同步收到新消息，并可冒充受害者发言。Telegram 桌面全程无提示；Signal 桌面表现为会话竞争（仅桌面端报错）；WhatsApp 桌面会在受害者在线桌面弹通知，但第二个会话在用户做决定前就已实时可用（Talos 报告 TALOS-2018-0643）。

## 原理

- 端到端加密只保护传输与服务器不可读；客户端用来维持已认证会话的本地状态（会话 token / 密钥等）不受 E2EE 保护，应用把它的保护完全托付给操作系统账户隔离（原文总结：应用将保护委派给操作系统，Sesame 协议也写明"若攻击者获得设备秘密值，如身份私钥与会话状态，安全性受到灾难性损害"）。
- 复制这份会话数据到攻击者机器后启动客户端，客户端把它当合法登录态向服务器注册第二个会话（shadow session）。服务端的多设备/多会话并存设计通常不会让旧会话失效，于是出现两个并存会话。
- 各应用会话并存时的受害者可见性不同：
  - **Telegram 桌面**：用被盗会话信息启动后建立新会话，用户端无任何提示；用户需自行到设置里查看是否存在其他正在运行的会话（普通用户难以察觉）。
  - **Signal 桌面**：把会话劫持处理为竞争条件——攻击者用被盗会话信息启动时需先赢得会话权；用户会在桌面端看到错误提示（移动端无提示）；会话在 Mac 与 Windows 间可移植；若攻击者删除会话信息，用户启动时会收到重新链接应用的请求。
  - **WhatsApp 桌面**：唯一在打开第二个会话时通知用户的应用，但通知弹出时第二个会话已实时可用；攻击者在用户做出决定前即可访问联系人/消息并冒充回复；受害者终端设备无明显警告（仅桌面在线应用弹通知）。对应 Talos 报告 TALOS-2018-0643。
- "隐身/秘密"类功能与发送后删除，使攻击者的发言更难被受害者识别。

## 触发条件

- 能获取目标主机上 IM 桌面客户端的本地会话数据（恶意软件收集、共用或失窃电脑、备份/同步盘泄漏、云桌面镜像等）。
- 目标应用允许多端/多会话并存，不因新会话踢掉旧会话（原文测试 Telegram、Signal、WhatsApp 桌面均适用）。
- 攻击者机器可联网访问同一 IM 服务，并用同款或兼容版本客户端加载该会话状态。

## 利用步骤

1. 在受害者主机定位并复制 IM 桌面客户端的本地会话数据（原文未给文件名/路径，按各客户端版本的配置目录确认）。
2. 在攻击者机器安装同款客户端，将复制的会话数据放入对应配置位置后启动。
3. 客户端以受害者身份建立 shadow 会话：读取联系人与历史消息（原文：除本地存储信息外无需其他内容，信息是否加密无关紧要）。
4. 新消息与受害者设备同步出现在攻击者会话中；可冒充受害者发送消息，并在发送后删除以降低被发觉概率。
5. 按应用差异处理：Telegram 无需动作（用户无提示）；Signal 首次启动若遇会话竞争报错可重试/删除本地会话数据触发重新链接流程；WhatsApp 弹通知后继续操作，仍可先于用户确认读取消息。

## PoC

文章未给出可运行 PoC 代码；复现路径即：

```text
1) 从受害者主机复制 IM 桌面客户端会话数据（本地配置/登录态目录）
2) 放到攻击者机器同款客户端的对应位置，启动客户端
3) 观察：是否出现第二会话；受害者端是否有提示（Telegram 无 / Signal 仅桌面报错 / WhatsApp 桌面弹通知但第二会话已可用）
```

WhatsApp 的会话劫持报告见文章引用的 Talos 漏洞编号 TALOS-2018-0643。

## 变体与关联

- **Telegram 移动端**（原文只给思路且用"可能"、细节在外链流程图，未随文抓取，未单独成卡）：同设备同号码可共存 shadow 会话；Android 恶意 App 只需"读取短信"与"杀死后台进程"权限，在重注册验证码从 Telegram 通道回退到短信的时机制造竞态，可无用户交互创建 shadow 会话。
- 同类"本地会话/状态文件被复制即接管"：[[web-generic-auth-php-session-file-read-hijack-admin]]（PHP session 文件读取劫持）、[[cloud-cloud-iam-entra-id-session-cookie-replay]]（会话 cookie 重放）、[[web-generic-auth-logout-session-not-invalidated]]（会话不失效）。
- 防御方向：会话数据设备绑定/本地加密；会话管理页定期审查并终止陌生会话；用户开启两步验证；EDR 监控对 IM 配置目录的批量读取。

## 检测与防御

- 检测：同一 IM 账号出现来自新 IP/新设备名的会话记录；同账号多端同时在线；未知设备列表；终端上对 IM 会话/配置目录的异常读取或复制（信息窃取木马常见行为）。
- 防御：定期检查并注销不认识的会话；开启两步验证/登录提醒；勿在共用电脑保留登录态，退出时清除本地会话；企业侧以 MDM/EDR 限制凭据与会话目录访问；应用侧以设备密钥（如硬件密钥、Sesame 类协议）绑定会话。
