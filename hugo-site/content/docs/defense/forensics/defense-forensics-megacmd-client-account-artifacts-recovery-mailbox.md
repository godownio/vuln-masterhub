---
id: defense-forensics-megacmd-client-account-artifacts-recovery-mailbox
title: MEGAcmd 窃密客户端取证：~/.megaCmd 日志暴露窃密账号、state cache/session 文件与公共临时邮箱 recovery code 取回云盘共享证据
type: scenario
domain: defense
path: defense/forensics
technique: megacmd-client-forensics-account-recovery
tags:
- forensics
- incident-response
- linux
- mega
- cloud-exfil
- data-theft
- session
- email
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T04:59:05+08:00'
  notes: 已对照原文核对：~/.megaCmd 日志记录登录账号 25solar3abc@habenwir.com（img/01）、statecache sqlite 仅存加密痕迹（img/02）、yopmail 收件箱 recovery code（img/05）、共享项目 flag1 由 badquy2503@wishy.fr 共享（img/09）均与正文一致；无 sources/author/文章URL；路径 defense/forensics 合法。未验证点：未对真实 MEGA 账号复现 session 复用与恢复流程。
url: /docs/defense/forensics/defense-forensics-megacmd-client-account-artifacts-recovery-mailbox/
draft: false
kb_aliases:
- MEGAcmd 取证
- ~/.megaCmd 日志
- megaclient_statecache 数据库
- MEGA 账号恢复码
- yopmail 公共邮箱取证
---

## 一句话结论

Linux 主机窃密排查中发现攻击者用 MEGA 网盘的命令行客户端 `megacmd` 外传数据时，可围绕其家目录痕迹取证：`~/.megaCmd/` 下的日志会记录登录账号（邮箱），`megaclient_statecache*.db`（SQLite）缓存文件/传输痕迹（字段加密），session 文件可免密复用会话；若 session 因密码被重置而失效，可用日志中的邮箱——尤其当它是公共临时邮箱（如 yopmail.com）时——直接读取 MEGA 发来的 recovery code 邮件，在 `mega.nz/recovery` 重置密码后登录账号，从共享项目/文件取回被窃数据作为证据。

## 原理

- **MEGAcmd 的本地痕迹**：`megacmd` 是 MEGA 网盘的命令行客户端（Linux 下常被直接投放到 `/tmp` 临时运行）。其配置、日志、缓存与会话默认落在运行用户家目录的 `~/.megaCmd/`：
  - 日志（`~/.megaCmd/` 下）记录登录/会话事件，可直接读出登录账号邮箱；
  - `megaclient_statecache14_*.db` 是 SQLite 状态缓存，保存本地节点/传输/文件名等缓存，但 MEGA 对内容做了加密，只能证明“用过网盘/有哪些传输痕迹”；
  - session 文件保存已登录会话，若仍有效可直接免密登录（无需密码/恢复码）。
- **为什么会话可能失效**：攻击者若重置过账号密码，旧 session 会被吊销，此时只能走账号恢复路线——而恢复需要能收到账号邮箱的邮件。
- **公共临时邮箱这个薄弱点**：MEGA 允许任意邮箱注册；攻击者常用 yopmail 这类无需认证即可在网页上读取收件箱的公共临时邮箱。取证方用日志里的邮箱在 yopmail 打开收件箱，即可读到 MEGA 的 recover/recovery code 邮件；在 `mega.nz/recovery` 输入该恢复码即可重置密码并登录账号。
- **证据价值**：登录后可在账号的共享/云盘中找到被外传的文件与 flag/样本，闭合“窃取-外传-存储”链条；session/state cache/日志本身也可作为客户端曾运行与账号归属的旁证。
- **边界**：账号密码无法恢复（恢复码过期、邮箱不可访问）时只能依赖 session 或 state cache 的有限元数据；对真实案件操作他人云账号需合法授权，取证过程应记录并保全证据链。

## 触发条件

- 已取得可疑 Linux 主机镜像或在线权限，发现 `megacmd` 或其进程/目录痕迹。
- 攻击者家目录的 `~/.megaCmd/`（日志、state cache、session）未被清理。
- 账号邮箱可通过日志获得，且该邮箱为可访问的公共临时邮箱或有其它收信途径（否则仅能走 session/密码路径）。

## 利用步骤

1. 定位痕迹：`ls -la ~/.megaCmd/`、`strings`/`grep` 日志找账号邮箱；`sqlite3 megaclient_statecache*.db .tables` 查看缓存表与文件名痕迹。
2. 优先尝试 session 复用：用对应客户端版本加载 `~/.megaCmd` 下的 session 登录（密码重置过的旧 session 可能已失效）。
3. session 失效时走账号恢复：用日志中的邮箱检查是否为公共临时邮箱平台（如 yopmail），打开收件箱找 MEGA 的 recovery code 邮件。
4. 在 `mega.nz/recovery` 输入恢复码、重置密码并登录账号。
5. 检查账号云盘/共享项目，导出被外传文件与相关元数据作为证据；记录操作时间线与来源。
6. 把账号、邮箱、客户端路径、外传时间与网络日志（到 MEGA 的流量）关联，形成完整证据链。

## PoC

```bash
# 痕迹定位
ls -la ~/.megaCmd/
grep -aiE "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+" ~/.megaCmd/* 2>/dev/null | head
sqlite3 ~/.megaCmd/megaclient_statecache14_*.db '.tables'

# 账号恢复（浏览器操作）
# 1) 打开 https://yopmail.com 用日志中的邮箱查看收件箱，读取 MEGA recovery code
# 2) 打开 https://mega.nz/recovery 输入恢复码 -> 重置密码 -> 登录
```

说明：以上为按文章流程还原的取证步骤，未对真实账号操作；对他人云账号的访问须在授权范围内进行并保全证据。

## 变体与关联

- session 文件未失效时可直接复用，跳过邮箱恢复（需匹配客户端版本与用户目录）。
- state cache 数据库字段加密，若需解读可结合客户端版本/密钥研究；本卡只用其文件名/元数据痕迹。
- 关联：其它外传客户端/RAT 配置取证见 [[defense-forensics-c2-server-sqlite-conf-artifacts]]、[[defense-forensics-asyncrat-memory-config-extract]]；Linux 主机入侵排查流程见 [[defense-incident-response-linux-web-intrusion-triage-checklist]]。
- 边界：清理过 `~/.megaCmd`、使用非临时且无收信途径的邮箱、启用二次验证时，恢复链断开。

## 检测与防御

- **检测（防守方）**：家目录出现 `~/.megaCmd/`；进程/文件名为 `megacmd` 且从 `/tmp` 等非常规路径运行；出站流量指向 MEGA API/传输域名（g.api.mega.co.nz 等）或大流量上传；临时邮箱域名访问。
- **防御**：出站白名单/域名分类阻断个人网盘同步客户端与公共临时邮箱；EDR 对“临时目录下载客户端→登录个人云盘→大文件上传”的行为链告警；发现窃密后第一时间备份并固定 `~/.megaCmd`、网络与账号日志证据。
