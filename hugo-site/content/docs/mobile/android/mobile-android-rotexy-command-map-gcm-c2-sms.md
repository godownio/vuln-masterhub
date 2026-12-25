---
id: mobile-android-rotexy-command-map-gcm-c2-sms
title: Rotexy 银行木马命令面与三命令源（GCM/C&C/SMS）：START/STOP/RESTART/URL/MESSAGE/UPDATE_PATTERNS/UNBLOCK/UPDATE/CONTACTS/CONTACTS_PRO/PAGE/ALLMSG/ALLCONTACTS/ONLINE/NEWMSG/CHANGE_GCM_ID/BLOCKER_* 等指令静态映射
type: scenario
domain: mobile
path: mobile/android
technique: rotexy-command-map-gcm-c2-sms-sources
tags:
- android
- malware
- banker
- rotexy
- command-dispatch
- c2
- gcm
- sms
- static-analysis
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:54:03+08:00'
  notes: 已对照原文与图 05/06/07/21 核对：三命令源、register_ok/gcm_register_ok 分支、POST /request/register 设备字段、data.db UA 池与命令表（START/STOP/.../BLOCKER_*）均与原文一致；dedup top 候选均 related；无受影响版本。
url: /docs/mobile/android/mobile-android-rotexy-command-map-gcm-c2-sms/
draft: false
kb_aliases:
- Rotexy 命令列表
- 三命令源
- GCM C2 SMS 命令
- GCM C&C SMS 三通道
- CHANGE_GCM_ID
- BLOCKER_EXTORTIONIST_START
- Rotexy 命令映射
---

## 一句话结论

Rotexy 从首个版本起就同时使用三个命令源——GCM 推送的 JSON 小邮件、HTTP C&C 响应、短信口令码——且命令集在全生命周期几乎不变：`START`/`STOP`/`RESTART` 控 `SuperService`、`URL` 换 C2、`MESSAGE` 发短信、`UPDATE_PATTERNS` 在面板注册、`UNBLOCK` 撤管理员、`UPDATE` 下载安装任意 APK、`CONTACTS`/`CONTACTS_PRO` 群发/定向通讯录短信、`PAGE` 用 `data.db` 随机 User-Agent 拉网页、`ALLMSG`/`ALLCONTACTS`/`ONLINE`/`NEWMSG`/`CHANGE_GCM_ID` 窃取短信与联系人、上报状态、伪造写入短信与换 GCM ID，以及 `BLOCKER_BANKING_START`/`BLOCKER_EXTORTIONIST_START`/`BLOCKER_UPDATE_START`/`BLOCKER_STOP` 控制三类 HTML 覆盖页。

## 原理

- **三命令源（正文）**：① Google Cloud Messaging（GCM）服务——经 Google 服务器把 JSON 格式的“小邮件”发到移动设备；② 恶意 C&C 服务器；③ SMS 消息。首个版本就具备这种“多功能性”，后续变种均保留。代码里 `Plugs` 构造带 `gcm` 值（各版本不同，如 `958660439936`/`871727072200`/`455646527724`），`register_ok` 分支置 `SuperService.http_success_register = true`、`gcm_register_ok` 分支置 `SuperService.http_success_gcm = true`（图 21）——登记 HTTP 面板注册与 GCM 注册两条通道是否就绪。
- **面板注册换取配置**：木马先 `POST /request/register` 上报设备信息（图 05：`model`/`phone`/`operator`/`version`/`country`/`imei`），`register_ok` 返回 JSON 里含 `patterns`（短信拦截模板）、`blocker_banking`、`blocker_banking_autolock`、`blocker_extortionist`、`blocker_extortionist_autolock`（图 21），木马分别 `setPatterns`/`setPrivateData` 并 `Blocker.setBlockerRefresh(...)` 生效；`UPDATE_PATTERNS` 命令用于“在管理面板中注册”。
- **命令面（正文命令表）**：
  - 服务与 C2 控制：`START`、`STOP`、`RESTART`（启动/停止/重启 `SuperService`）、`URL`（更新 C&C 地址）、`CHANGE_GCM_ID`（更改 GCM ID）。
  - 主动动作：`MESSAGE`（向指定号码发含特定文本的短信）、`CONTACTS`（把 C2 文本发给所有联系人，很可能是传播方式）、`CONTACTS_PRO`（向地址簿联系人请求对应消息文本）、`UPDATE`（从 C2 下载并安装 APK，可装任意软件）、`NEWMSG`（把 C2 文本与发件人号码写入设备短信库）、`UNBLOCK`（撤销应用的设备管理员权限）。
  - 窃取与外传：`ALLMSG`（上传收到和发送的全部短信及手机内存中所有短信）、`ALLCONTACTS`（上传全部联系人）、`ONLINE`（上报状态：是否设备管理员、当前显示 HTML 页面、屏幕开/关）、`PAGE`（用 C2 或本地 `data.db` 的 User-Agent 从 C2 取 URL 下载网页）。
  - HTML 覆盖页：`BLOCKER_BANKING_START`（银行钓鱼页）、`BLOCKER_EXTORTIONIST_START`（勒索页）、`BLOCKER_UPDATE_START`（伪装更新页）、`BLOCKER_STOP`（停止全部页面）。
- **User-Agent 池**：`assets/data.db` 含 `PAGE` 命令用的多条 User-Agent，`getRandomUA()` 读入后 `split("\n")` 用 `Random().nextInt(len-1)` 随机取一条（图 06/07）；若 C2 已给 UA 值则优先 C2 的。
- **本地持久化**：正文称木马将与 C&C 有关的信息及从设备收集的数据存本地 SQLite 数据库（样本类 `Base`），并把运行中进程和已安装应用列表上传，供攻击者查找反病毒或银行 App。
- **为什么是三源互补**：HTTP C2 可被网络封禁/下线，GCM 借 Google 推送基础设施下发“小邮件”难按域名封；短信走蜂窝信令且任何手机都能当 C2（详见 [[mobile-android-rotexy-sms-command-codes-channel]]）。三源共用同一套命令语义，换通道不换命令。

## 触发条件

- 设备已装木马并授权短信/联系人等权限；GCM 注册成功（需 Google 服务/网络可达）或 C2 可达；短信接收正常。
- “控制面板”侧已为设备完成注册（`register_ok` 返回 patterns 等）或攻击者可发短信口令。
- 分析侧：反编译 `Plugs`、`SuperService`、命令处理类与 `Base`（SQLite），全局搜索上述命令字符串与 `getJSONArray("patterns")`、`blocker_banking`、`gcm_register_ok`、`register_ok`。

## 利用步骤

（按样本行为还原，非攻击复现）

1. `POST /request/register` 上报设备信息并等待 `register_ok`；同时向 GCM 注册（`gcm_register_ok`）拿到推送通道。
2. `register_ok` 响应落到本地：`patterns` → `setPatterns`；`blocker_banking`/`blocker_banking_autolock`、`blocker_extortionist`/`blocker_extortionist_autolock` → `setPrivateData` + `setBlockerRefresh`。
3. 攻击者在面板点选命令（`ALLMSG`/`ALLCONTACTS`/`ONLINE`/`CONTACTS`/`UPDATE` 等），经 HTTP C2 响应或 GCM 推送下发；设备执行后把结果写入本地 SQLite 并回传。
4. 需要时经 `URL`/`393838` 切换 C2；`BLOCKER_*` 拉起三类 HTML 覆盖页；`UPDATE` 下载安装任意 APK 扩大控制。
5. 木马还上传“运行中进程 + 已安装应用列表”，攻击者可据此判断受害机上的银行/反病毒 App 并调整命令。

## PoC

无 PoC（原文为威胁报告，未公开完整命令报文）。静态定位命令：

```bash
jadx -d out sample.apk
grep -Rn "START\|STOP\|RESTART\|UPDATE_PATTERNS\|UNBLOCK\|CONTACTS_PRO\|ALLMSG\|ALLCONTACTS\|CHANGE_GCM_ID\|BLOCKER_BANKING_START\|BLOCKER_EXTORTIONIST_START\|BLOCKER_UPDATE_START\|BLOCKER_STOP" out/sources | head -50
grep -Rn "register_ok\|gcm_register_ok\|patterns\|blocker_banking\|blocker_extortionist" out/sources | head -50
grep -Rn "data.db\|getRandomUA\|new Base(" out/sources | head
```

```text
# 命令 → 能力映射（正文命令表整理）
START / STOP / RESTART        启动 / 停止 / 重启 SuperService
URL                           更新 C&C 地址
CHANGE_GCM_ID                 更改 GCM ID
MESSAGE                       向指定号码发送含特定文本的 SMS
CONTACTS / CONTACTS_PRO       向所有联系人群发 C2 文本 / 向指定联系人请求消息文本
UPDATE                        从 C2 下载并安装 APK（可装任意软件）
UNBLOCK                       撤销应用的设备管理员权限
NEWMSG                        把 C2 文本与发件人号码写入设备短信库
ALLMSG / ALLCONTACTS          上传全部短信 / 全部联系人
ONLINE                        上报状态（管理员权限、当前页面、屏幕开关）
PAGE                          用 C2 或 data.db 的 UA 取 URL 下载网页
UPDATE_PATTERNS               在管理面板中注册（拉取 patterns 模板）
BLOCKER_BANKING_START         显示银行卡钓鱼 HTML 页面
BLOCKER_EXTORTIONIST_START    显示勒索 HTML 页面
BLOCKER_UPDATE_START          显示伪装更新 HTML 页面
BLOCKER_STOP                  停止显示所有 HTML 页面
```

## 变体与关联

- 同族其他卡：[[mobile-android-rotexy-c2-dynamic-subdomain-random-path]]（三命令源共用的动态 C2 地址）、[[mobile-android-rotexy-c2-sms-patterns-autoreply-delete]]（`patterns` 模板与 `UPDATE_PATTERNS`）、[[mobile-android-rotexy-bank-overlay-last4-card-crosscheck]]（`BLOCKER_*` 页面）、[[mobile-android-rotexy-device-admin-poll-revoke-lockscreen]]（`SuperService`/`START`/`STOP`/`RESTART`）、[[mobile-android-rotexy-sms-command-codes-channel]]（短信口令命令表）。
- 其他 Android 木马命令映射：[[mobile-android-anubis-banker-command-map]]（`contains` 拼接标记 + `/olo/a1.php`/`a2.php`）、[[mobile-android-ermak-banking-trojan-command-dispatch-map]]（JSON `cmd` + 47 命令 + 无障碍/录屏）、[[mobile-android-droidjack-sandrorat-controller-module-command-map]]、[[mobile-android-ahmyth-rat-static-command-map]]。
- 其他推送命令通道：[[mobile-android-spyware-fcm-topic-c2-command-channel]]（FCM topic + regId 下发窃密命令，本族是 GCM 与 HTTP、短信并行）。
- 变体：命令名可换（各 builder 不同）；GCM 可由 FCM 替代；`data.db` 的 UA 池可换 `assets` 下任意文本文件；`UPDATE` 可改为分步下载/反射加载 DEX（同族历史版本曾从 `assets` 提取加密 DEX）。
- 边界：GCM 需 Google Play 服务与网络、GCM 服务 2018 年后已停用（新变种改用 FCM）；HTTP C2 被封或 `URL` 指向不可用主机时失效；命令执行结果依赖本地 SQLite 与网络。

## 检测与防御

- 检测：APK 静态字符串同时出现多条上述命令名（`BLOCKER_BANKING_START`、`CHANGE_GCM_ID`、`UPDATE_PATTERNS`、`ALLCONTACTS`、`CONTACTS_PRO` 等）；`register_ok`/`gcm_register_ok` 状态字段、`getJSONArray("patterns")`、`blocker_banking` 偏好键、`data.db` 的 UA 列表；俄语日志串。
- 检测：网络侧特征——`POST /request/register`、`POST /request/patterns`、`POST /<number>` 的注册/轮询，HTTP 响应含 `command=patterns`/`blocker_*`；GCM sender 与包名的异常绑定；设备短时间读取全部短信/联系人并外传。
- 防御：不侧载 APK 并关闭未知来源安装；应用商店/EDR 对 `BLOCKER_*`、`CHANGE_GCM_ID` 等命令串做家族规则；限制短信/联系人权限；运营商对发往手机的短信口令做风控。
- 响应：提取 C2 主机、GCM ID、`patterns` 规则集与 `blocker_*` 配置；卸载木马前先撤管理员；更改银行/支付账号密码并检查短信与联系人外泄影响。
