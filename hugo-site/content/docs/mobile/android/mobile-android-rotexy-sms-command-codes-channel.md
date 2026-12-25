---
id: mobile-android-rotexy-sms-command-codes-channel
title: Rotexy 银行木马短信带外命令通道：任意能发短信的设备可下发口令码 3458/hi/ask/privet/ru/check/stop_blocker/393838 控制受害机（撤管理员、开停移动数据与 Wi-Fi、回 IMEI、停拦截页、改 C2 地址）
type: scenario
domain: mobile
path: mobile/android
technique: rotexysms-command-codes-out-of-band
tags:
- android
- malware
- banker
- rotexy
- sms-command
- c2
- command-channel
- out-of-band
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:54:00+08:00'
  notes: 已对照原文核对：短信口令 3458/hi/ask/privet/ru/check/stop_blocker/393838 与原文一致；CryptDelimiter=393838 见图 03/19；解锁自救流程与原文一致；dedup top 候选均 related；无受影响版本。
url: /docs/mobile/android/mobile-android-rotexy-sms-command-codes-channel/
draft: false
kb_aliases:
- 3458 解锁
- 393838 改 C2
- stop_blocker
- Rotexy 短信命令
- 短信指令控制
- SMS 命令源
---

## 一句话结论

Rotexy 的 C&C 不只由 Web 服务器充当，“还可以由任何可以发送 SMS 的设备来承担”：木马拦截收到的短信，按固定口令码执行 `3458`（从应用里撤销设备管理员权限）、`hi`/`ask`（启用/禁用移动互联网）、`privet`/`ru`（启用/禁用 Wi-Fi）、`check`（向发送方回 `install: <设备 IMEI>`）、`stop_blocker`（停止显示所有被阻止的 HTML 页面）、`393838`（把 C&C 地址改为短信中指定的地址）；同一组口令既是攻击者可随时切换的带外指挥入口，也是受害者自救解锁的途径（依次发 3458、stop_blocker，必要时 393838 把 C2 地址改成 `://` 使木马不再收到真 C2 命令）。

## 原理

- **短信即命令源**：正文称木马“会拦截传入的SMS消息，并可以从这些消息中接收以下命令”，且这个短信通道与 GCM、HTTP C&C 并列（见 [[mobile-android-rotexy-command-map-gcm-c2-sms]] 的三命令源）；短信来自任意号码均可，任何能发短信的手机/设备就是 C2。
- **口令表（正文原样）**：
  - `3458` — 从应用程序撤消设备管理员权限；
  - `hi`、`ask` — 启用和禁用移动互联网；
  - `privet`、`ru` — 启用和禁用 Wi-Fi；
  - `check` — 将 `install: *[device IMEI]*` 文本发送到发送该短信的电话号码；
  - `stop_blocker` — 停止显示所有已阻止的 HTML 页面；
  - `393838` — 将 C&C 服务器地址更改为短信中指定的地址。
- **`393838` 与配置字段**：`Plugs` 构造里 `CryptDelimiter = "393838"`（图 03/图 19 均可见），与短信口令同值，暗示该口令在代码中为特殊分隔/切换 C2 的标记；把 C2 地址改为 `://`（空协议/空主机）后，木马拼出的 `getApiUrl()` 失效，不再接收来自真实 C2 的命令。
- **为何是带外通道**：短信走蜂窝信令，不依赖设备 IP 连通性/域名封禁；攻击者换号即可控制，难以按网络侧域名或 ASN 阻断；`check` 让攻击者用 `install: <IMEI>` 的回复确认受害机在线与身份。
- **为何也是“解锁”**：正文“如何解锁手机”指出，手机被 HTML 页面锁定时可向被锁机发 `3458` 撤销设备管理员，再发 `stop_blocker` 停止勒索/拦截页面；若攻击者反应快，先发 `393838` 把 C2 地址改坏再重复，手机收不到真 C2 命令；此后设备管理员可能再次无限请求，需安全模式重启删除木马（该组指令仅适用于当前版本并已测试）。
- **与短信模板的关系**：短信模板（patterns 的 answer/delete/转发规则）用于处理银行/支付短信，对这组控制口令而言木马是“按口令执行动作”；当未收到模板规则时，正文称木马把全部短信存本地并上传 C2。

## 触发条件

- 设备已安装木马并有读取/接收短信（及发送短信）的权限（部分实现需为默认短信应用/高优先级接收器，正文未细述实现）。
- 发送方知道受感染手机号并能向其发短信；设备有蜂窝信号；短信未被安全软件拦截。
- 木马进程存活并处于短信监听状态；`superService` 在运行（`3458` 撤销的是设备管理员，`stop_blocker`/`393838` 依赖木马拦截逻辑在跑）。
- 分析侧：APK 里搜 `393838`、`3458`、`stop_blocker`、`privet`、`ru`、`ask`、`hi`、`check` 等字符串即可命中口令分发代码路径。

## 利用步骤

（按样本行为还原，非攻击复现）

1. 攻击者用任意手机向受害者号码发送口令短信（或由受害者发来自救）。
2. 木马拦截短信后按口令分发：`3458` 调 `DevicePolicyManager.removeActiveAdmin` 撤销自身管理员；`stop_blocker` 停止显示全部 HTML 拦截页；`hi`/`ask` 切换移动数据；`privet`/`ru` 切换 Wi-Fi；`393838` 将 `api_url` 覆盖为短信中给出的地址（如 `://`）；`check` 向发送方回 `install: <IMEI>`。
3. 攻击者发 `check` 收集回执确认设备在线；发 `393838` 将 C2 指向新服务器以降低被封影响。
4. 受害者自救：向自己手机发 `3458` 撤管理员 → 发 `stop_blocker` 停页面 →（必要时）发 `393838` 把 C2 地址改成 `://` → 安全模式重启卸载。

## PoC

无 PoC（原文为威胁报告；命令是纯文本口令，可直接用任意手机短信发送，此处不做实际执行）。

```text
# 口令 → 行为映射（正文原样）
3458          撤销设备管理员权限
hi / ask      启用 / 禁用移动互联网（蜂窝数据）
privet / ru   启用 / 禁用 Wi-Fi
check         回复发送方: install: <device IMEI>
stop_blocker  停止显示所有被阻止的 HTML 页面
393838        将 C&C 地址改为短信中指定的地址（自救时改成 "://"）
```

## 变体与关联

- 同族其他卡：[[mobile-android-rotexy-command-map-gcm-c2-sms]]（三命令源与完整 C2 命令面）、[[mobile-android-rotexy-device-admin-poll-revoke-lockscreen]]（3458 撤销的正是它的设备管理员）、[[mobile-android-rotexy-bank-overlay-last4-card-crosscheck]]（stop_blocker 停止的 HTML 页面）。
- 其他 Android 短信指令卡：[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]（`@@` 格式由控制号码下发的短信指令，如“发送短信:号码@@内容”）、[[mobile-android-spyware-fcm-topic-c2-command-channel]]（以 FCM 作命令通道的对照）、[[mobile-android-ermak-banking-trojan-command-dispatch-map]]。
- 变体：口令可加前缀/分隔符或做哈希；可扩展为开关呼叫转移/发短信/上传联系人（同类样本常见）；短信可经 `393838` 走动态 C2 更新；GCM 推送可携带与短信口令相同的命令（本族并行 GCM 命令源）。
- 边界：设备无短信权限、短信被安全软件拦截、SIM 无信号或停机则失效；`stop_blocker` 不卸载木马、管理员权限仍会被重新请求；口令仅对该版本有效，后续版本可能更改。

## 检测与防御

- 检测：运营商/短信网关对发往疑似受害号码的 `3458`、`stop_blocker`、`393838` 等口令做监控；手机端安全软件检测拦截短信后触发 `DevicePolicyManager.removeActiveAdmin`、`WifiManager.setWifiEnabled`、`ConnectivityManager` 切换或修改 `api_url` 的高危行为。
- 检测：APK 静态字符串 `3458`、`stop_blocker`、`393838`、`privet`、`ask`、`check`（与 `CryptDelimiter` 同值）出现在命令分发代码/资源中。
- 防御：不授予不可信应用短信/设备管理员权限；设备管理员列表定期审计；手机遗失或收到可疑覆盖页时先发 `3458`+`stop_blocker` 并安全模式卸载（仅限该族、该版本，勿作为通用疗法）；运营商侧对异常口令短信做风控。
- 响应：查看短信收发记录（含已删除/被转发短信）与运营商详单；更换银行、支付与社交账号密码；检查 Wi-Fi/移动数据开关是否被他人改过。
