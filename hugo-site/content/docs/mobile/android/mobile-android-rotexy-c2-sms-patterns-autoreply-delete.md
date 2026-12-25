---
id: mobile-android-rotexy-c2-sms-patterns-autoreply-delete
title: Rotexy 银行木马 C2 下发短信拦截模板 patterns：type=phone/regex/text 匹配规则加 answer/answer_to/answer_text/delete 字段驱动自动回复、转发与删短信，收信即静音熄屏
type: scenario
domain: mobile
path: mobile/android
technique: rotexy-c2-patterns-sms-intercept-autoreply-delete
tags:
- android
- malware
- banker
- rotexy
- sms-interception
- c2
- otp
- patterns
- stealth
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:53:50+08:00'
  notes: 已对照原文与图 04/21 核对：patterns 规则字段 type/phone/text/answer/answer_to/answer_text/delete、register_ok 分支 setPatterns 代码与样本规则内容一致；dedup top 候选均 related 非同一链；无受影响版本。
url: /docs/mobile/android/mobile-android-rotexy-c2-sms-patterns-autoreply-delete/
draft: false
kb_aliases:
- Rotexy 短信拦截模板
- patterns 短信规则
- answer_to
- answer_text
- delete 短信
- C2 下发短信规则
- register_ok patterns
---

## 一句话结论

Rotexy 在管理面板注册成功后，C2 在 `register_ok` 响应里用 JSON 的 `patterns` 数组把短信处理模板下发到设备：每条规则 `{type: phone|regex|text, phone, text, answer, answer_to, answer_text, delete}` 决定对哪类短信（按发送号码、正文关键字或正则）做自动回复（`answer` 为真时按 `answer_to`/`answer_text` 指定文本与地址）或删除原短信，并可将拦截到的短信转发到指定号码；规则集中针对银行、支付系统与移动运营商的短信（样本中出现 QIWI、VISA、MTS、MegaFon、Balance、Kod 及 000100、900、6966、3737、111 等短号/关键词），且收到短信时木马会静音并熄屏隐藏新短信。

## 原理

- **模板的来源与时机**：木马第一次通信（`POST /request/register`，仅 IMEI 或设备信息）后，服务端返回的 `patterns` 数组即“处理 SMS 消息的一套规则（包含电话号码、关键字和正则表达式）”，正文说明这些规则主要用于来自银行、支付系统和移动网络运营商的短信；之后管理面板注册成功时再次在 `register_ok` 分支处理：`String v21 = v19.getJSONArray("patterns").toString(); Plugs.log("Commands.initialCommand", "Получены шаблоны перехвата: " + v21); v23.setPatterns(v21);`（图 21 反编译片段）。`UPDATE_PATTERNS` 命令用于“在管理面板中注册”。
- **规则字段（图 04 register_ok/patterns 响应 JSON）**：`data` 数组每条为 `type`（`phone`/`text`/`regex`）、`phone`（type=phone 时匹配的发送号码，其他类型填 `0`）、`text`（type=text 时匹配的关键字；type=regex 时为正则；type=phone 时为 `0`）、`answer`（是否自动回复）、`answer_to`（回复/发送的目标号码，空串表示未指定）、`answer_text`（回复文本，可为 `(1)` 这类占位）、`delete`（匹配后是否删除原短信）。样本里既有 `{"type":"phone","phone":"000100",...,"answer":false,...,"delete":true}` 这种“删银行短信”，也有 `{"type":"regex","phone":"0","text":"(\\d+) \\u043d\\u0430 ...","answer":true,"answer_to":"","answer_text":"(1)","delete":true}` 这种“对运营商/银行短信自动按正则回复”。
- **匹配对象**：`phone` 规则按发送方号码（短号/银行号，如 QIWI、MTS、MegaFon、`000100`、`900`、`6966`、`3737`、`111`、`AutopayMTS`、`InterPay` 等）命中；`text` 规则按正文关键词（`VISA`/`Visa`、`QIWI`、`Kod`/`kod`、`code`、`Balance`、`virus` 等）命中；`regex` 规则按正文正则捕获组（如提取短信中的数字/验证码）命中。三类规则混合让木马只保留/处理与资金和验证码有关的短信。
- **动作**：命中后按 `answer`/`answer_to`/`answer_text` 以对方号码为收件人自动回复（正文说明“在拦截模板中指定是否必须发送回复消息，以及应将哪个文本发送到哪个地址”）；按 `delete` 立即把原始短信删除，受害者收件箱无痕；在需要时木马还会把拦截的短信转发到指定电话号码（转发规则同样由模板指定）。
- **无规则兜底**：正文说明“如果应用程序未收到如何处理 SMS 消息的规则，则只会将所有 SMS 保存到本地数据库，并将这些消息上传到 C&C 服务器”——模板为空时退化为全量窃取上传。
- **静音熄屏隐匿**：收到短信时木马将手机置为静音并关闭屏幕，使用户不会注意到新到短信；程序运行时若检测到“应用程序发送短信”也会切静音。
- **为什么危险**：模板由 C2 远程下发、可即时增删改，攻击者不用更新 APK 就能按活动切换目标银行/短号；`answer`+`delete` 组合能在用户看到验证码前替受害机“代回”指令或删掉真短信，直接服务于 OTP 窃取与转账劫持。

## 触发条件

- APK 已安装并获得短信读取/接收（及发送）权限；设备与 C2 通信正常；首次 `register` 或 `update_patterns` 返回带 `patterns` 的 JSON。
- C2 返回的 `patterns` 非空（否则走“全量保存并上传”兜底）。
- 手机能收发短信；目标短信的发送号码/正文命中 `phone`/`text`/`regex` 任一规则。
- 分析侧：反编译 `Plugs`/命令处理类可见 `patterns`、`answer_to`、`answer_text`、`delete` 等字段名与俄语日志 `Получены шаблоны перехвата: `。

## 利用步骤

（按样本行为还原，非攻击复现）

1. 设备安装后首次启动，木马先 `POST /request/register` 上报 IMEI 等，服务器返回 `{"command":"patterns","data":[...]}` 规则数组（图 04）。
2. 木马把 `patterns` 持久化（`setPatterns`），`register_ok` 成功时记录日志“Получены шаблоны перехвата”。
3. 每收到一条短信，按 `type=phone`（号码）、`type=text`（关键字）、`type=regex`（正则）遍历匹配；命中后按 `answer` 是否为真用 `answer_to`/`answer_text` 自动回复，按 `delete` 删除原短信，并将短信保存/上传到 C2（需要时转发到指定号码）。
4. 收信瞬间把手机置静音、关屏，减少受害者察觉；后台继续把结果上报。
5. 攻击者在管理面板看到上传的短信（验证码、余额、交易通知），结合其他命令完成资金操作或远程控制。

## PoC

按图 04 的 JSON 结构重写的最小示意（号码/文本为占位，未执行）：

```json
{"command":"patterns","data":[
  {"type":"phone","phone":"000100","text":"0","answer":false,"answer_to":"","answer_text":"","delete":true},
  {"type":"phone","phone":"900","text":"0","answer":false,"answer_to":"","answer_text":"","delete":true},
  {"type":"text","phone":"0","text":"VISA","answer":false,"answer_to":"","answer_text":"","delete":true},
  {"type":"regex","phone":"0","text":"(\\d+)\\s+на\\s+сумму","answer":true,"answer_to":"","answer_text":"(1)","delete":true}
]}
```

```text
# 匹配逻辑（按规则字段的语义示意）：
for (rule in patterns.data) {
  match = rule.type=="phone" ? sender == rule.phone
        : rule.type=="text"  ? body.contains(rule.text)
        : regex(body, rule.text);
  if (match) { if (rule.answer) SmsManager.sendTextMessage(rule.answer_to, rule.answer_text);
               if (rule.delete) deleteFromInbox(id);
               uploadToC2(sender, body); }
}
```

## 变体与关联

- 同族其他卡：[[mobile-android-rotexy-c2-dynamic-subdomain-random-path]]（下发 patterns 的同一 C2 通道）、[[mobile-android-rotexy-bank-overlay-last4-card-crosscheck]]（模板截获的银行短信尾号会喂给 bank.html 校验）、[[mobile-android-rotexy-command-map-gcm-c2-sms]]（`UPDATE_PATTERNS` 等命令）。
- 其他 Android 短信木马：[[mobile-android-sms-received-forward-c2-number-banking-trojan]]（C2 下发转发号码 + JSON POST，非模板规则）、[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]（`@@` 短信指令 + 转发控制号码）、[[mobile-android-ermak-banking-trojan-command-dispatch-map]]。
- 变体：模板可改为每条短信一个影子邮箱/Telegram Bot 转发；`answer_text` 可为抹掉受害者回复的占位文本；`type` 可扩为 `sender_contains`、时间窗口、SIM 卡槽等；规则可由 GCM 推送增量更新（本族本就并行 GCM 命令源）。
- 边界：无短信权限或非默认短信应用（Android 4.4+ 写短信数据库受限，但读/广播仍可被授权应用拿到）时失效；`answer_to` 为空时 `answer` 动作可能无效；规则未命中且未开兜底上传时短信不外泄。

## 检测与防御

- 检测：APK 静态字符串 `patterns`、`answer_to`、`answer_text`、`answer`、`delete` 组成的 JSON 结构，或俄语日志 `Получены шаблоны перехвата:`、`Commands.initialCommand`；C2 响应里 `command=patterns` + `data[].type/phone/text` 字段。
- 检测：设备收到短信后立刻向 C2 发起请求并出现 `SmsManager.sendTextMessage` 到陌生号码、`content://sms` 删除操作；短信 App 内银行/运营商短信“消失”；系统静音与熄屏发生在短信到达同一时刻。
- 防御：不授予不可信应用短信/通话权限，启用短信权限的“默认短信应用”限制与企业 MDM 策略；运营商侧对短号短信的异常回复与转发做风控；应用商店/EDR 对 `patterns` 这类“C2 下发短信规则”结构做规则。
- 响应：提取 `patterns` 全部规则与 `answer_to` 目标号码、C2 域名；核查受害者近期是否向陌生号发送过短信或被转发、删除银行验证码；修改网银与支付账户密码并联系银行冻结。
