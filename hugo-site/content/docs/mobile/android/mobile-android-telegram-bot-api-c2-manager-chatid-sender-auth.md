---
id: mobile-android-telegram-bot-api-c2-manager-chatid-sender-auth
title: Telegram Bot API 作 Android RAT 的 C2：样本硬编码 MainToken（<bot_id>:<secret>），getMe 查 bot 身份，仅接受 sender ID == Manager ChatId 的指令（其他用户回复 "You Cant Use Of Bot Before Register In This Bot"），三变种只差 Manager ID 与 MainToken
type: scenario
domain: mobile
path: mobile/android
technique: telegram-bot-api-c2-manager-chatid-sender-auth
tags:
- android
- rat
- telegram
- bot-api
- c2
- chatid
- sender-id
- whitelist
- hardcoded-token
- xamarin
- telesharp
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-20T23:58:23+08:00'
  notes: 已对照原文与 img09/10/11/12/13/14 核对（token/username 均已占位）；修正同族卡 id 引用；无 affected_versions；无比赛名/作者名/真实 IOC
url: /docs/mobile/android/mobile-android-telegram-bot-api-c2-manager-chatid-sender-auth/
draft: false
kb_aliases:
- Telegram Bot API C2
- Telegram 僵尸 C2
- MainToken 硬编码
- Manager ChatId 鉴权
- Sender ID 检查
- You Cant Use Of Bot Before Register In This Bot
- Telegram Bot 作 RAT 控制面板
---

## 一句话结论

基于 Telegram 的 Android RAT（原文样本为 HeroRAT）把 Telegram Bot API 当 C2：C# 源码里硬编码 `MainToken`（`<bot 数字 id>:<secret>` 形式的 bot token），分析者可用 `https://api.telegram.org/bot<MainToken>/getMe` 查到 bot 的显示名与 @username；命令下发做 sender ID 白名单——只有 `M.From.Id.ToString() == inf.Manager.ChatId` 的发送者（或已登记用户）才进入 `Manager.InitMessage(M, MC)`，其他人一律收到 "You Cant Use Of Bot Before Register In This Bot"；同名家族的三个变种唯一的差别就是 Manager ID 和 MainToken。

## 原理

- **Telegram Bot API 为什么适合当 C2**：Bot API 是 HTTPS REST 接口（`https://api.telegram.org/bot<token>/<method>`），鉴权只有 token 一个字符串；样本把 token 编进去就能直接借用 Telegram 的基础设施收发命令，不需要自建 VPS/域名。原文称用 Telegram API 已是 Android RAT 威胁场景的新趋势（早前已有 TeleRAT、IRRAT 等家族使用）。
- **MainToken 硬编码**：样本源码 `public static string MainToken = "<bot_id>:<secret>";`（img09，token 原值不进卡片）。CPU 注释还提示下一个静态字段是 `RID`，即 MainToken 与 Manager 身份是并列的配置项。
- **getMe 认 bot**：用 `https://api.telegram.org/bot<MainToken>/getMe` 得到 `{"ok":true,"result":{"id":<bot_id>,"is_bot":true,"first_name":"<bot_first_name>","username":"<...>_Bot"}}`（img10）——bot 的昵称、@username 都可直接查到；向该 bot 发 `/start` 会得到拒绝文案（img11）。
- **sender ID 白名单（核心鉴权）**：收到更新 M 后（img12 的 C# 代码）：
  - `if (M.From.Id.ToString() == inf.Manager.ChatId)` → `inf.Manager.InitMessage(M, MC)`；若 Manager.ChatId 与来源不一致还会先 `inf.Manager.ChatId = M.From.Id.ToString(); inf.Manager.SaveSetting();`（首次登记/更新 manager 的 ChatId）；
  - 否则 `UserInformation.FindUser(M.From.Id, UsersMode.Users)`：找到其他已登记用户也走 `userInformation.InitMessage(M, MC)`；
  - 都找不到 → `inf.Values.api.SendMessage(new SendMessageParams { ChatId = M.From.Id.ToString(), Text = "You Cant Use Of Bot Before Register In This Bot" })`。
- **Manager 身份可被枚举**：`public static Creator Manager = new Creator("<username>")`（img13）把 manager 的 Telegram 用户名写在源码里；原文据此在 Telegram 上搜到了该 manager 账号（img14）。
- **变种只差两项配置**：三个变种来自同一个 RAT，用不同 package 名、图标和僵尸控制器用户名重新打包；三样本唯一区别是 Manager ID 与 MainToken（= 每个变种一个独立 bot + 一个 manager）。
- **固有弱点**：token 硬编码在样本里，拿到样本就能调 getMe/getUpdates 复用攻击者的 bot 通道（参见 KB 既有卡 `hardcoded-telegram-bot-token-exfil-channel-hijack`），bot/manager 用户名也可用于溯源。

## 触发条件

- 攻击者先创建 Telegram bot 拿到 token（`<bot_id>:<secret>`），把 MainToken 与 Manager ChatId / manager 用户名编进样本；
- 受害设备可访问 `api.telegram.org`；
- 只有 manager 账号（或已登记用户）的 Telegram 账号发出的消息才会被当作命令执行，其他人只会收到拒绝文案。

## 利用步骤

1. 建 bot → 拿 MainToken（`<id>:<secret>`）+ Manager ChatId；把两者写进 RAT 源码/配置（HeroRAT 三个变种仅这两项不同）。
2. 受害者安装并授权后，RAT 经 TeleSharp（C# 的 Telegram Bot API 库）调用 Telegram REST API 接收 bot 消息（原文：查询 Telegram REST API 获取僵尸主机信息，然后发送命令给僵尸主机）。
3. 收到更新 M → 校验 `M.From.Id.ToString() == inf.Manager.ChatId` → `Manager.InitMessage(M, MC)`；否则查 `UserInformation.FindUser(M.From.Id, UsersMode.Users)`，非登记用户回 "You Cant Use Of Bot Before Register In This Bot"。
4. 白名单发送者的命令被分派执行（HeroRAT 的命令面/功能清单见 `mobile-android-herorat-xamarin-mono-fake-uninstall-disable-icon-yara`）。
5. 分析者侧：用泄露的 MainToken 调 `getMe` 拿 bot 用户名（img10），向 bot 发 `/start` 验证 sender 校验（img11），再用源码里的 Manager 用户名在 Telegram 搜到 manager 账号（img14）。

## PoC

无完整 PoC（原文未给可执行样本），只给出接口形式与 sender 校验代码（img12）：

```
if (M.From.Id.ToString() == inf.Manager.ChatId) {
    inf.Manager.InitMessage(M, MC);
} else {
    UserInformation u = UserInformation.FindUser(M.From.Id, UsersMode.Users);
    if (u != null) u.InitMessage(M, MC);
    else inf.Values.api.SendMessage(new SendMessageParams {
        ChatId = M.From.Id.ToString(),
        Text = "You Cant Use Of Bot Before Register In This Bot" });
}
```

接口形式：

```
GET https://api.telegram.org/bot<MainToken>/getMe
→ {"ok":true,"result":{"id":<bot_id>,"is_bot":true,"first_name":"<bot_first_name>","username":"<...>_Bot"}}
```

## 变体与关联

- 同族卡：`mobile-android-herorat-xamarin-mono-fake-uninstall-disable-icon-yara`（HeroRAT 样本剖析：Xamarin/Mono C#、假卸载 + 隐藏图标、权限面、功能清单、Yara）。
- KB 既有 `pentest/c2/hardcoded-telegram-bot-token-exfil-channel-hijack` 讲的是窃密木马把硬编码 bot token 当「外传」通道、分析者用 token 反查/接管（getUpdates 拉数据、转发）；本卡是 RAT 把 Telegram Bot API 当「命令 C2」并做 sender ID 白名单鉴权，场景不同。
- 原文提到的同趋势家族：TeleRAT、IRRAT（先于 HeroRAT 使用 Telegram API）。
- `mobile-android-spymax-telegram-phishing-accessibility-keylogger-gzip-c2` 是仿 Telegram 页面钓鱼投递、TCP C2，与本卡的 Telegram Bot API 无关。

## 检测与防御

- 流量：受管设备上出现对 `api.telegram.org` 的 bot API 调用（URL 路径里带 `/bot<token>/getMe`、`getUpdates`、`sendMessage`、`sendDocument`）且不是业务需要的 Telegram 客户端流量，即可疑；token 在 URL 路径中，注意日志脱敏。
- 样本静态：搜 `api.telegram.org/bot`、`MainToken`、`SendMessageParams`、`ReplyMessId`/`set_ChatId`、`get_MyManager`、`assemblies/TeleSharp.dll`（Yara 见家族卡）。
- 账号侧：bot 的 @username、manager 的 Telegram 用户名（源码 `Creator("...")`）可用于溯源与举报；拿到的 token 可调 `getMe` 验证有效性。
- 处置：吊销/举报 bot，封禁 `api.telegram.org` 相关非业务流量。
