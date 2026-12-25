---
id: web-generic-auth-sms-content-download-url-parameter-phishing
title: 短信发送接口的可控链接参数（如 DOWNLOAD_URL）被篡改：借官方号码与签名下发钓鱼/木马下载链接
type: scenario
domain: web
path: web/generic/auth
technique: sms-template-url-parameter-tamper-phishing
tags:
- web
- sms
- phishing
- parameter-tampering
- business-logic
- social-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1003
  verified_at: '2026-11-22T02:17:47+08:00'
  notes: 已对照原文核对；原文TikTok案例的短信下载链接取自请求download_url参数，img09可见GET /node/send/download_link?...&download_url=https://attacker.com（Host www.tiktok.com），img10短信列表可见[TikTok]官方Sender下出现被篡改为https://google.com的下载链接及空链接、另有正规go.onelink.me链接，佐证参数可控；12张图抽读08/09/10三张关键图，其余按图片预算策略性未读；卡片PoC中的/api/sms/sendDownload为通用示例端点，非原文真实接口（真实接口见img09），属示意用法不影响手法结论；原文未给CVE与受影响版本，cve为空、未填affected_versions正确；dedup首条为卡片自身自匹配，dup-scan无pair；未实际执行PoC
url: /docs/web/generic/auth/web-generic-auth-sms-content-download-url-parameter-phishing/
draft: false
kb_aliases:
- 自定义短信内容
- DOWNLOAD_URL 篡改
- 短信内容注入
- TikTok 短信钓鱼
- 官方短信发钓鱼链接
- 短信模板变量可控
---

## 一句话结论

当站点提供「向自己发送短信下载 App / 分享链接」类功能，且短信正文中的链接直接来自请求参数（原文 TikTok 案例为 `DOWNLOAD_URL`）时，攻击者篡改该参数即可让**官方号码与签名**下发指向钓鱼站或木马下载的链接；收信人因信任官方短信通道而更易点击，形成高可信度的钓鱼投递。

## 原理

- **短信正文由服务端模板拼接**：短信内容 = 固定文案 + 请求带来的变量（下载链接、邀请码、用户名等），服务端把变量原样拼进短信交给网关发送。
- **缺少 URL 白名单/签名校验**：服务端既不校验参数的域名是否属于自家资产，也不对链接做签名或一次性 token，参数完全由客户端控制；短信网关只负责投递，不判断内容合法性。
- **信任转移**：短信来自官方号码/签名通道，收信人看到的是真实服务商的短信会话，钓鱼链接的可信度远高于陌生号码短信；链接可指向仿冒登录页窃取凭据，或指向恶意 APK 诱导安装。
- **与普通参数篡改的区别**：危害不发生在服务端数据上，而是把官方短信通道变成「可信钓鱼分发器」，属于业务逻辑/内容注入类问题。
- 原文 TikTok 案例：主站提供向自己发送 SMS 以下载 App 的功能，短信中的下载链接取自 `DOWNLOAD_URL` 参数，篡改后收到的短信内链接即被替换（原文截图 08–10）。

## 触发条件

- 存在向用户手机发送含**请求可控 URL** 的短信功能（下载 App、分享/邀请、订单链接等）。
- 该 URL 参数随请求明文提交，服务端无域名白名单、无签名校验、无内容审核。
- 短信由官方号码/签名通道发出（可信度来源），且接收人会点击短信内链接。

## 利用步骤

1. 抓包定位「发送短信」接口与短信模板变量（如 `DOWNLOAD_URL`、`url`、`link`）。
2. 将变量改为攻击者控制的链接（仿冒登录页、恶意 APK 下载、短链跳转）。
3. 触发发送给自己验证短信内容（原文即先发给自己确认）；确认官方号码收到的短信中链接已被替换。
4. 把该功能/链接用于对目标的钓鱼投递（诱导目标自行触发发送，或直接转发短信内容），收集凭据或诱导安装木马。
5. 结合短链与仿冒页面提高点击率；必要时用与官方相似的域名。

## PoC

```http
POST /api/sms/sendDownload HTTP/1.1
Host: target
Content-Type: application/json

{"phone":"<victim>","DOWNLOAD_URL":"https://evil.example/app-release.apk"}
```

短信正文（示例）：

```text
【官方应用】点击链接下载 App：https://evil.example/app-release.apk
```

原文 TikTok 案例即为篡改 `DOWNLOAD_URL` 后，官方短信中的下载链接被替换为攻击者链接（img10 为手机收到的短信）。

## 变体与关联

- 变体：短信模板中的其它变量同样可注入（用户名/订单号位置可插入文字与链接，实施话术诈骗）；部分系统对链接做短链包装但不校验目标域名，仍可绕。
- 变体：短信发送接口本身可自定义接收号码时，可批量向他人投递（与短信轰炸卡的发送面重叠，但目的不同：轰炸是骚扰/消耗，本卡是钓鱼投递）。
- 与 [[web-generic-open-redirect-qrcode-share-url-param]] 对比：那张卡是网页/二维码跳转参数被篡改导致钓鱼跳转；本卡是把可控链接直接写进官方短信正文，投递渠道与信任来源不同。
- 关联：[[web-generic-auth-sms-bombing-rate-limit-bypass]]（同一发送接口的频控绕过）、[[web-generic-auth-sms-captcha-type-param-validcode-removal-bypass]]（发送前置校验绕过）。

## 检测与防御

- 修复：短信模板中的 URL 必须使用服务端固定值或白名单域名；若必须动态，改为服务端签发的短链/一次性 token，禁止客户端直接传链接。
- 加固：短信模板变量做转义与长度限制；发送接口加图形/滑块验证码与频控；短信内容审核与链接安全扫描；对异常域名告警。
- 检测：短信发送请求中出现外部域名/短链；同一号码高频发送；短信正文中的链接与业务域名不一致。
