---
id: web-generic-auth-wechat-appsecret-40164-oracle-miniprogram-config-pivot
title: 微信 AppSecret 泄露被 IP 白名单挡住（40164）时：以 40164 判定凭据有效，再横向小程序 getConfig 接口取另一组未设白名单的 AppID/AppSecret 换 token
type: scenario
domain: web
path: web/generic/auth
technique: wechat-appsecret-40164-oracle-miniprogram-config-pivot
tags:
- wechat
- miniprogram
- appsecret
- access-token
- credential-leak
- ip-whitelist
- recon
- api-abuse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1173
  verified_at: '2026-12-13T16:48:27+08:00'
  notes: 已对照原文全文20图核对：40164作为密钥有效但IP受限的判定、FOFA检索、edu主站源码密钥40164、小程序getConfig未授权返回另一组密钥、新token调get_api_domain_ip成功，均与图文一致；图19文案与截图接口不一致（qyapi gettoken）已在卡中注明；未填affected_versions；--force理由成立：与既有前端泄露换token卡相比增加了40164判定与横向配置接口换token场景
url: /docs/web/generic/auth/web-generic-auth-wechat-appsecret-40164-oracle-miniprogram-config-pivot/
draft: false
kb_aliases:
- 微信 40164
- invalid ip not in whitelist
- AppSecret 泄露 IP 白名单
- 小程序 getConfig 泄露 AppSecret
- 微信 token 横向获取
- 微信 access_token 白名单绕过
---

## 一句话结论

网页源码/前端注释里拿到的微信 AppID+AppSecret 换 `access_token` 时若返回 `errcode 40164`（`invalid ip ... not in whitelist`），说明密钥本身**有效**、只是调用方 IP 不在账号白名单；这时不必放弃：按组织名横向找其小程序/服务号的业务接口（如 `/mobile/serve/wechat/getConfig`），这类配置接口常未授权返回另一组 `appId/appSecret`，且对应应用往往没配 IP 白名单，用新密钥再次 `cgi-bin/token` 即可换到 `access_token`，以账号身份调用官方接口。

## 原理

- **错误码是凭据判定信号**：`/cgi-bin/token` 依次校验 `appid`、`secret` 与来源 IP，错误码可区分 `40013 invalid appid`（AppID 不存在）、`40125 invalid secret`（Secret 错误）、`40164 invalid ip ... not in whitelist`（**appid+secret 已通过、仅 IP 被限制**）。因此 40164 是"泄露的密钥真实有效"的可靠判断，且该请求本身不会换来 token、不扰动业务。
- **白名单是账号级、按应用配置的**：公众号/小程序后台可设置 IP 白名单，只允许业务服务器出口 IP 换 token；但同一组织常有多个小程序/公众号/服务号（不同部门、不同外包供应商）分别维护，安全基线不一致。
- **小程序配置接口常直接下发密钥**：小程序前端需要 `appId` 等配置，后端常提供 `getConfig` 一类接口把 `appId`、`appSecret`、`hasScanQRCode` 等一并返回；若该接口未鉴权（打开小程序即可抓包访问），即成新的密钥泄露点。原文案例：主站页面源码里的密钥被 IP 白名单挡住（40164），改从学校小程序的 `/mobile/serve/wechat/getConfig` 拿到另一组 appId/appSecret，换 token 成功。
- **发现面**：`FOFA` 类空间测绘可用 body 关键词批量找泄露：`(body="appId" && body="appSecret") && body="access_token"`（页面/脚本里同时出现 appId、appSecret 与 access_token 字样，常见于调试页、配置页、注释掉的内联请求 URL）。
- **为什么算绕过**：白名单只保护配置了它的那个应用；获取到同组织另一个未设白名单应用的账号级凭据后，攻击面等价于既有"前端 AppSecret 泄露 → access_token 接管"链（见关联卡），且 access_token 是账号级凭证，调用接口时微信侧无法区分真实业务方。

## 触发条件

- 目标存在 AppID/AppSecret 泄露（页面源码、前端注释、配置接口返回、公开仓库等），且泄露账号配置了 IP 白名单（直接换 token 返回 40164）。
- 同组织存在其他小程序/公众号/服务号应用，其配置接口（如 `getConfig`）未授权返回 `appId/appSecret`，且该应用未配置 IP 白名单。
- 攻击者可出网访问 `api.weixin.qq.com`；抓取小程序接口需在授权范围内。
- `AppSecret` 未被重置（重置后旧值立即失效）。

## 利用步骤

1. 从页面源码/前端产物/空间测绘结果提取 `appId`+`appSecret`；调 `cgi-bin/token` 观察错误码：`40164` 记为"有效但 IP 受限"，`40013`/`40125` 记为无效，避免无意义重试。
2. 记录 40164 响应作为密钥有效证据（含 rid），不要在短时间内高频重试触发风控。
3. 按组织名枚举其小程序/服务号，抓取其后端接口（授权范围内）；重点找 `getConfig`、`/api/wx/init` 一类配置接口，检查是否未授权返回 `appId/appSecret`（常见 JSON：`{"code":0,"data":{"appId":"wx...","appSecret":"...","hasScanQRCode":"0"}}`）。
4. 用新一组密钥调 `https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=<APPID2>&secret=<SECRET2>`；返回 `access_token` 与 `expires_in=7200` 即成功。
5. 用 token 调只读接口验证权限（如 `get_api_domain_ip`、`getcallbackip`），并在授权范围内评估账号可用接口（模板消息、菜单、素材等，见关联卡）；不要进行群发或修改线上配置。
6. 若新应用也被白名单挡住，继续横向其他小程序/公众号/企业微信应用，或回到更基础的资产收集找测试环境（测试号通常不设白名单）。

## PoC

```bash
# 1) 主站泄露的密钥：40164 = 凭据有效但 IP 不在白名单
curl -s 'https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=<APPID1>&secret=<SECRET1>'
# {"errcode":40164,"errmsg":"invalid ip 22.x.x.x ipv6 ::ffff:..., not in whitelist rid: ..."}

# 2) 横向：小程序配置接口未授权下发另一组密钥
curl -s 'https://<target>.edu.cn/mobile/serve/wechat/getConfig'
# {"code":0,"msg":null,"data":{"appId":"wx...","appSecret":"...","hasScanQRCode":"0"}}

# 3) 新密钥换 token（成功）
curl -s 'https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=<APPID2>&secret=<SECRET2>'
# {"access_token":"ACCESS_TOKEN","expires_in":7200}

# 4) 用 token 调官方接口验证
curl -s 'https://api.weixin.qq.com/cgi-bin/get_api_domain_ip?access_token=<ACCESS_TOKEN>'
# {"ip_list":["..."]}
```

说明：原文在该链中展示的"换 token 成功"截图实为 `qyapi.weixin.qq.com/cgi-bin/gettoken`（corpid/corpsecret 企业微信接口）的成功回显，与文案的 `api.weixin.qq.com/cgi-bin/token` 不一致；但随后用 `access_token` 调 `api.weixin.qq.com/cgi-bin/get_api_domain_ip` 成功返回 `ip_list`，说明微信侧 token 确实有效。卡片按"主站密钥 40164 → 小程序配置接口横向 → 新 token"整理，未在本机复现。

## 变体与关联

- 主链：[[web-generic-auth-wechat-appid-appsecret-frontend-leak-access-token]]（前端 AppSecret 泄露 → `cgi-bin/token` → access_token 接管官方接口权限）；本卡补充的是"被 IP 白名单挡住后的判定与横向换 token"。
- 同生态：[[pentest-recon-wecom-corpsecret-token-org-oa-recon]]（企业微信 corpsecret → gettoken → 通讯录/打卡枚举，`qyapi` 接口）；[[pentest-recon-dingtalk-appkey-log-leak-token-org-recon]]（钉钉日志泄露 appkey/appsecret → accessToken → 角色/成员枚举）。
- 资产与抓包：[[pentest-recon-wechat-miniprogram-official-account-asset-discovery]]（按组织名枚举小程序/公众号）、[[pentest-recon-miniprogram-unpack-test-domain-fofa-backend-pivot]]（小程序解包找测试域名与后端）。
- 变体：`getConfig` 接口名可换成 `/api/wx/init`、`/wx/config` 等；泄露面可换成小程序包（`wxapkg` 解包全局搜 `appid`/`appSecret`）或公开仓库；40164 也可出现在企业微信 `qyapi` 的 corpid/corpsecret 链上。
- 边界：`AppSecret` 被重置；所有应用都配置了白名单且无测试号/测试环境；配置接口已鉴权；小程序需登录且抓包被证书固定阻断时，横向失败。

## 检测与防御

- 防御：`AppSecret` 只存在于服务端，前端/配置接口一律不下发；对全部小程序/公众号/服务号统一配置 IP 白名单或可信域名，并纳入资产台账定期巡检；泄露后立即重置 AppSecret。
- 检测：`/cgi-bin/token` 的 40164 记录来自非业务出口 IP（说明有人在用泄露密钥试探）；同一账号短时间多地换 token；小程序配置接口未登录访问；`get_api_domain_ip`/`getcallbackip` 等枚举调用与随后异常只读遍历；前端产物中出现 32 位十六进制 AppSecret。
- 合规：空间测绘与小程序抓包须在授权范围内，避免对生产账号做高频探测。
