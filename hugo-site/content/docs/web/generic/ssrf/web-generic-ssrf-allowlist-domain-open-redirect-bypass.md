---
id: web-generic-ssrf-allowlist-domain-open-redirect-bypass
title: SSRF 域名白名单绕过：白名单域上的开放重定向跳到任意目标（通配子域可配合子域名接管）
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-allowlist-open-redirect-bypass
tags:
- ssrf
- allowlist
- open-redirect
- redirect
- subdomain-takeover
- blackbox
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1368
  verified_at: '2026-12-18T17:08:13+08:00'
  notes: 已对照原文全文核对：“绕过白名单和黑名单”一节 Case 1（白名单 abc.com，abc.com/?redirect=https://google.com 成功）与 Case 2（白名单 *.abc.com + 子域接管后 subdomain.abc.com/?redirect=... 成功）两例的 URL 与结论均与原文一致；卡片把原文两句案例扩展为通用步骤，已在正文注明原文只有文字说明无产品验证并把 confidence 设为 low；PoC 未执行；原文无版本信息，未设 affected_versions。
url: /docs/web/generic/ssrf/web-generic-ssrf-allowlist-domain-open-redirect-bypass/
draft: false
kb_aliases:
- SSRF 白名单开放重定向绕过
- 白名单域名 302 绕过 SSRF
- SSRF allowlist open redirect
- 白名单域跳板 SSRF
- 通配子域 SSRF 白名单绕过
---

## 一句话结论

若 SSRF 只校验初始 URL 的 host 是否在白名单（精确域名，或 `*.abc.com` 通配子域），却不限制重定向，则可在白名单域上找开放重定向端点（如 `?redirect=https://...`），或对通配子域里的悬空子域做子域名接管，把服务端请求跳到任意（内网/元数据）目标——跳转后的目标不再过白名单校验。

## 原理

- **校验对象与最终请求对象不一致**：白名单检查的是攻击者提交的初始 URL；HTTP 客户端默认跟随 3xx，`Location` 可指向任意 host，而跳转目标不会再经过应用层校验（除非应用显式对每一跳重新校验）。
- **开放重定向**：白名单域本身常带有跳转参数（登录后 `redirect`/`next`/`returnUrl`、分享短链、广告跳转等）。若该参数不限制目标域，就构成一个“白名单域上的跳板”：`http://abc.com/?redirect=https://google.com` 初始 host 合法（abc.com），服务端跟随 302 后请求 google.com；把参数换成内网地址即可做内网 SSRF。
- **通配子域白名单 + 子域名接管**：若白名单写成 `*.abc.com`，而某个子域存在悬空 CNAME/A 记录（指向已释放的云主机/服务，可被第三方注册），攻击者接管该子域后即可在其上返回任意 302（或直接托管内容），用 `http://subdomain.abc.com/?redirect=https://google.com` 这类 URL 通过白名单并跳到目标。
- 原文（SSRF 类型与利用方法）在“绕过白名单和黑名单”一节给出这两个案例，只有文字说明与示例 URL，无特定产品验证号；属于通用思路。

## 触发条件

- SSRF 入口只对初始 URL 的 host 做域名白名单（精确域名或通配子域），不做每跳重定向校验、限制重定向协议或目标 IP。
- 白名单域存在开放重定向（任意可控跳转参数），或通配白名单下的子域存在可接管的悬空记录/已被接管的子域。
- 服务端 HTTP 客户端跟随重定向（默认行为）。
- 服务端可出网到跳转后的目标（内网/云元数据/外网）。

## 利用步骤

1. 用非白名单 URL（如 `https://google.com`）确认被拦截，摸清白名单是精确域还是 `*.abc.com` 通配。
2. 精确白名单：在白名单域上寻找开放重定向——常见参数 `redirect`/`url`/`next`/`returnUrl`/`callback`/`to`，或登录/登出/分享/广告跳转端点；确认可 302 到任意外部域。
3. 构造 `http://example.com/ssrf.php?url=http://abc.com/?redirect=https://google.com`，成功获取外部目标即证明白名单被绕过；再把跳转目标换成 `http://127.0.0.1:<port>/`、`http://169.254.169.254/latest/meta-data/` 等打内网。
4. 通配白名单：枚举 `*.abc.com` 的子域，找 CNAME 指向已释放云服务（返回 NXDOMAIN/可被注册）的悬空子域；接管后在其上建一个 302 到目标，再用 `http://subdomain.abc.com/?redirect=...` 通过白名单。
5. 若跳转受限（只能同域跳转），尝试 `//`、`https:` 前缀、反斜杠、`@`、URL 编码等绕法，或把开放重定向与其它白名单旁路组合。

## PoC

```text
# Case 1: 白名单 abc.com，白名单域上存在开放重定向
http://example.com/ssrf.php?url=https://google.com
# -> 被拒（不在白名单）
http://example.com/ssrf.php?url=http://abc.com/?redirect=https://google.com
# -> 通过校验，服务端跟随 302，成功取到 google.com
# 靶向内网：
http://example.com/ssrf.php?url=http://abc.com/?redirect=http://127.0.0.1:8080/

# Case 2: 白名单 *.abc.com，subdomain.abc.com 被接管
http://example.com/ssrf.php?url=http://subdomain.abc.com/?redirect=https://google.com
# -> host 属于 *.abc.com 通过白名单，被接管的子域返回 302 -> google.com
```

## 变体与关联

- 变体：白名单域上的短链服务/分享服务（如 tinyurl 一类）转发也可作跳板，见 [[web-generic-ssrf-microstrategy-shorturl-tinyurl-allowlist-echo]]。
- 变体：同一域内的 30x 端点链 + 开放重定向的组合利用，见 [[web-generic-ssrf-path-traversal-redirect-chain-host-escape]]。
- 关联：子域接管本体见 [[cloud-subdomain-takeover-dangling-cname-trafficmanager-register]]；302 换协议（gopher）见 [[web-generic-ssrf-curl-redirect-protocol-surface-suffix-whitelist-bypass]]。
- 关联：其他白名单解析差异绕过（userinfo/子域前缀/nip.io/重定向参数后缀正则）见同目录各 allowlist 卡。

## 检测与防御

- 防御：对 SSRF 请求禁用重定向，或对每一跳重定向重新做完整校验（解析后 IP 级校验 + 域名白名单）；白名单尽量精确到主机名，避免 `*.domain` 通配；定期清理悬空 DNS 记录。
- 检测：出站请求出现白名单域返回 3xx 且 `Location` host 不在白名单；白名单域上带外部 URL 参数的异常跳转；悬空子域的 DNS 解析变化。
