---
id: web-generic-xss-banner-id-idor-picsrc-stored
title: 多商户后台广告位 IDOR 存储 XSS：shopBannerId 越权改他店 banner，picSrc 双引号闭合注入打全站商户 Cookie
type: scenario
domain: web
path: web/generic/xss
technique: banner-id-idor-picsrc-stored-xss
tags:
- web
- xss
- stored-xss
- idor
- multi-tenant
- waf-bypass
- cookie
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1184
  verified_at: '2026-12-13T19:46:22+08:00'
  notes: 已对照原文与图 07/08 核对：Burp 请求 shopBannerId=117&picSrc=双引号闭合 img onerror=alert(document.cookie)&activityChannel=1，打开广告发布设置页弹窗回显 Cookie，存储型 XSS 成立；越权打全站按作者多账号验证自述与 shopBannerId 可控推断，卡内 confidence=medium 与边界已注明；other 场景（4 位验证码爆破、第二系统手机号替换、手册泄露弱口令撞库）均由既有卡覆盖；未实际复现
url: /docs/web/generic/xss/web-generic-xss-banner-id-idor-picsrc-stored/
draft: false
kb_aliases:
- 广告位越权存储XSS
- shopBannerId 越权
- picSrc 存储型XSS
- 后台广告设置 XSS
- 商户后台存储XSS打全站
---

## 一句话结论

多商户系统的后台「广告发布/设置」接口只按请求里的 `shopBannerId` 定位要修改的 banner，不校验它是否属于当前登录商户；且图片地址字段 `picSrc` 落库后未经 HTML 编码直接回显到页面属性中——把 `shopBannerId` 改成其它商户（或遍历）的 id、`picSrc` 填入 `"><img src=x onerror=alert(document.cookie)>` 这一类双引号闭合载荷，任何打开广告设置页的商户/管理员会话都会执行脚本，形成可批量收割全站商户 Cookie 的越权存储型 XSS。

## 原理

- **水平越权（IDOR）**：banner 的读写以客户端提交的 `shopBannerId` 为主键，服务端没有把「当前会话所属商户」与 banner 记录的归属做比对，登录任意一个弱口令商户账号即可修改任意 id 的 banner。
- **输出未编码的存储点**：`picSrc`（图片地址）作为业务字段入库，后台发布/广告设置页渲染时被原样拼进 HTML（如 `src="$picSrc"`），没有 HTML 实体编码。
- **闭合注入**：载荷以 `">` 结束原有属性值并闭合标签，再接 `<img src=x onerror=...>`；浏览器解析后 `onerror` 在页面加载时执行，且因数据已存储，每次打开该页都会触发（存储型、非一次性）。
- **为什么能打「全站」**：广告设置页是所有商户都会访问的公共功能；可以先用弱口令/复用口令批量拿到低权限商户账号（本例即如此），再用这些账号向目标 banner id 写入载荷，等待其它商户与管理员查看；管理员列表中往往能看到所有商户的广告位，命中管理员的概率随投放面扩大。
- **危害**：脚本以受害者会话执行，可读取/外带 Cookie（若未 HttpOnly 则直接劫持会话）、代发请求、继续扩散载荷，达到横向控制多个商户乃至平台管理员账号。

## 触发条件

- 存在多商户/多租户后台，广告位或类似「图片 URL 可编辑」的功能按 id 参数定位记录。
- 后端不校验记录归属（IDOR）或校验可绕过。
- 该字段在后台页面渲染时未做 HTML 编码，可闭合属性注入标签。
- 攻击者至少拥有一个可登录的商户账号（弱口令/复用口令/注册审核不严均可）；受害者会访问广告设置页（商户或管理员）。
- 无 CSP 或 CSP 未阻断内联事件（本例 `onerror` 可执行）。

## 利用步骤

1. 用弱口令进入一个商户后台，打开广告发布/设置页，正常提交一次并抓包，确认参数结构（本例为 `shopBannerId`、`picSrc`、`activityChannel`）。
2. 把 `shopBannerId` 改为目标 banner id（可从列表接口拿到，或小范围遍历测试；示例命中 117）。
3. 把 `picSrc` 改为闭合注入载荷：`"><img src=x onerror=alert(document.cookie)>`，提交保存。
4. 打开广告设置页验证弹窗（本账号已被弹窗验证），确认存储型 XSS 生效。
5. 对多个目标 banner id 批量投放；等目标商户/管理员访问广告设置页时，其 Cookie 被脚本外带到收集端。
6. 用窃得的会话 Cookie 接管对应商户/管理员账号，继续扩大控制面。

## PoC

```http
POST /<merchant-backend>/<banner-save-endpoint> HTTP/1.1
Host: target
Cookie: <任一商户会话>
Content-Type: application/x-www-form-urlencoded

shopBannerId=117&picSrc=%22%3E%3Cimg+src%3Dx+onerror%3Dalert(document.cookie)%3E%22&activityChannel=1
```

`picSrc` 解码后为：

```html
"><img src=x onerror=alert(document.cookie)>"
```

页面侧等价渲染（未编码时）：

```html
<img src=""><img src=x onerror=alert(document.cookie)>"" ...>
```

保存后任何用户打开该商户的广告设置页即弹窗。

## 变体与关联

- 变体：图片 URL、跳转链接、banner 标题等一切后台可编辑且前台/后台回显的字段都可能复现；闭合字符按输出上下文换用 `'`、`</textarea>`、`</script>` 等。
- 变体：若后台使用富文本但过滤不严，可在富文本字段直接注入事件属性或 `javascript:` 链接。
- 关联：[[web-generic-xss-jizhicms-front-article-title-admin-layui-stored-xss]]、[[web-generic-xss-cookieshop-user-profile-stored-xss-admin-list]]（商户/用户可控字段落库后在管理后台渲染的同类存储 XSS）
- 关联：库内多租户水平越权（IDOR）类卡：id 参数定位记录、缺少归属校验是共性前提。
- 边界：服务端对 `picSrc` 做协议/域名白名单（只允许 http(s) 图片）且输出时 HTML 编码，或 CSP 禁止内联脚本，则本链失效；投放后需受害者实际访问广告设置页才触发。

## 检测与防御

- 检测：广告保存请求的 `picSrc` 等字段包含 `"`、`>`、`<img`、`onerror` 等 HTML 特征；同一账号短时间内修改大量不同 `shopBannerId`；后台广告页出现异常弹窗/外联请求。
- 防御：保存与输出双侧防护——按上下文做 HTML 实体编码（属性内用引号包裹并转义），图片地址做协议与域名白名单校验；所有按 id 读写的接口强制校验记录归属（`where id=? and merchant_id=当前会话商户`）；Cookie 加 HttpOnly/SameSite；部署 CSP 禁止内联脚本；对弱口令与批量登录做风控。
