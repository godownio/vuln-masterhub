---
id: ctf-web-appcache-fallback-prefix-match-retry-timing-token-leak
title: Pwn2Win 2021 MessageKeeper：AppCache FALLBACK 前缀匹配 + Chrome 401 重试时序，逐字符泄露 admin token
type: scenario
domain: ctf
path: ctf/web
technique: appcache-fallback-prefix-match-retry-timing-oracle
tags:
- ctf
- appcache
- xs-leaks
- side-channel
- chrome
- timing
- jsonp
- csp
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T14:05:42+08:00'
  notes: 已对照原文Pwn2Win 2021 MessageKeeper一节与图01-05核对：JSONP /user?token=&callback=注入、CSP default-src none、首页script src调用(图01-02)；manifest缓存/?cached限制FALLBACK作用域+/logout致401+/user?token=a前缀匹配/static/background.png；图03为gist两载iframes计时解释，图04-05为作者实测：fallback不缓存触发URI、时间差来自401 retry而匹配fallback不retry，卡片已如实呈现该修正；CTF题属可复用AppCache侧信道技巧；未验证点：无完整exp与flag获取截图
url: /docs/ctf/web/ctf-web-appcache-fallback-prefix-match-retry-timing-token-leak/
draft: false
kb_aliases:
- Pwn2Win 2021 MessageKeeper
- AppCache FALLBACK oracle
- 401 retry timing
- anti-XSSI token 泄露
- manifest FALLBACK prefix match
---

## 一句话结论

Pwn2Win 2021 MessageKeeper 的 JSONP 接口存在任意 HTML 注入但 CSP 为 `default-src 'none'`，flag 需 admin 的 token；利用 AppCache 清单把 `FALLBACK: /user?token=a /static/background.png` 作用域限制在 `/?cached`，当 admin 已 logout 使 `/user` 返回 401 时，若真实 `/user?token=<真token>` 与 fallback 源前缀匹配，浏览器不再重试 401 而改加载可缓存的 background.png，第二次 iframe 加载更快；用 Chrome 前缀匹配逐字符 oracle 出 token。

## 原理

- 题目：`/user?token=<token>&callback=<html注入>` 返回 flag 且允许 HTML 注入，但 CSP `default-src 'none'` 使常规 XSS/外链失效；首页脚本以 `<script src="/user?token=...&callback=showUserInformation">` 调用该接口，需要 admin 的 token。
- 攻击者可控 manifest：`CACHE MANIFEST` 第一行缓存 `/?cached`（加参数把 FALLBACK 作用域限制在该 URI，避免影响 `/`），`FALLBACK: /user?token=a /static/background.png`，并可申请任意 origin 的 `ORIGIN-TRIAL` token 让旧版 Chrome 接受 AppCache。
- 让 admin 先访问 `/logout` 使 `/user` 未登录返回 401，从而触发 FALLBACK。
- 首次访问 `/?cached` 时，页面 script src 请求真实 `/user?token=<真token>`：若该 URL 与 fallback 源 `/user?token=a` 前缀匹配，浏览器用 `/static/background.png` 代替（该资源带 `Cache-Control: public, max-age=14400`，可缓存），且被 401 的 `/user` 请求不再重试；不匹配时浏览器会重试 401 请求。
- 把 `/?{候选}` 两次加载进 iframe 并测量耗时：第二次明显更快（命中 disk cache/无重试）说明候选前缀与 admin token 匹配；结合 Chrome 对 NETWORK/FALLBACK 的前缀匹配，可逐字符爆破 token。
- 原文作者实测澄清：FALLBACK 本身不会缓存「触发 FALLBACK 的 URI」的响应，时间差来自 Chrome 对未匹配 fallback 的 401 请求进行 retry，而匹配 fallback 的请求不 retry（图04/05 的 disk cache 与 401 耗时对比）。

## 触发条件

- 目标使用存在 AppCache 前缀匹配与 401 retry 行为的旧版 Chrome（可用 origin trial 开启 AppCache），且攻击者可控制/注册 manifest。
- 页面存在由攻击者可控清单限制作用域的 FALLBACK，且被探测 URL 会返回 401/错误以触发 fallback。
- 受害者会访问攻击者页面并加载目标站点的 `/?cached`（通常通过 bot/iframe 注入）。
- 攻击者能测量 iframe 加载时间（计时侧信道）。

## 利用步骤

1. 注册可作用于目标 origin 的 Origin Trial token，准备 manifest 与攻击页面。
2. manifest：缓存 `/?cached`，`FALLBACK: /user?token=<候选前缀> /static/background.png`。
3. 让受害者（admin bot）先访问 `/logout`，再加载攻击页面使 AppCache 注册。
4. 将 `/?cached` 两次加载进 iframe 并测量耗时；第二次更快则候选前缀匹配 admin token。
5. 逐字符扩展 `token` 前缀，重复 3-4，直到完整 token。
6. 用泄露的 token 请求 `/user?token=<token>&callback=...` 获取 flag。

## PoC

```text
# manifest
CACHE MANIFEST
/?cached

FALLBACK:
/user?token=<candidate_prefix> /static/background.png

ORIGIN-TRIAL:
${trial_token}
#
```

```text
# 计时 oracle 伪代码
for ch in charset:
  set_fallback("/user?token=" + known + ch)
  t1 = load_iframe("/?cached")
  t2 = load_iframe("/?cached")
  if t2 much_faster_than(t1): known += ch; break
```

## 变体与关联

- 变体：同原理可用于任何带 401/错误重试差异的 FALLBACK 探测；不依赖 `isPattern` 的前缀匹配使 payload 更短。
- 关联：AppCache NETWORK 字段跳转目标 oracle（CVE-2021-21168 前缀匹配）为同类浏览器侧信道；CACHE 字段登录状态 oracle 可先判定登录。
- 边界：Chrome 93 移除 AppCache；现代浏览器无 origin trial；计时噪声/网络抖动影响判定，需要多次采样。

## 检测与防御

- 检测：攻击者域收到 oracle 请求；浏览器加载外部 manifest/AppCache；异常 iframe 加载时序。
- 防御：升级浏览器移除 AppCache；JSONP 接口统一返回与 token 无关的响应并禁用 HTML 注入；CSP 与 X-Content-Type-Options 加固；对敏感 token 做响应一致性处理。
