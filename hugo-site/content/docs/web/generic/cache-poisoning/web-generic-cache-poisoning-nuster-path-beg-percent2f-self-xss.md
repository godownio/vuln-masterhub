---
id: web-generic-cache-poisoning-nuster-path-beg-percent2f-self-xss
title: 缓存代理按未解码路径前缀（Nuster path_beg /img/）+ 后端解码 %2f：/img/..%2faccount/attacker/ 把 self-XSS 响应缓存给所有用户
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: nuster-path-beg-encoded-slash-self-xss-cache-poisoning
tags:
- cache-poisoning
- cache
- nuster
- haproxy
- self-xss
- xss
- path-normalization
- percent-encoded-slash
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:17:34+08:00'
  notes: V1340 已对照原文全文核对：nuster rule img ttl 1d if { path_beg /img/ } 配置、/img/..%2faccount/attacker/ 未解码前缀缓存 + 后端解码 %2f 归一化到 /account/attacker/ self-XSS 页面的链与原文一致；dedup new 复核成立；原文未给受影响版本。未实机复现。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-nuster-path-beg-percent2f-self-xss/
draft: false
kb_aliases:
- Nuster 缓存投毒
- path_beg 缓存绕过
- '%2f 缓存投毒 self-XSS'
- self-XSS 缓存放大
- 编码斜杠 缓存投毒
---

## 一句话结论

Nuster（基于 HAProxy 的缓存代理）按未解码的原始路径前缀决定是否缓存（`nuster rule img ttl 1d if { path_beg /img/ }`），而 Web 应用会解码 `%2f` 并把 `/img/..%2faccount/attacker/` 归一化路由到 `/account/attacker/`；攻击者让该 URL 的响应（自己账户下才触发的 self-XSS 页面）被缓存，其他用户访问同一 URL 时从缓存拿到带 XSS payload 的响应，self-XSS 变成可影响任意用户的 XSS。

## 原理

- 缓存规则与后端路由对同一 URL 的解析不一致：Nuster 在解码前按 `path_beg /img/` 匹配原始串（以 `/img/` 开头）→ 决定缓存；应用解码 `%2f` 得到 `/img/../account/attacker/`，再归约 `..` → `/account/attacker/`（self-XSS 页面）。
- self-XSS 原本只对攻击者自己的账户触发、无法伤害他人；但缓存键是带 `/img/` 的 URL，响应被缓存后由该 URL 的所有访问者共享。
- 由于缓存键与后端真实资源不一致、且前缀规则在解码前判断，这条路径把“仅自己可见”的 XSS 变成缓存中的公共响应 → 所有请求该 URL 的用户都会执行 XSS（从 self-XSS 到正常 XSS）。
- 浏览器侧：Chrome/IE 不解码 URL 中的 `%2f`，会把 `/img/..%2faccount/attacker/` 原样发出（原文还提到 Safari 不解码路径、旧版 Firefox 等浏览器规范化差异，是这类攻击可利用的投放条件）。

## 触发条件

- 缓存代理按原始/未解码路径前缀匹配规则开启缓存（Nuster `path_beg`）。
- 后端应用会对 `%2f` 解码并做 `..` 归一化，使该 URL 命中不同资源。
- 站点存在 self-XSS（只有攻击者自己账户能触发）且可被该归一化路径命中。
- 缓存对匿名用户共享，且响应会被缓存（无 Set-Cookie 等阻断）。

## 利用步骤

1. 确认缓存代理的前缀缓存规则（如 /img/ 下路径被缓存）。
2. 找到 self-XSS 端点（如 /account/<self>/ 页面回显可控内容）。
3. 构造 `/img/..%2faccount/<self>/`，确认缓存代理缓存了应用返回的含 XSS 的响应。
4. 诱导其他用户访问该 URL（或直接请求），其浏览器执行缓存中的 XSS。
5. 记录缓存命中与执行效果。

## PoC

```nginx
# Nuster 配置（基于 HAProxy）
nuster cache on
nuster rule img ttl 1d if { path_beg /img/ }
```

```http
GET /img/..%2faccount/attacker/ HTTP/1.1
Host: victim.example
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 关联：[[web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch]]（缓存与源站归一化错位的通用场景；本卡是 self-XSS → 缓存投毒的利用分支）。
- 关联：[[web-generic-xss-self-xss-csrf-auto-create]]、[[web-generic-xss-self-xss-oauth-login-csrf-iframe-sso-escalation]]（self-XSS 的其他放大路径）。
- 变体：前缀可换成任何被缓存的静态目录；编码可换 `%2f`、`%2F`、`%2e%2e%2f` 等，视代理/后端解码差异。

## 检测与防御

- 检测：缓存中出现含 `%2f`/`..` 的键；同一 URL 返回带脚本的响应；缓存代理与后端对同一路径的规范化不一致。
- 防御：缓存规则基于解码并归一化后的路径；拒绝含 `..`、编码斜杠的路径；需要身份区分的响应不缓存（`Cache-Control: private, no-store`、`Vary: Cookie`）；修复 self-XSS。
