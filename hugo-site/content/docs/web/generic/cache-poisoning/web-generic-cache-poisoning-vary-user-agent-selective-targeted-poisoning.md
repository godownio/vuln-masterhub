---
id: web-generic-cache-poisoning-vary-user-agent-selective-targeted-poisoning
title: 'Vary: User-Agent 下的选择性缓存投毒：只污染指定浏览器/版本的缓存条目，可按已知受害者 UA 定向，或用常见 UA 列表覆盖多数访客并避开站点监控'
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-vary-user-agent-selective-targeting
tags:
- web
- cache-poisoning
- user-agent
- vary
- targeted
- x-forwarded-host
- unkeyed-header
- xss
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:01:48+08:00'
  notes: '已对照原文核对：Vary: User-Agent, Accept-Encoding、X-Forwarded-Host: a"><iframe onload=alert(1)> 闭合 canonical link、覆盖多数/定向已知 UA/避开站点监控三种策略均与原文一致；目标域占位。top 候选 targeted-ua-cache-key-harvest 为 UA 收集+X-Host script src 的另一流程，sink 与入口不同。未实测。'
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-vary-user-agent-selective-targeted-poisoning/
draft: false
kb_aliases:
- 选择性缓存投毒
- selective cache poisoning
- Vary User-Agent 缓存键
- 按 UA 定向缓存投毒
- canonical link 缓存投毒
- X-Forwarded-Host iframe onload
---

## 一句话结论

当响应带 `Vary: User-Agent, Accept-Encoding` 时，User-Agent 是缓存键的一部分：用 Firefox 60 的 UA 发出的带毒 `X-Forwarded-Host` 请求只会污染“Firefox 60”这一缓存条目（原文在 `<link rel="canonical" href="https://<XFH>">` 上闭合标签注入 `<iframe onload=alert(1)>`）。这使攻击变得可选：想覆盖多数访客就用常见 UA 列表逐一投毒；若已知受害者的 UA 就只投那一个条目的毒；站点监控/巡检常用别的 UA，也不会触发你的 payload。

## 原理

- **Vary 的含义**：`Vary: User-Agent, Accept-Encoding` 表示缓存键包含 User-Agent 与 Accept-Encoding；不同 UA 的请求各占一份缓存条目。原文作者通过手工测试确认 UA 确实进了键。
- **选择性**：用 Firefox 60 UA 投毒后，只有 Firefox 60 用户会命中恶意响应；其它浏览器拿到各自 UA 的正常条目。
- **放大覆盖率**：如果目标是让尽量多访客中招，就取“最流行的 User-Agent 列表”，对每个 UA 各发一次投毒请求，把所有主流 UA 条目都写毒。
- **定向个体**：如果知道某个特定用户的 UA（例如通过日志、外带），可以只投该 UA 的毒，其它人完全不受影响。
- **隐藏自己**：站点自己的监控/安全扫描通常用另一种 UA 访问；只投特定 UA 时，监控看到的仍是正常页面，不会发现投毒。
- **反射点与 payload**：`X-Forwarded-Host: a"><iframe onload=alert(1)>` 使 `<link rel="canonical" href="https://a">a<iframe onload=alert(1)></iframe>`，在页面上下文执行脚本。这个例子的结构与基础 og:image 攻击几乎相同，关键区别是 Vary 让攻击面变成按 UA 分桶。

## 触发条件

- 缓存响应带 `Vary: User-Agent`（或缓存键显式包含 UA）。
- 同时存在影响响应的未键输入（如 `X-Forwarded-Host`）；或任何能改响应内容的未键输入。
- 反射点可升级为 XSS/重定向等危害。
- 受害者使用某个可被列举或已知的 UA。

## 利用步骤

1. 用 Param Miner/手工确认 `X-Forwarded-Host` 反射（如 canonical link），且响应头为 `Vary: User-Agent, Accept-Encoding`。
2. 验证 UA 入键：分别用两个不同 UA 发带 canary 的请求，看响应/缓存是否分桶（或用同一 URL 的 `X-Cache`/`Age` 变化判断）。
3. 决定策略：
   - 覆盖多数：准备常见 UA 列表，对每个 UA 发一次带毒请求；
   - 定向：只用目标受害者的 UA 发一次带毒请求；
   - 隐身：投毒 UA 与站点监控 UA 不同即可。
4. payload 例：`X-Forwarded-Host: a"><iframe onload=alert(1)>`，响应 `<link rel="canonical" href="https://a">a<iframe onload=alert(1)></iframe>`。
5. 用相同 UA 访问目标页面确认命中恶意缓存条目。

## PoC

```http
GET / HTTP/1.1
Host: www.target.example
User-Agent: Mozilla/5.0 ... Firefox/60.0
X-Forwarded-Host: a"><iframe onload=alert(1)>

HTTP/1.1 200 OK
X-Served-By: cache-lhr6335-LHR
Vary: User-Agent, Accept-Encoding
...
<link rel="canonical" href="https://a">a<iframe onload=alert(1)>
</iframe>
```

```text
# 同一 URL 用不同 UA 请求：命中不同缓存条目
# 只对 UA=Firefox/60.0 的条目写入带毒响应
```

## 变体与关联

- 前置方法论：[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]。
- 同主题既有卡（先收集受害者 UA 再定向）：[[web-generic-cache-poisoning-targeted-ua-cache-key-harvest]]。
- 基础未键 XFH 投毒：[[web-generic-cache-poisoning-xfh-og-image-meta-attribute-breakout-xss]]；其它未键头/Cookie：[[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]。
- 变体：缓存键里其它“可被识别的维度”（Accept-Language、设备/地区标识等）也可做同样的分桶选择性投毒。

## 检测与防御

- 缓存层：不要以 UA 代替缓存键补丁；要么把真正影响响应的输入全部纳入键，要么对未键头请求不缓存；限制 Vary 组合过多造成的缓存膨胀。
- 应用层：不信任 `X-Forwarded-Host` 等头生成链接。
- 检测：同一 URL 出现“同一 UA 的投毒请求 + 随后带相同 UA 的正常访问”的模式；缓存中出现按 UA 分桶的异常响应。
