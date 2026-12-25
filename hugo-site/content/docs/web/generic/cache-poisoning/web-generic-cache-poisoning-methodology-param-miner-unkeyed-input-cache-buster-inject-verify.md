---
id: web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify
title: Web 缓存投毒测试流程：Param Miner 猜头找未键输入 → canary 评估影响面 → cache buster 隔离注入并复验是否入缓存 → 失败则映射缓存规则与寻找可缓存目标页
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: web-cache-poisoning-methodology-unkeyed-input-inject-verify
tags:
- web
- cache-poisoning
- unkeyed-input
- methodology
- param-miner
- cache-key
- cdn
- burp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:01:34+08:00'
  notes: 已对照原文与图02/04/05核对：缓存键/未键输入/Vary 现实、cache buster（$randomplz 形式与 dontpoisoneveryone=1）、Param Miner 猜头、CNAME 确认 CDN、方法流程图（Detect unkeyed input→Explore input potential→Inject into cache，失败→Map cache rules→Find target page）与原文一致；目标域用占位符。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify/
draft: false
kb_aliases:
- Web 缓存投毒方法论
- unkeyed input 发现流程
- Param Miner Guess headers
- cache buster 破坏缓存
- 缓存键与未键输入
- cache poisoning methodology
- 缓存规则映射
---

## 一句话结论

Web 缓存投毒的通用流程是：**Detect unkeyed input → Explore input potential → Inject into cache**，注入不成再 **Map cache rules / Find target page** 回到注入；具体做法是用 Burp 扩展 Param Miner 猜请求头/Cookie 找影响响应但不进缓存键的输入，用 canary 值评估它能把响应改到什么程度，带 cache buster 参数隔离验证后去掉 buster 写入真实 URL 的缓存，再用“重发无恶意头的请求看是否仍是投毒响应 + 另一台机器访问 + 缓存头/DNS CNAME”确认缓存生效。

## 原理

- **缓存与缓存键**：共享缓存（CDN、Varnish 类反代、应用内置缓存）位于用户与源站之间，保存响应副本供后续用户复用。缓存用“缓存键”（cache key）判断两个请求是否指向同一资源；典型缓存键是 `Host` + 方法/路径 + 查询串（请求里的其它头、Cookie 通常不进键）。逐字节比较整个请求是无效的，因为 HTTP 请求充满了与资源无关的头。
- **未键输入（unkeyed input）**：由缓存键之外、且未被 `Vary` 声明入键的输入（自定义请求头、Cookie、未键查询参数等）触发并改变的响应内容，会被当作“同一资源”缓存给键相同、未键输入不同的访客。原文例：`Cookie: language=pl` 与 `language=en` 两个请求缓存键相同，第二个访客会拿到第一个访客语言的页面。
- **Vary 的现实**：站点本可用 `Vary` 响应头声明哪些请求头应入键，但实践中很少用，有的 CDN 完全忽略；开发者往往也不知道自己的应用支持由某些头驱动输入。
- **投毒的定义（图 04）**：发送一个让响应变得有害的请求，该响应被存入缓存并提供给后续用户。入口不限于未键输入（请求走私、响应拆分也能投毒），但未键输入是最常用的路径；注意它与 Web 缓存欺骗（cache deception）是两类不同攻击。
- **缓存是否成功的决定因素**：文件扩展名、内容类型、路由、状态码、响应头（`Cache-Control`、`Age`、`max-age`、`X-Cache`、`CF-Cache-Status`、`Via`、`X-Served-By` 等）。`Cache-Control: no-cache` 不代表一定不缓存，先试再判断。
- **cache buster（破坏缓存）**：缓存响应会掩盖未键输入的效果，探测时必须让每个请求的缓存键唯一（向查询串加随机值参数）。Param Miner 会给所有从 Burp 发出的请求自动追加一个固定随机值参数（如 `$randomplz` 形式），这样既能观察缓存行为又不会意外毒到其他访客；手工可用 `?dontpoisoneveryone=1` 这类一次性参数，确认后再对不带 buster 的真实 URL 投毒。
- **确认缓存层**：响应头出现 `Age`/`Via`/`X-Cache`/`X-Served-By`/`CF-Cache-Status` 等可提示缓存；对域名做 DNS 解析，看到 CNAME 指向 CDN 边缘域（如 `xxx.edgekey.net` 一类）也可确认前面有 CDN。
- **流程（图 05）**：Detect unkeyed input → Explore input potential → Inject into cache；注入失败时向下走 Map cache rules → Find target page，再回到 Inject into cache 循环。

## 触发条件

- 目标前面存在共享缓存（CDN/反代/应用内置缓存），且响应内容依赖某个不在缓存键中的输入（自定义头、Cookie、未键查询串等）。
- 缓存层愿意存储该响应：状态码、内容类型、文件扩展名、缓存头满足缓存条件。
- 存在受害者会访问、可被缓存的目标 URL（主页或公共页面）。

## 利用步骤

1. **Detect unkeyed input**：用 Param Miner（Burp Suite 扩展）的 Guess headers / Guess cookie parameters 对请求逐个试探头部与 Cookie 名并比对响应差异；或手工增删改头对比。探测全程带 cache buster。
2. **Explore input potential**：把可疑输入设为 canary 值（如 `canary` 或 Collaborator 域名），观察它出现在响应哪里、改变了什么（meta 属性、脚本地址、JS 变量、`data-*` 属性、重定向 Location 等），评估能否放大成 XSS、重定向、外部资源加载或数据源劫持。
3. **Inject into cache**：用最终 payload 对目标 URL 发请求（先带 buster 验证，再去掉 buster 打真实 URL），用同一 URL 重发“不带恶意输入”的请求看是否仍返回被投毒响应；再从另一台机器/浏览器直接访问验证；结合缓存头与 CNAME 判断缓存层与 TTL。
4. **Map cache rules / Find target page**：若没有入缓存或不生效，弄清哪些头/参数进键、缓存多久、哪些扩展名/状态码/内容类型被缓存，并寻找受害者真正会访问的可缓存页面；回到步骤 3。
5. **维持投毒**：TTL 短则持续重放，或按 `Age`/`max-age` 算过期窗口（见关联卡）在过期瞬间发出第一个请求。

## PoC

```http
# 1) 探测未键输入（带 cache buster 参数，canary 值观察反射点）
GET /en?cb=1 HTTP/1.1
Host: www.target.example
X-Forwarded-Host: canary

# 响应里出现：
# <meta property="og:image" content="https://canary/cms/social.png" />

# 2) 验证是否入缓存：同一 URL（不带恶意头）重发，响应仍是投毒版本
GET /en?cb=1 HTTP/1.1
Host: www.target.example
```

常用 cache buster：Param Miner 自动追加的随机参数（`$randomplz` 形式），或手工 `?dontpoisoneveryone=1`。

## 变体与关联

- 基本投毒（meta 属性逃逸）：[[web-generic-cache-poisoning-xfh-og-image-meta-attribute-breakout-xss]]
- 谨慎投毒（过期窗口）：[[web-generic-cache-poisoning-age-max-age-expiry-window-discreet-first-request-poison]]
- 选择性投毒（Vary）：[[web-generic-cache-poisoning-vary-user-agent-selective-targeted-poisoning]]
- 同目录既有卡：[[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]、[[web-generic-cache-poisoning-unkeyed-query-parameter-cloaking]]、[[web-generic-cache-poisoning-unkeyed-host-dom-json-innerhtml-xss]]。
- 区分：Web 缓存欺骗（cache deception）是让缓存保存私有页面，属另一类攻击，见 [[web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch]]。
- 变体：请求走私/响应拆分投毒不需要未键输入；应用内置缓存（如 Drupal）同样有键设计缺陷。

## 检测与防御

- **缓存层**：把实际参与响应生成的所有输入纳入缓存键（`Vary` 或自定义 cache key）；对携带未知/自定义头的请求绕过缓存；对含 `Set-Cookie` 的响应按规则不缓存或剥离。
- **应用层**：不信任客户端提供的 Host/`X-Forwarded-*` 等头去生成链接、脚本地址或数据源；反射进 HTML/JS 的值做按上下文编码。
- **检测**：短时间同一 URL 出现带随机查询参数与异常自定义头的探测请求；缓存响应中出现非预期域名、脚本或重定向。
- **测试卫生**：务必使用 cache buster，避免在检测真实站点时误伤其他访客；`no-cache` 响应也要实测。
