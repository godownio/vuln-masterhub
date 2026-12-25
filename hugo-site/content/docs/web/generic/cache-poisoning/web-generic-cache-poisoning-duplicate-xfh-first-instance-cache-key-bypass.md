---
id: web-generic-cache-poisoning-duplicate-xfh-first-instance-cache-key-bypass
title: 绕过“X-Forwarded-Host 入缓存键”的缓存投毒防御：缓存键只取每个请求头第一个实例，且头值等于 Host 时不入键——发两条 X-Forwarded-Host（首条=Host 无害、次条带 payload），后端逗号拼接两头反射出攻击者 URL 而缓存键仍是 https://waf.party/
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-key-first-header-instance-host-equal-omitted-duplicate-xfh-bypass
tags:
- web
- cache-poisoning
- cache-key
- x-forwarded-host
- duplicate-header
- cdn
- cloudflare
- xss
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:51:07+08:00'
  notes: 已对照原文核对：WAF 拦 < 返回 403、X-Forwarded-Host 入缓存键（修复前 https://waf.party/、修复后 https://waf.party/|evil.net）、头值等于 Host 时不入键（键回 https://waf.party/）、只取每个头第一个实例、后端逗号拼接反射及原文请求示例均一致；原文列出 Tesla WAF 403 缓存与 X-Forwarded-Host 端口注入 301 两例仅作背景且属持久 DoS，被跳过合理；未独立复现。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-duplicate-xfh-first-instance-cache-key-bypass/
draft: false
kb_aliases:
- X-Forwarded-Host 缓存键绕过
- Cloudflare 缓存键绕过
- 重复 X-Forwarded-Host 缓存投毒
- 缓存键只取第一个头实例
- 头值等于 Host 省略缓存键
- 缓存投毒防御绕过
---

## 一句话结论

Cloudflare 针对缓存投毒做了两层加固——WAF 拦截请求头里的 `<` 等 XSS 字符、并把 `X-Forwarded-Host` 加入默认缓存键（`https://waf.party/|evil.net`）——但可被两步绕过：缓存键有一个“小优化”，头值等于 Host（`Host: waf.party` + `X-Forwarded-Host: waf.party`）时该头不进缓存键，键回到 `https://waf.party/`；同时 Cloudflare 只查看每个请求头的第一个实例。攻击者发两条 `X-Forwarded-Host`：首条 `waf.party`（无 `<`、过 WAF 且触发键省略），次条 `evil.net"/><script...`；后端把重复头用逗号拼接成 `https://waf.party, evil.net"/><script...` 反射进页面，而被投毒的响应按未带攻击者头的键 `https://waf.party/` 缓存，后续所有访问者命中。

## 原理

- **背景：两层缓存投毒防御**：Cloudflare 先给 WAF 加了规则，拦截请求头中的 `<` 等类 XSS 字符（如 `X-Forwarded-Host: xss<` 直接返回 `HTTP/1.1 403 Forbidden`）；更强的一层是把 `X-Forwarded-Host` 等头纳入默认缓存键——修复前键是 `https://waf.party/`，修复后是 `https://waf.party/|evil.net`，攻击者改头就换键，理论上无法把恶意响应缓存给别人。
- **缺陷一：键归一化的“小优化”**：若请求头 `X-Forwarded-Host` 的值与 `Host` 头匹配（原文示例两者都是 `waf.party`），Cloudflare 认为这个头与 Host 重复、不把它写进缓存键，缓存键又变回 `https://waf.party/`。也就是说只要第一个 `X-Forwarded-Host` 等于 Host，这个头对缓存键就“隐身”了。
- **缺陷二：只取每个请求头的第一个实例**：Cloudflare 的 WAF 检查和缓存键计算都只看第一份 `X-Forwarded-Host`；而源站后端框架按 HTTP 惯例把同名头的多个值用逗号连接——`waf.party` + `evil.net"/><script...` → `waf.party, evil.net"/><script...`，并把它反射进 `<a href="https://...">` 之类的 HTML 上下文。
- **组合效果**：首实例无害（没有 `<`，过 WAF；且等于 Host，被从缓存键剔除），次实例带 payload。源站响应 `<a href="https://waf.party, evil.net"/><script...` 被缓存按 `https://waf.party/` 这个键存下，任何访问该 URL 的用户都拿到带脚本的页面（缓存放大 XSS）；WAF 的 `<` 规则同样失效，因为它检查的首实例不含 `<`。
- **为什么成立**：缓存层与源站对“同名请求头出现多次”的语义不一致（缓存层取第一实例且可被攻击者设为无害值；后端逗号拼接全部值并输出到 HTML），再叠加“与 Host 相同的头值可省略”的键优化，产生键与实际渲染输入的分离。原文称已把该缓存键绕过报告给 Cloudflare，随后被修补（该绕过是当时 Cloudflare 的具体实现缺陷）。
- **同文提到的其他加固失误（仅作背景）**：有站点把 WAF 返回的 403 响应也缓存进共享缓存，导致该页面后续对所有访客持久 403（如某汽车网站对含 `burpcollaborator.net` 头的请求返回 403 并被缓存）；有框架只把 `request.host` 做白名单而漏了 `X-Forwarded-Host` 可同时给 `request.port` 赋值（`X-Forwarded-Host: redacted.com:123` 使响应 301 到 `https://redacted.com:123/`）。这两类都是防御缺陷引发的拒绝服务/重定向，不属本卡讨论的缓存投毒绕过范围。

## 触发条件

- 目标经 Cloudflare（或同类“把代理头纳入缓存键 + 对重复头只取首实例”的 CDN/WAF）代理，且被投毒页面可被缓存。
- 应用会读取 `X-Forwarded-Host` 并反射进可缓存响应的 HTML/属性/脚本上下文（例如 `<a href="https://<值>/">`）。
- CDN 存在两处行为：`X-Forwarded-Host`（首实例）等于 Host 时被从缓存键省略；同名头多个实例时只检查/取用第一个。
- 源站/后端把重复的 `X-Forwarded-Host` 用逗号拼接成单个值（多值头合并的常见框架行为）并原样输出，且不对拼接结果做 HTML 转义。
- 该缺陷是 2018 年 Cloudflare 的实现行为，原文称已修复；其他厂商不一定相同。

## 利用步骤

1. 确认反射：把 `X-Forwarded-Host` 改为可识别值（如 `evil.net`），看响应 HTML 里是否出现该值（`<a href="https://evil.net/`）。
2. 确认防御生效：单独改 `X-Forwarded-Host` 时缓存键变为 `https://waf.party/|evil.net`（分键），且头里带 `<` 会被 WAF 返回 403（`X-Forwarded-Host: xss<` → 403）。
3. 让首实例等于 Host：发 `Host: waf.party` + `X-Forwarded-Host: waf.party`，确认修复后的缓存键回到 `https://waf.party/`（该头未入键）。
4. 在同一请求里追加第二个 `X-Forwarded-Host: evil.net"/><script...`；首实例仍是 `waf.party`（过 WAF、触发键省略），后端逗号拼接后反射 `<a href="https://waf.party, evil.net"/><script...`。
5. 让该响应进入缓存（`X-Cache: miss` → `hit`）；之后任何用户请求 `https://waf.party/` 都命中被投毒响应，脚本执行。

## PoC

```http
GET / HTTP/1.1
Host: waf.party
X-Forwarded-Host: waf.party
X-Forwarded-Host: evil.net"/><script>alert(document.cookie)</script>

HTTP/1.1 200 OK

<a href="https://waf.party, evil.net"/><script>alert(document.cookie)</script>
```

缓存键（修复后）仍为 `https://waf.party/`（首实例等于 Host 被省略）。对照：`X-Forwarded-Host: evil.net` 单头时缓存键为 `https://waf.party/|evil.net`；`X-Forwarded-Host: xss<` 单头被 WAF 403 拦截。payload 尾部与具体反射点按目标 HTML 上下文调整。

## 变体与关联

- 关联 [[web-generic-cache-poisoning-host-header-ambiguous-request]]：同样靠“同名头出现多次时不同组件取不同实例”制造解析差异（重复 Host：前端取第一个、后端取最后一个）；本卡场景是“缓存键已把 X-Forwarded-Host 纳入防护”下的绕过——缓存层只取首实例 + 首实例等于 Host 时省略键，后端逗号拼接全部实例。
- 关联 [[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]、[[web-generic-cache-poisoning-unkeyed-host-dom-json-innerhtml-xss]]、[[web-generic-cache-poisoning-fastly-host-header-whitelist-confusion]]、[[web-generic-cache-poisoning-multi-header-scheme-host-redirect-js]]：都是“缓存键/路由认定的输入与实际渲染输入不一致”的家族，本卡是“缓存键取值只认第一个头实例”的变体。
- 关联 [[web-generic-host-header-validation-bypass-ambiguity]]：Host/代理头重复与覆盖的校验歧义。
- 变体：任何“缓存键只取每头第一个实例、源站合并全部实例”的代理头都适用（X-Forwarded-For、X-Forwarded-Proto、X-Forwarded-Scheme 等）；头值等于 Host 才省略键的归一化也可换成大小写、默认端口等其它等价优化。
- 边界：依赖当时 Cloudflare 的实现，修复后失效；且修复只覆盖常用请求头，原文提醒其它未入键的头仍可能被利用来投毒。原文同时指出 Django、Flask 等框架已禁用这类头，Rails 也已被反复提醒后部署修复。

## 检测与防御

- 检测：同一请求出现重复的 `X-Forwarded-Host` 等代理头，首实例合法而次实例含 `<`、`"`、`>` 或其它域名；WAF 日志中首实例无害但后端响应含合并值的请求；缓存键与 `X-Forwarded-Host` 不一致的缓存写入。
- 检测：缓存响应（`X-Cache: hit`）的 HTML 中出现非本站域名或注入的 `<script`；同一缓存键的响应在不同请求间内容异常变化。
- 防御（缓存/WAF 层）：缓存键计算与 WAF 检查都必须看到同名头的全部实例；拒绝含重复代理头的请求；不要做“头值等于 Host 就省略键”这类会回退到更小键的归一化；把缓存键里的头值与后端实际使用值对齐。
- 防御（源站）：不要把 `X-Forwarded-Host` 等客户端可改头反射进 HTML，改用固定站点域名或严格白名单；对输出做 HTML 转义与 CSP；框架层面禁用客户端可控的 Host 覆盖头。
- 防御（误用警示）：不要把带攻击特征的 403/重定向响应缓存进共享缓存，以免把防护动作放大成持久 DoS。
