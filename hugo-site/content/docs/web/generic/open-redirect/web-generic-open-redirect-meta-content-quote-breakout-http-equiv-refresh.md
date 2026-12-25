---
id: web-generic-open-redirect-meta-content-quote-breakout-http-equiv-refresh
title: 过滤 <> 但漏转义某处属性双引号：在已有 <meta name="..." content="..."> 的 content 里闭合引号并追加 http-equiv="refresh"，无尖括号借壳构造 meta 跳转
type: scenario
domain: web
path: web/generic/open-redirect
technique: meta-content-quote-breakout-http-equiv-refresh
tags:
- open-redirect
- html-injection
- attribute-injection
- meta-refresh
- filter-bypass
- xss
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1319
  verified_at: '2026-12-16T13:35:22+08:00'
  notes: 已对照原文全文与15张截图逐张核对：img09/10 显示 <> 被删而搜索结果页 <meta name="intSearchTerms" content="..."> 的双引号未转义（同页 <title> 已实体化为 &#034;），img11 显示注入后源码变为 content="1;url=http://www.baidu.com" http-equiv="refresh"，与原文 payload 及卡片描述一致。原文其余绕过族（@/?#/斜杠、白名单形似域、xip.io、上传HTML中转、参数fuzz清单等）均已由既有 verified 卡覆盖，skipped 说明合理。dedup 唯一 related 为 upload-html-whitelisted-domain-chain（不同链），其余 new；关联卡片均已确认存在且 verified。原文为打码的厂商渗透案例，卡片 PoC 未实测；无组件版本/CVE，不设 affected_versions。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-meta-content-quote-breakout-http-equiv-refresh/
draft: false
kb_aliases:
- meta refresh 属性注入
- 无尖括号 meta 跳转
- 过滤<>漏引号
- intSearchTerms content 注入
- http-equiv=refresh 属性追加
- 引号闭合构造跳转
---

## 一句话结论

当站点对用户输入的 `<` `>` 做了删除过滤、但某个输出点（如搜索结果页的 `<meta name="intSearchTerms" content="...">`）未对双引号做 HTML 实体编码时，可把输入写成 `1;url=http://www.baidu.com" http-equiv="refresh`：引号闭合原 `content` 属性后，同一 `<meta>` 标签被追加 `http-equiv="refresh"` 属性，浏览器按 `<meta http-equiv="refresh" content="1;url=...">` 处理该标签并自动跳转到攻击者指定 URL。无需尖括号、无需脚本即可在过滤了 `<>` 的页面完成跳转（严格说属 HTML 属性注入 / XSS 类跳转）。

## 原理

- **过滤只删 `<>`**：站点对搜索参数 `w` 的输入删除了尖括号，因此无法直接注入 `<meta>` / `<script>` 标签；多数输出点还把双引号实体化为 `&#034;` 或 URL 编码，但原文截图显示**个别输出点漏了**——搜索结果页源码里 `<meta name="intSearchTerms" content="xsstest ""` 一处把输入的引号原样输出（而 `<title>` 等处是 `&#034;`）。
- **HTML 属性注入**：该输出点位于已有 `<meta name="intSearchTerms" content="...">` 标签的 content 属性值内。输入 `1;url=http://www.baidu.com" http-equiv="refresh` 后，源码变成 `<meta name="intSearchTerms" content="1;url=http://www.baidu.com" http-equiv="refresh">`：引号闭合 content 值，并把 ` http-equiv="refresh"` 作为新属性加到同一个 meta 标签上。
- **meta refresh 语义**：`<meta http-equiv="refresh" content="1;url=http://...">` 是浏览器原生支持的定时跳转；此处 `content` 恰被攻击者控制（`1;url=...`），且 `http-equiv=refresh` 的语义生效，于是浏览器在约 1 秒后跳走。
- **为什么值得记录**：过滤 `<>` 不等于安全——只要某个属性值未转义引号，就能"借壳"把页面上原本无害的 `<meta name="...">` 改造成 refresh 跳转，不需要 JS 执行；这类注入点同样说明该点可能直接构造 XSS（原文作者注）。
- **前提**：可注入点需位于 `<meta ... content="...">` 的 content 属性中才能"追加 http-equiv"一步成型；若漏转义引号的位置是普通属性，则需结合标签语境另作利用。

## 触发条件

- 站点对输入过滤/删除 `<` `>`（不允许直接注入标签），但存在至少一个输出点把输入写入 HTML 属性值时未对 `"` 做实体编码——常见形态是多个回显点中"大多数转义、个别遗漏"，需逐点查看页面源码。
- 该输出点位于 `<meta ... content="...">` 标签的 content 属性内（如搜索结果页回显关键字的 `intSearchTerms` meta）。
- 受害者访问带 payload 的链接（可直接投递/点击），页面输出该注入内容。

## 利用步骤

1. 找到会回显输入的页面（原文：搜索页 `?w=xxx&fsearch=yes`），先输入 `xsstest<>"` 观察过滤：`<>` 被删除、双引号是否保留。
2. 查看页面源码（Ctrl+U / 审查元素），搜索输入关键字出现的所有位置：多数被实体化/URL 编码（`&#034;` 或 `%22`），但某个属性中（原文 `<meta name="intSearchTerms" content="xsstest "">`）未转义引号。
3. 确认该点位于 `<meta ... content="...">` 的 content 属性里后，构造 payload：`1;url=http://www.baidu.com" http-equiv="refresh`（把秒数与跳转 URL 放进 content，再用引号闭合并追加 http-equiv=refresh）。
4. 访问 `http://xxx.com/search?w=1;url=http://www.baidu.com" http-equiv="refresh&fsearch=yes`：页面源码变为 `<meta name="intSearchTerms" content="1;url=http://www.baidu.com" http-equiv="refresh">`，浏览器随后（约 1 秒）跳转到百度（原文验证）。
5. 把 URL 换成攻击者钓鱼页即完成可信域开放重定向；若该属性上下文允许脚本，也可继续尝试构造 XSS。

## PoC

```text
http://xxx.com/search?w=1;url=http://www.baidu.com" http-equiv="refresh&fsearch=yes
```

（实际请求时空格需按浏览器/服务端要求做 URL 编码，如 `%20`。）

注入前的搜索结果页源码（多数回显点已把引号实体化为 `&#034;`，唯独该处未转义）：

```html
<meta name="intSearchTerms" content="xsstest "" />
```

注入后：

```html
<meta name="intSearchTerms" content="1;url=http://www.baidu.com" http-equiv="refresh">
```

说明：原文为真实厂商渗透案例（站点已打码），未附完整请求包；PoC 按原文 payload 与截图整理，本会话未实测。

## 变体与关联

- 关联：[[web-generic-open-redirect-meta-refresh-svg-onload-vectors]]（meta refresh / SVG onload 作为客户端跳转载体的通用卡；本卡专讲"`<>` 被过滤时如何靠属性闭合注入现成 meta 标签"）。
- 同类属性逃逸（XSS 目录）：`web-generic-xss-*-attribute-breakout` 系列卡说明属性值中漏转义引号可闭合属性注入事件处理器；本卡思路相同但目标是 meta refresh 跳转而非 JS 执行。
- 本文其它绕过族均已有专门卡（不重复建卡）：`@`/斜杠/`?`/`#`/协议相对等 URL 解析歧义见 [[web-generic-open-redirect-url-parser-confusion-bypass]]；白名单子串形似域（aaxxx.com）见 [[web-generic-open-redirect-whitelist-substring-lookalike-domain]]；通配 DNS（xip.io/nip.io）前缀绕过见 [[web-generic-ssrf-nip-io-static-dns-prefix-allowlist-bypass]]；上传 HTML 借白名单域中转见 [[web-generic-open-redirect-upload-html-whitelisted-domain-chain]]；业务跳转点与参数名清单见 [[web-generic-open-redirect-qrcode-share-url-param]]；可信站多跳链见 [[web-generic-open-redirect-nested-trusted-chain-bypass]]。
- 原文另提到带 base64 编码的 redirect 参数（如 `login.php?url=aHR0cHM6Ly9...`），解码后再测即可，本质相同。

## 检测与防御

- 检测：对页面所有回显点做输出上下文扫描——同一参数在 `<title>`、属性、JS 等多上下文分别验证是否对 `"` `'` `<` `>` `&` 做实体化；发现"只删 `<>`、未编码引号"的回显点即告警/修复。
- 防御：按输出上下文统一编码（HTML 属性值必须转义 `"` `'` `&` `<` `>`，使用模板引擎自动转义）；不要用"过滤 `<>`"替代编码；可对 `<meta http-equiv="refresh">` 增加 CSP/框架层限制；回归测试覆盖"过滤尖括号但引号逃逸"场景。
