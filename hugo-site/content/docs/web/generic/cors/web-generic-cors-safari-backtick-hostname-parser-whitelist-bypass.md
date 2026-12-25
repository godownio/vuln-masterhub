---
id: web-generic-cors-safari-backtick-hostname-parser-whitelist-bypass
title: Safari 主机名容忍反引号（%60）导致 CORS 解析器差异：Origin 形如 example.com`.attacker.net 被服务端误判为受信域
type: scenario
domain: web
path: web/generic/cors
technique: cors-safari-backtick-parser-differential-bypass
tags:
- cors
- safari
- parser-differential
- origin
- whitelist-bypass
- credentials
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:13:20+08:00'
  notes: 已对照原文核对：Safari 容忍 http://example.com%60.attacker.net 主机名、Origin 带反引号、服务端解析后误取 example.com 回显 ACAO，与原文 Breaking parsers 一节（技术转述自 Bitwis3，原作者野外验证有效）一致；依赖具体解析器实现，卡内 confidence 记为 low 合理。
url: /docs/web/generic/cors/web-generic-cors-safari-backtick-hostname-parser-whitelist-bypass/
draft: false
kb_aliases:
- Safari %60 主机名
- 反引号 CORS 白名单绕过
- CORS 解析器差异
- Origin 非常规字符
---

## 一句话结论

Safari 接受 URL 主机名中的非常规字符（如 `%60` 解码后的反引号），攻击者可用 `http://example.com%60.attacker.net/...` 托管页面，Safari 发出的 Origin 为 `http://example.com`.attacker.net/`；若服务端把 Origin 解析为 URL 并用宽松逻辑取主机名（把反引号当分隔符/前缀匹配），会误判为受信域 `example.com` 并回显 ACAO，使攻击页面带凭证读取跨域数据。

## 原理

- **浏览器对主机名字符的容忍差异**：多数浏览器会拒绝或规范化主机名中的非常规字符，但 Safari 对 `%60`（反引号）等字符更宽容，把它保留在主机名中并正常加载页面。
- **Origin 携带原样字符**：从该页面发起的 CORS 请求，Origin 头为 `http://example.com`.attacker.net/`（反引号是主机名的一部分）。
- **服务端解析差异**：如果服务端不用字符串精确比对，而是把 Origin 当 URL 解析后取 host 再做白名单判断，部分解析器会把反引号视为非法字符/分隔符，截断或忽略后续部分，得到 `example.com`——正好命中受信域白名单，于是回显该 Origin 并允许带凭证读取。
- **为什么成立**：攻击者不需要控制受信域；只需控制 `attacker.net` 并让 Safari 能加载 `example.com%60.attacker.net` 形式的 URL，然后利用服务端解析器与浏览器对同一字符串理解不一致通过校验。
- **来源与验证**：该技术由 Bitwis3 公开，原文作者在野外试用确认有效；具体可利用性取决于服务端使用的 URL 解析器实现。

## 触发条件

- 目标 CORS 白名单通过“解析 Origin 后比对主机名”实现，且解析器对反引号等非常规字符处理与浏览器不一致；
- 目标返回 `Access-Control-Allow-Credentials: true` 且接口有敏感数据；
- 受害者使用 Safari（对 `%60` 主机名容忍）；
- 攻击者控制一个域名（如 attacker.net）并能承载页面。

## 利用步骤

1. 测试目标 CORS 校验方式：用各种畸形 Origin（含非常规字符、前缀、后缀）观察是否回显。
2. 在 Safari 中验证 `http://example.com%60.attacker.net/...` 能正常加载，且发出的 Origin 含反引号。
3. 在该页面用 XHR 带凭证请求目标接口，读取响应。
4. 外带数据；仅在 Safari 受害者上有效。

## PoC

```text
攻击页面 URL（Safari 可加载）:
  http://example.com%60.attacker.net/static/cors.html

Safari 发出的请求:
  Origin: http://example.com`.attacker.net/

服务端宽松解析（错误地取到 example.com）后回显:
  Access-Control-Allow-Origin: http://example.com`.attacker.net/
  Access-Control-Allow-Credentials: true
```

页面脚本：带 `withCredentials` 的 XHR 读取目标接口并外带（同常规 CORS 读取）。

## 变体与关联

- 变体：其他非常规字符/百分号编码在不同浏览器与服务端解析器组合下可能有类似差异；服务端若做严格字符串比对则不受影响。
- 关联：URL 解析差异绕过域白名单 [[web-generic-url-backslash-authority-whitelist-bypass-postmessage-leak]]（反斜杠版解析差异）、通配白名单绕过 [[web-generic-cors-wildcard-subdomain-predomain-credentials-read]]、反射 Origin 读取 [[web-generic-cors-reflect-origin-credentials-read]]。
- 边界：仅 Safari；依赖服务端解析器实现与白名单写法；现代 Safari 版本可能已修复该行为，需实测确认。

## 检测与防御

- 检测：用含非常规字符的 Origin 测试白名单是否误放行；审计服务端 Origin 校验是否解析 URL 而非字符串比对。
- 防御：对 Origin 做精确字符串比对（与预期的 `scheme://host[:port]` 完全一致）；拒绝含非常规字符的 Origin；不要对 Origin 做宽松 URL 解析后再取 host。
