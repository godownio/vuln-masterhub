---
id: web-generic-xss-hpp-duplicate-callback-param-script-reflection
title: HPP 重复参数绕过 XSS 校验：服务端逗号拼接同名 callback 参数后反射进 script 字符串，第二个参数注入闭合引号
type: scenario
domain: web
path: web/generic/xss
technique: hpp-duplicate-param-validation-bypass-reflected-xss
tags:
- xss
- hpp
- parameter-pollution
- reflected-xss
- waf-bypass
- validator-bypass
- open-redirect
- javascript
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V911
  verified_at: '2026-11-17T16:25:47+08:00'
  notes: 已对照原文与全部6张图核对：img01 callback=https://bing.com 反射进 var callbackUrl 并跳转（开放重定向/反射点）；img02 单值 %22 注入返回 errCode 被拦；img03 callback=anything&callback=random 响应为 "anything,random" 证明逗号拼接；img04 第二参数 %22;something%2f%2f 未被拦并闭合字符串；img05 实测 payload %22;alert`XSS_POC_BY_SAAJAN_BHUJEL`;%2f%2f 反射为 "anything,";alert`...`;//"；img06 浏览器弹窗。卡内机制（校验只看首参、拼接消费全部同名参数、第二参闭合 JS 字符串）与图文一致，PoC 中 alert(1) 与原文正文 %22;alert%281%29;%2f%2f 对应。dedup 复核：除自身外候选均 new，最近 web-generic-auth-hpp-duplicate-param-auth-data-mismatch 为鉴权取数不一致、无 XSS sink，非同链。原文未给受影响版本，不填。未复跑（浏览器截图已证）。
url: /docs/web/generic/xss/web-generic-xss-hpp-duplicate-callback-param-script-reflection/
draft: false
kb_aliases:
- 参数污染触发 XSS
- HTTP Parameter Pollution XSS
- 重复 callback 参数
- 同名参数逗号拼接
- 第二个参数绕过过滤器
- 开放重定向升级反射 XSS
---

## 一句话结论

当跳转接口把 `callback` 参数原样反射进响应中的 `<script>var callbackUrl = "...";</script>` 且对单值注入有校验（含 `"` 或 `'` 直接报错）时，追加一个同名参数即可：服务端把重复参数的值用逗号拼接后整体反射，而校验只覆盖了第一个参数；在第二个参数里放 `"` 闭合 JS 字符串并接 `alert(1)//`，就能绕过过滤器触发反射型 XSS（同一反射点通常还伴随开放重定向）。

## 原理

- **反射点**：URL 形如 `https://site.com/out?callback=https://subdomain.site.com`，响应体第 21-22 行左右的 `<script type="text/javascript">` 中有 `var callbackUrl = "<callback 值>";`，随后脚本用该变量做跳转。把值换成 `https://bing.com` 能成功跳转，说明没有域名白名单——这既是开放重定向，也让 `callback` 的值成为可反射的 JS 字符串内容。
- **单值注入被拦**：提交 `callback=anything%22;`（即 `anything";`）时服务端返回错误包（errorCode），说明有校验/WAF 针对含引号的参数值。
- **重复参数被拼接**：提交 `callback=anything&callback=random`，响应变成 `var callbackUrl = "anything,random";`——服务端把同名参数的多个值用逗号连接后整体输出。这是很多框架/网关的默认行为（如把重复 query 参数解析成数组再 join）。
- **校验与使用不一致**：过滤器只检查了首个 `callback` 的值，而拼接反射用了所有同名参数；第二个参数中的引号没有被校验。这就是 HPP（HTTP Parameter Pollution）绕过校验的本质：**校验解析路径与业务消费路径对同名参数的处理不一致**。
- **闭合与执行**：第二个参数设为 `%22;alert(1)%2f%2f`（`";alert(1)//`），拼接后响应为 `var callbackUrl = "anything,";alert(1)//";`：`"` 闭合字符串，`;` 结束语句，`alert(1)` 执行，`//` 注释掉剩余部分（包括原来的收尾 `";`），语法完整且不报错。
- **危害**：反射型 XSS 在受害者浏览器上下文执行任意 JS，可窃取 Cookie/会话、执行操作或结合开放重定向做钓鱼；无需服务端会话。

## 触发条件

- 存在把某个 query 参数反射进 `<script>` 内字符串（或其它 JS 上下文）的接口，常见于跳转/回调/分享页。
- 服务端对同名重复参数做逗号拼接（或取首/末值）后再反射，且校验逻辑只覆盖其中一个值。
- 单值注入会被拦截（含引号/分号报错），但重复参数中的第二个值未被过滤。
- 响应未设置可阻断内联脚本的 CSP。

## 利用步骤

1. 找到反射参数：请求 `?callback=https://example.com`，确认值出现在响应 `<script>` 的字符串变量中且页面会按该值跳转。
2. 单值测试过滤器：`?callback=anything%22;` 观察是否返回错误包，确认校验存在。
3. 加第二个同名参数测试拼接：`?callback=anything&callback=random`，确认响应变为 `"anything,random"`。
4. 在第二个参数中闭合字符串并注入代码：`?callback=anything&callback=%22;alert(1)%2f%2f`，确认响应为 `var callbackUrl = "anything,";alert(1)//";` 且未被拦截。
5. 浏览器打开构造 URL，确认弹窗；可将 `alert(1)` 换成窃取 Cookie/发起操作的 JS 验证实际危害。
6. 记录单值被拦与双值放行的对比请求/响应作为绕过证据。

## PoC

```text
# 1) 反射与开放重定向
GET /out?callback=https://example.com HTTP/2
Host: site.com
-> <script type="text/javascript">
   var callbackUrl = "https://example.com";

# 2) 单值注入被校验拦截
GET /out?callback=anything%22; HTTP/2
Host: site.com
-> errorCode

# 3) 重复参数被逗号拼接
GET /out?callback=anything&callback=random HTTP/2
-> var callbackUrl = "anything,random";

# 4) 第二个参数注入，绕过校验
GET /out?callback=anything&callback=%22;alert(1)%2f%2f HTTP/2
-> var callbackUrl = "anything,";alert(1)//";
```

```html
<!-- 浏览器访问第 4 步 URL 后弹窗；等价可读的 payload 为 -->
?callback=anything&callback=";alert(document.domain)//
```

## 变体与关联

- 变体：服务端不拼接而是取**最后一个**同名参数（如多数后端框架的 `$_GET['x']` 行为），此时把 payload 放在最后即可；若取第一个，则需找校验与拼接行为不一致的组合。
- 变体：同名参数可拼接出 `javascript:` 伪协议值，直接配合跳转点形成 `javascript:` URL XSS。
- 变体：同一“重复参数绕过”思路可用于 SQL 注入等其它输入点（如 `orderBy` 的 HPP 布尔盲注）。
- 关联：[[web-generic-sqli-orderby-ordertype-hpp-parameter-pollution-blind]]（HPP 绕过参数校验的另一类利用）、[[web-generic-xss-jsonp-callback-html-content-type-reflected-xss]]（callback 类反射点）、[[web-generic-xss-waf-cold-event-comma-operator-truncation]]（WAF 绕过思路）。
- 边界：服务端拒绝重复参数、校验覆盖全部同名值、输出做了 JS 上下文转义（如 `json_encode`）、或有严格 CSP 时，本链不成立。

## 检测与防御

- 检测：Web 日志中出现同名参数重复提交（`callback=a&callback=b`）且第二个值含引号/分号/括号；同一 URL 单值请求被拦而双值请求 200 的差异；响应中出现未转义参数拼接进 script。
- 防御：**统一解析入口**——校验与输出必须使用同一份解析结果；对重复参数显式拒绝（400）或按固定策略取单值，不要校验一份、拼接另一份。
- 加固：JS 上下文输出使用 `json_encode`/等价转义并给字符串加引号；重定向目标做域名白名单；设置 CSP 限制内联脚本；WAF 对重复参数做告警。
