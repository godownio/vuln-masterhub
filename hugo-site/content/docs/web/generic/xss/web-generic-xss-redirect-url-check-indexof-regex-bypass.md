---
id: web-generic-xss-redirect-url-check-indexof-regex-bypass
title: '跳转 URL 合法性校验用 indexOf 子串或未锚定正则：拼 //http 让 javascript: 伪协议通过校验成 DOM XSS'
type: scenario
domain: web
path: web/generic/xss
technique: dom-redirect-url-validation-indexof-regex-bypass
tags:
- xss
- dom-xss
- javascript-uri
- bypass
- indexof
- regex
- whitelist
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1317
  verified_at: '2026-12-16T01:36:07+08:00'
  notes: '已对照原文全文与12张图片核对：img04 为 ?url=javascript:alert(1)//http 弹窗、img05 为未锚定正则 Expression/objExp.test(url) 代码、img02/03 为 #javascript:alert(1) 与 #vbscript:msgbox(IE) 跳转示例；indexOf(''http'') 与 indexOf(''http://cos.top15.cn'') 两种绕过构造与原文一致；原文为入门科普未给组件版本，无 affected_versions、cve 为空正确；未执行 PoC。'
url: /docs/web/generic/xss/web-generic-xss-redirect-url-check-indexof-regex-bypass/
draft: false
kb_aliases:
- indexOf 校验绕过
- 正则未锚定绕过
- javascript:alert(1)//http
- URL 协议校验绕过
- DOM XSS 跳转过滤绕过
- http 关键字校验绕过
---

## 一句话结论

前端对跳转 URL 做「必须含 http」的校验时，若用 `indexOf("http") > -1` 这类子串判断或未加 `^` 锚定的 `RegExp.test(url)`，攻击者构造 `javascript:alert(1)//http`（域名白名单用 `indexOf("http://合法域")` 时拼 `javascript:alert(1)//http://合法域`）即可让校验看到 http 关键字而通过，浏览器却把整个值当 `javascript:` 伪协议执行，形成 DOM XSS。

## 原理

- **典型校验代码**：

```js
var t = location.search.slice(1);
if (t.indexOf("url=") > -1 && t.indexOf("http") > -1) {
    var pos = t.indexOf("url=") + 4;
    url = t.slice(pos, t.length);
    location.href = url;         // 跳转 sink
}
```

  以及正则版：

```js
var Expression = /http(s)?:\/\/([\w-]+\.)+[\w-]+(\/[\w- .\/?%&=]*)?/;
var objExp = new RegExp(Expression);
if (objExp.test(url) == true) { /* 认为合法，继续跳转 */ }
```

- **indexOf 只看子串是否存在**：`"javascript:alert(1)//http".indexOf("http")` 为 23 > -1，校验通过；若实现改成 `indexOf("http://cos.top15.cn") > -1`（限定具体域名），就拼 `javascript:alert(1)//http://cos.top15.cn`，子串照样命中。
- **RegExp.test 默认不锚定**：正则没写 `^`（行首）与 `$`（行尾），`test()` 会在字符串任意位置找匹配，只要 URL 尾部带一个 `http://...` 片段就能通过。
- **`//` 是 JS 单行注释**：`javascript:` 后跟的 `alert(1)//http` 中，`//` 及其后内容被 JS 引擎当注释忽略，`javascript:alert(1)` 仍是合法脚本；而 `//http...` 恰好满足校验器里的 http 子串要求。
- **为什么算 DOM XSS 而非开放重定向**：sink（`location.href`/`location.replace`/`location.assign`）直接接受 URL，缺协议白名单时「跳转地址」变成「代码」，在页面同源上下文执行；数据全来自 `location.search`，不经过服务端过滤。

## 触发条件

- 前端把可控参数（`location.search`/`location.hash`）赋给 `location.href`、`location.replace`、`location.assign` 等导航 sink。
- 合法性校验基于子串（`indexOf`/`includes`）或未锚定的正则 `test`，只确认「含 http」而不是「以 http(s):// 开头」。
- 无 CSP 阻止 `javascript:` 导航。

## 利用步骤

1. 读前端 JS，找跳转逻辑与校验函数，记下它判断的关键字/正则。
2. indexOf 关键字为 `"http"` 时提交 `?url=javascript:alert(1)//http`；如为精确域名 `"http://cos.top15.cn"` 则提交 `?url=javascript:alert(1)//http://cos.top15.cn`。
3. 正则校验未锚定 `^` 时，同样在 `javascript:alert(1)` 后拼 `//http://cos.top15.cn`，使 `test()` 命中。
4. 访问构造好的 URL，浏览器执行 `alert(1)`（验证后可换成读 cookie/发起同源请求的载荷）。
5. 若正则还要求匹配特定符号/参数/字符串，按正则结构把对应片段补在 `//` 注释后即可。

## PoC

```text
# indexOf("url=")>-1 && indexOf("http")>-1 校验绕过
http://target/js/dom.html?url=javascript:alert(1)//http

# 校验为 indexOf("http://cos.top15.cn") 时
?url=javascript:alert(1)//http://cos.top15.cn

# 未锚定正则 /http(s)?:\/\/([\w-]+\.)+[\w-]+(\/[\w- .\/?%&=]*)?/.test(url) 绕过
?url=javascript:alert(1)//http://cos.top15.cn
```

```text
# 其他伪协议（按浏览器/场景挑选）
javascript:alert(1)
vbscript:msgbox(1)        （IE）
data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==
```

## 变体与关联

- 变体：`data:`、`vbscript:`（旧 IE）等伪协议同样可进导航 sink；`javascript:alert\`1\`` 等无括号写法可应对括号过滤。
- 变体：校验函数换成「以 http 开头」但没处理大小写/前后空白/注释时，也可尝试 `java\tscript:` 等浏览器可解析变体（视解析层而定）。
- 关联：[[web-generic-xss-dom-js-scheme-navigation-sink]]（同一类导航 sink 的 javascript: 执行原理，本卡聚焦子串/未锚定正则校验的绕过构造）；[[web-generic-open-redirect-url-parser-confusion-bypass]]（URL 解析歧义绕白名单，目标是开放重定向）；[[web-generic-xss-filter-bypass-encoding-obfuscation]]（`//http://` 等字符层绕过汇总）。
- 边界：校验改为解析后判断 `protocol` 白名单（`new URL(value).protocol` 只允许 http/https 或站内相对路径）、CSP 拦截 `javascript:` 导航时失效。

## 检测与防御

- 检测：跳转参数出现 `javascript:`、`vbscript:`、`data:` 或带 `//http` 尾缀的值；审计前端 `location.search/hash → location.*` 数据流与校验实现。
- 防御：用 `new URL(value, location.origin)` 解析并校验 `protocol` 白名单，或只允许站内相对路径；禁用子串/未锚定正则式 URL 校验；跳转目标用映射表；部署 CSP（禁止内联脚本/javascript: 导航）。
