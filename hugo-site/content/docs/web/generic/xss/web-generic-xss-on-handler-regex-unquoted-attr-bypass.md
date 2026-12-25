---
id: web-generic-xss-on-handler-regex-unquoted-attr-bypass
title: XSS 事件属性正则过滤强制双引号匹配：改用无引号 onmouseover=alert(1) 绕过
type: scenario
domain: web
path: web/generic/xss
technique: on-handler-regex-unquoted-attr-bypass
tags:
- xss
- filter-bypass
- regex
- event-handler
- unquoted-attribute
- preg_replace
- html-parser
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:49:37+08:00'
  notes: '已对照原文与图 01-04/07 核对：stripscript 的两条 preg_replace 正则与原文一致；思路二 <img src=x onmouseover=alert(1)> 无引号属性绕过强制双引号匹配的事件正则（图 03 输入 1234<img src=x onmouseover=alert(1)>、输出原样、弹 1），对照带双引号形式被删、onmouseout 带引号存活（图 02）均一致；卡内事件枚举数量已由 9 修正为 10（正则实列 error/mousewheel/mouseover/click/load/onload/submit/focus/blur/start 共 10 个；原文行文称 20 个与正则不符）。3 份 skipped 草稿 reject 合理且均在 ingest/rejected/drafts/：</script > 空格闭合与 tag-regex-html-tokenizer-bypass 同链；a/iframe/object javascript:/data: 载体与 scriptless-execution-vectors 同链；onmouseout 名单缺口为事件黑名单枚举缺口类既有卡覆盖。dedup 仅自身自比，余为 related（引号过滤无引号属性、onerror 无空格分隔等）非同链。cve []、无 affected_versions（原文未给 CMS 名与版本）正确；卡内无 CMS/作者/站点名。未实测。'
url: /docs/web/generic/xss/web-generic-xss-on-handler-regex-unquoted-attr-bypass/
draft: false
kb_aliases:
- 无引号事件属性绕过
- onmouseover 无引号 XSS
- 双引号匹配型事件正则绕过
- 事件属性省略引号绕过
- preg_replace 事件属性正则绕过
- unquoted on handler bypass
---

## 一句话结论

当 XSS 过滤用正则按「事件名=双引号值」的字面形式匹配事件属性（如 `/on(error|mousewheel|mouseover|click|load|onload|submit|focus|blur|start)="[^"]*"/i`）时，把事件属性值写成不加引号的 `<img src=x onmouseover=alert(1)>`，正则不匹配、payload 原样输出，浏览器按 HTML 属性语法仍把它当事件处理器执行。

## 原理

- 过滤逻辑（PHP 示例）：`stripscript($string)` 用两条正则做 `preg_replace` 置空——`/<script.*>.*<\/script>/siU` 删 script 块，`/on(error|mousewheel|mouseover|click|load|onload|submit|focus|blur|start)="[^"]*"/i` 删带双引号值的事件属性。
- 第二条正则的匹配前提是「名单内事件名 + `=` + 双引号包裹的值」。而 HTML 属性语法允许属性值完全不加引号：只要值内不含空格、`"`、`'`、`=`、`<`、`>`、反引号，`onmouseover=alert(1)` 与 `onmouseover="alert(1)"` 在浏览器里等价。
- 因此 `onmouseover=alert(1)` 里不存在 `="` 序列，正则匹配不到，不会把片段替换为空；输出端又未做 HTML 编码（原文测试页 input 处用 htmlentities 仅为回显，output 直接 echo），浏览器解析后 img 元素带 onmouseover 处理器，鼠标移入即执行 alert(1)。
- 根因：过滤在字符串/正则层按固定书写形式匹配，浏览器在 HTML 分词层解析；HTML「属性值引号可选」使同一属性有多种合法写法，只认其中一种的正则必然漏。
- 同一条正则还有第二个缺陷：事件名是枚举黑名单（仅 10 个），onmouseout、onmousedown、onkeydown 等名单外事件即使带双引号也匹配不到（原文另一思路用 onmouseout 演示，悬停后移出触发）。

## 触发条件

- 应用用正则黑名单过滤 XSS，且事件属性模式写成 `on(...)="..."` 这类要求双引号（或要求固定事件名清单）的形式；
- 用户输入被反射或存储到 HTML 上下文，输出端未做 HTML 上下文编码；
- 浏览器未通过 CSP 禁止内联事件处理器；
- 事件需交互触发（onmouseover 需鼠标移入、onclick 需点击），存储型场景更易等受害者触发。

## 利用步骤

1. 用带双引号的事件属性探测过滤行为：提交 `<img src=x onmouseover="alert(1)">`，若被删说明正则按带引号形式匹配。
2. 去掉属性值双引号：提交 `<img src=x onmouseover=alert(1)>`，观察是否原样输出。
3. 在浏览器中移入（悬停）该 img 触发弹窗，确认执行。
4. 实战把 alert 换成窃取 document.cookie 或同源接口操作；无引号属性值内不能出现空格、引号、`=`、`<`、`>`、反引号，需要空格时可用括号内表达式或改单引号值形式。
5. 若过滤正则只枚举少量事件名，可换名单外事件（如 onmouseout、onmousedown、onkeydown）进一步降低被匹配概率。

## PoC

```html
<!-- 被该正则过滤后原样输出，鼠标移入 img 即执行 -->
<img src=x onmouseover=alert(1)>

<!-- 对照：双引号形式会被第二条正则删除 -->
<img src=x onmouseover="alert(1)">

<!-- 同一正则的事件名单里没有 onmouseout，带引号也能存活 -->
<img src=x onmouseout="alert(1)">
```

原文环境为本地 PHP 测试页：`$_POST["xss"]` 经 `stripscript()` 过滤后直接 echo 到页面；提交 `1234<img src=x onmouseover=alert(1)>` 后输出与输入一致并弹出 alert(1)。

## 变体与关联

- 单引号值：`onmouseover='alert(1)'` 不含 `="`，同样不匹配该正则（由模式推得，原文未演示）。
- 等号两侧加空白：`onmouseover = "alert(1)"` 是合法 HTML 属性写法，`on...="` 字面正则同样匹配不到（由模式推得）。
- 事件名枚举不全：该正则只列 10 个事件，onmouseout、onmouseenter、onmousedown、onmouseup、onkeydown、onkeypress、onkeyup 等均不在名单。
- 同一过滤函数的其他绕过：script 闭合标签写成 `</script >`、`</script <a>` 可绕 `<\/script>` 字面匹配；只删 script 块时可改用 a[href=javascript:]、iframe[src=javascript:]、object[data=data:text/html;base64,...] 载体。
- 关联：[[web-generic-xss-quote-filter-backtick-unquoted-attr]]（过滤删除引号时改无引号属性/反引号，触发条件不同）、[[web-generic-xss-tag-regex-html-tokenizer-bypass]]（正则与 HTML 词法差异）、[[web-generic-xss-guestbook-title-marquee-onstart-blacklist-gap]]（事件黑名单枚举缺口）、[[web-generic-xss-scriptless-execution-vectors]]（无 script 标签载体）。

## 检测与防御

- 检测：审计 `preg_replace` 中的 XSS 过滤模式，凡限定引号形式（`="..."`）、限定事件名清单或标签清单的黑名单均可绕过；请求/响应中出现无引号 `on*=` 属性（如 `onmouseover=alert(1)`）。
- 防御：不要用正则黑名单；输出端按上下文编码（HTML 正文/属性/JS/URL）；富文本用 HTML 解析器 + 白名单 sanitizer（HTMLPurifier、DOMPurify）；CSP 禁止 inline 事件处理器（关闭 unsafe-inline，使用 nonce/hash）。
