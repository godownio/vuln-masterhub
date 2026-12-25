---
id: web-generic-xss-attribute-reflection-onauxclick-backtick-bypass
title: 属性反射 XSS 绕过 WAF 黑名单：未收录的 svg 标签 + onauxClick 事件 + 反引号 alert`...` 替代被过滤的圆括号
type: scenario
domain: web
path: web/generic/xss
technique: xss-attribute-reflection-onauxclick-backtick-alert-bypass
tags:
- xss
- waf
- bypass
- blacklist
- event-handler
- onauxclick
- svg
- template-literal
- backtick
- attribute
- aspnet
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1317
  verified_at: '2026-12-16T01:24:13+08:00'
  notes: 已对照原文全文与6张图片核对：img04 为 IIS/ASP.NET index.aspx 响应的 hidden input value='TEST' 属性反射，img05 为 image 标签注入响应（body onload submit），img06 为 Firefox 地址栏 payload 与 hackerone 弹窗；svg 标签、onauxClick 冷门事件、反引号 alert 模板调用、WAF 标签/事件黑名单枚举过程均与原文一致；原文为两篇译文拼合的方法论部分未建卡合理；原文未给受影响版本，无 affected_versions、cve 为空正确；未执行 PoC。
url: /docs/web/generic/xss/web-generic-xss-attribute-reflection-onauxclick-backtick-bypass/
draft: false
kb_aliases:
- onauxClick XSS
- svg onauxclick
- 反引号 alert 代替括号
- 绕过括号过滤 XSS
- XSS WAF 黑名单绕过
- 属性反射 XSS 绕过
- ASP.NET hidden input value 反射 XSS
---

## 一句话结论

当参数反射进单引号属性（如 ASP.NET 隐藏表单 `<input type='hidden' name='gridview' value='$input'/>`），而 WAF 用黑名单挡掉常见标签（script/img/a/body/meta/object 等）、常见事件（onload/onclick/onerror 等）和圆括号 `()` 时，可以用未被收录的 `<svg>` 标签 + 冷门事件 `onauxClick`，并把 JS 调用写成反引号标签模板 ``alert`HackerOne` ``（等价函数调用、不含括号），闭合属性后注入即可弹窗。

## 原理

- **属性上下文**：`gridview` 的值被原样拼进 `value='...'`（单引号）。先用 `'` 闭合属性值、再构造标签（原文 payload 里混用了 `'`、`/>`、`&` 等吸收剩余模板字符）跳出 input 标签，注入自己的 `<svg>` 元素。
- **标签黑名单盲区**：作者逐一试 `script`、`img`、`a`、`body`、`script `、`html`、`meta`、`xml`、`object` 等均被 WAF 拦；`<svg>` 与 `<image>` 未被拦。`<image>` 注入成功但页面 `<body onload="document.forms['form'].submit()">` 会自动提交/跳转导致不稳，最后选用 `<svg>`。
- **事件黑名单盲区**：`onload`、`onclick`、`onerror`、`onmouseover`、`onfocus` 等常见事件（及 `on(load|click|error|show)` 组合）全被拦，作者对事件名列表 fuzz 后找到未被黑名单收录的 `onauxClick`（`auxclick` 是非主键/中键点击事件）。
- **括号被过滤**：`alert(1)` 里的 `(` 被拦；JS 标签模板语法 ``alert`HackerOne` `` 会把模板数组作为第一个实参调用 alert（`alert([...])` 会转为字符串弹出），写法不出现圆括号。
- **为什么成立**：WAF 是标签名/事件名/字符的字符串黑名单，而浏览器按 HTML tokenizer 与 JS 语法解析；没被枚举到的标签、事件与调用语法仍合法执行。这属于「黑名单 vs 解析语义」的典型差异。

## 触发条件

- 参数被反射到 HTML 属性值中且未做实体编码，引号可闭合。
- WAF/过滤器采用标签名、事件名、字符黑名单，未覆盖 `svg`、`onauxclick`、反引号标签模板调用。
- 页面无自动阻断注入执行的逻辑（本例 `<body onload=...submit()>` 会立刻跳转，需选不受影响的标签/事件）。
- 受害人使用会触发 `auxclick` 的交互（中键/辅助点击）触发事件（原文称 onauxclick 不如常见事件实用，但有效）。

## 利用步骤

1. 枚举参数与 API：Burp Scope 限定范围，抓包确认参数反射（用 LinkFinder 之类的工具从 JS 里找接口），在响应看到 `<input type='hidden' name='gridview' value='TEST'/>`。
2. 判定上下文为单引号属性：提交 `'` 等字符观察是否闭合；尝试常见标签和事件，摸清 WAF 黑名单（script/img/a/body/meta/object 等被拦，svg/image 通过；onload/click/error/show 被拦）。
3. FUZZ 事件名（onclick/ondblclick/onmousedown/.../onauxclick/oncontextmenu 等列表），找到未被拦的 `onauxClick`。
4. 用反引号替代 `()`：``alert`HackerOne` ``；构造 `<svg/onauxClick="alert`HackerOne`"</svg>`。
5. 在 `gridview` 中闭合属性值并让 HTML 结构闭合：原文最终 URL 片段为 `gridview=%27&’/>%20<svg/onauxClick%3D”alert`HackerOne`”</svg>=’&asd`（`%27`=`'`、`%20`=空格、`%3D`=`=`；源文引号为排版弯引号），浏览器访问后触发 `alert('HackerOne')`。

## PoC

```text
# 原文最终 URL 片段（参数已在地址栏解码，%3D 为 =）
gridview=%27&’/>%20<svg/onauxClick%3D”alert`HackerOne`”</svg>=’&asd&view=Search
```

```text
# 最小可读形态（引号按直引号规范化）
gridview='&'/> <svg/onauxClick="alert`HackerOne`"></svg>='&asd
```

响应上下文（未注入）：

```html
<input type='hidden' name='gridview' value='TEST'/>
```

## 变体与关联

- 变体：未被拦截的事件可换其它冷门 HTML5 事件（onauxclick/oncontextmenu/onmouseleave/ontouchcancel 等）；未被拦截的标签可换 image/svg 等。
- 变体：括号被过滤时，除反引号标签模板 ``alert`1` `` 外，还可参考标签模板系列（setTimeout/Function 反引号调用）。
- 关联：[[web-generic-xss-html-tag-filler-waf-regex-bypass]]（同一类「HTML 词法位置填充符」绕 WAF 方法，本文翻译的 0x00sec 方法论已由该卡覆盖）；[[web-generic-xss-waf-cold-event-comma-operator-truncation]]（冷门事件 + 逗号表达式绕 WAF 的另一种写法）；[[web-generic-xss-tagged-template-blacklist-bypass]]（标签模板替代括号的系统化利用）。
- 边界：WAF 若对 `on\w+` 做正则、对 ``` 或 `(` 之外的调用做语义检测、或标签走白名单，则失效；页面自动提交/跳转可能抢先；`onauxclick` 需特定点击。

## 检测与防御

- 检测：参数中出现 `onauxclick`、`<svg/`、反引号、`/>` 等属性逃逸特征；WAF 日志记录被拦标签/事件后紧跟变体尝试。
- 防御：输出做上下文编码（属性值 HTML 实体编码，单双引号都编码）；CSP 限制内联事件/脚本；WAF 从黑名单改为结合 HTML 解析的规范化和白名单校验（如只允许字母数字参数值）；对参数反射点优先用框架自带编码函数。
