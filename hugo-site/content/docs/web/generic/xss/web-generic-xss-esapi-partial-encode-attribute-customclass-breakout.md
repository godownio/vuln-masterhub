---
id: web-generic-xss-esapi-partial-encode-attribute-customclass-breakout
title: JSP 仅对部分变量做 ESAPI HTML 编码：customClass 原样拼进 div 属性，双引号闭合属性注入 script
type: scenario
domain: web
path: web/generic/xss
technique: jsp-partial-esapi-encode-attribute-breakout-xss
tags:
- xss
- jsp
- esapi
- attribute-breakout
- encoding-bypass
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1219
  verified_at: '2026-12-14T05:51:08+08:00'
  notes: 已对照原文与全部9张截图核对：customClass原样拼入div属性，双引号闭合注入script，同页其它位置ESAPI编码为对照面；原文未标版本
url: /docs/web/generic/xss/web-generic-xss-esapi-partial-encode-attribute-customclass-breakout/
draft: false
kb_aliases:
- ESAPI 部分编码绕过
- customClass 属性逃逸
- div class 属性注入
- 编码不一致 XSS
---

## 一句话结论

JSP 页面先在 index.jsp 定义 `customClass="default"`，被包含的 init.jsp 用请求参数覆盖该变量，随后页面把 `customClass` 原样拼进 `<div class="...">` 属性（未编码），而同一页面其它位置对 customClass/username 使用了 ESAPI HTML 编码；攻击者用 `1" </div><script>alert(1)</script>` 闭合属性，即可在受害者浏览器执行任意 JS。

## 原理

- 输出编码必须按**输出上下文**逐一覆盖：同一变量若在 A 处编码、B 处不编码，B 处就是注入点。ESAPI 的 `encodeForHTML` 只对经过它的那次输出生效，不会改变变量本身。
- 属性上下文需要属性编码（`encodeForHTMLAttribute`）；页面把未编码的 customClass 放进双引号包裹的 class 属性，攻击者提供的 `"` 结束属性值，随后 `</div><script>` 跳出标签重新建立 HTML 上下文执行脚本。
- 该例的迷惑性在于"已经用了 ESAPI"——审计时不能只看是否引入安全库，要确认每个输出点都经过对应上下文的编码函数。

## 触发条件

- JSP/模板把请求参数写入 HTML 属性或文本，且该输出点未做上下文编码；
- 同一变量/其它参数存在已编码输出，容易让人误判页面已受保护；
- 攻击者能把构造的 URL 投递给受害者（反射型）。

## 利用步骤

1. 观察参数 customClass 的输出位置：`<div class="<%=customClass%>">`。
2. 构造闭合 payload：`1" </div><script>alert(1)</script>`。
3. 访问 `/index.jsp?username=123&customClass=1"%20</div><script>alert(1)</script>`，弹窗即证明执行。
4. 将 alert 换成窃取 Cookie/发起请求的载荷。

## PoC

```text
/index.jsp?username=123&customClass=1"%20</div><script>alert(1)</script>
```

## 变体与关联

- 属性无引号包裹时用空格+事件（`x onmouseover=alert(1)`）；单引号包裹时用 `'` 闭合；href/src 属性可注入 `javascript:`。
- 同类属性逃逸手法见 [[web-generic-xss-lylme-apply-icon-attribute-breakout]]、[[web-generic-xss-bluecms-guestbook-pageid-attribute-breakout]]；本质都是"输出上下文与编码函数不匹配"。
- 审计切入点：全局搜索 EL/JSP 输出（`<%= %>`、`${}`）在属性位置的用法，对比是否调用 encodeForHTMLAttribute。

## 检测与防御

- 修复：所有输出点按上下文统一编码（HTML 正文 encodeForHTML、属性 encodeForHTMLAttribute、JS encodeForJavaScript、URL encodeForURL）；推荐统一用自动转义的模板引擎。
- 防御：CSP 降低 XSS 执行收益；HttpOnly Cookie。
- 检测：WAF/日志中出现属性闭合特征（`"><script`、`" on...=`）。
