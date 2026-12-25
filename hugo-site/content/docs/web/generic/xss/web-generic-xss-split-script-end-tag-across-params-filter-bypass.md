---
id: web-generic-xss-split-script-end-tag-across-params-filter-bypass
title: 按参数检测 `<.*>` 的 XSS 过滤器跨参数拆分绕过：`</script//` 与 `><svg/onload=...>` 分放两个 GET 参数拼出合法 script 结束标签
type: scenario
domain: web
path: web/generic/xss
technique: cross-parameter-split-script-end-tag-filter-bypass
tags:
- web
- xss
- filter-bypass
- reflected-xss
- javascript-context
- parameter-splitting
- html-parser
- script-tag
- json
- bugbounty
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1303
  verified_at: '2026-12-15T12:10:06+08:00'
  notes: 已对照原文与全部 10 张图核对：逐参数 <.*> 过滤、ori/dest 与其他参数的不同编码（\" vs %22）、单个 </script// 反射、跨参数 ori=</script// 与 dest=><svg/onload=... 拼出合法 script 结束标签并在 Firefox 弹窗均与原文一致；原文为 bug bounty 案例，未涉及组件版本，无 CVE。
url: /docs/web/generic/xss/web-generic-xss-split-script-end-tag-across-params-filter-bypass/
draft: false
kb_aliases:
- 跨参数拆分绕过 XSS 过滤器
- 拆分 </script/> 闭合标签
- <.*> 正则过滤绕过
- GET 参数写入 JS 对象 反射 XSS
- dataJs.query XSS
- script end tag slash bypass
---

## 一句话结论

当多个 GET 参数被原样拼进页面 `<script>` 内的 JS 对象（如 `dataJs.query = {"ori":...,"dest":...}`），而 XSS 过滤器只对「同一参数内同时出现 `<` 和 `>`（模式 `<.*>`）」的参数做编码时，可把结束标签拆到两个参数：`ori=</script//` 与 `dest=><svg/onload=alert(document.location.href))//`——拼起来得到 `...</script//","dest":"><svg/onload=...`，HTML 解析器把 `</script/`（标签名后跟 `/` 也算结束标签）认作 `</script>` 结束，随后 `<svg onload>` 进入 HTML 上下文执行，实现反射型 XSS。

## 原理

- **过滤器行为**：服务端对每个 GET 参数单独检查，只有当参数内同时出现 `<` 和 `>`（`<.*>`）时才编码；单放 `<` 或 `>` 不处理（单 `<`、`>` 原样反射，`<>` 被编码为 `%3C%3E`；`"` 会被编码为 `\"` / `%22`）。
- **反射点**：搜索页把所有 GET 参数存进 `<script type="text/javascript">` 里的 `dataJs.query = {"ori":"GMR","dest":"BD",...}`（JSON 风格 JS 对象字面量），参数值直接来自 URL。
- **为什么拆分有效**：两个参数合起来在 JS 文本中形成 `"ori":"GMR</script//","dest":"><svg/onload=alert(...))//"` —— 对过滤器单个参数看都没有 `<...>`（ori 的 `</script//` 无 `>`，dest 的 `><svg...>` 以 `>` 开头但 `<` 在 `>` 之后），于是两边都原样反射。
- **HTML 解析器的宽容**：在 script data 态遇到 `</script` 后，规范允许下一个字符是空白、`/` 或 `>`（都是合法的 script 结束标签形式），`</script/` 被当作结束标签，随后直到下一个 `>` 的文本（`","dest":"`）都被吞进这个结束标签；下一个 `>`（来自 dest 的 `>`）闭合标签，紧随其后的 `<svg/onload=...>` 成为新的 HTML 元素并执行。
- **另一个方向**：JS 上下文常规写法 `"};alert(1);//` 因 `"` 被编码成 `\"`/`%22` 而行不通，所以改走 HTML 层结束标签；原 2018 年报告用的是 `</script><script>alert(1)</script>`（同样因 `<...>` 被过滤而失效）。
- **影响**：页面 JS 变量 `dataSession.session.cookies` 中存放了 HttpOnly 的 `_SID_Tokopedia` 会话 cookie——XSS 可从 JS 变量读出，令 HttpOnly 保护失效，可窃取受害者会话。
- **浏览器差异**：Chrome XSS Auditor（当时）识别并拦截该反射（高亮 payload），Firefox 正常执行。

## 触发条件

- 多个可控 GET 参数被原样拼进 `<script>` 内的 JS 对象/JSON 字面量（参数拼接顺序可控）。
- 过滤器按参数逐个匹配 `<.*>` 这类"同参数内 `<...>`"正则，未对合并后的输出做上下文编码。
- 浏览器按 HTML 规范将 `</script/` 识别为合法结束标签（Chrome 旧 XSS Auditor 可能 block，Firefox 可用）。
- 页面把敏感数据（如 HttpOnly cookie）写进 JS 变量可放大影响。

## 利用步骤

1. 找多参数反射进 JS 对象的页面（本例为火车票搜索页，`ori`、`dest` 等参数写入 `dataJs.query`）。
2. fuzz 单参数：`<`、`>` 不编码，`<>` 被编码 → 确认过滤是逐参数的 `<.*>`。
3. 拆分 payload：参数 A 值 `</script//`（有 `<` 无 `>`）；参数 B 值 `><svg/onload=alert(document.location.href))//`（有 `>` 但 `<` 在其后）。
4. 组合 URL 访问验证弹窗；Chrome 被 auditor 拦时换 Firefox。
5. 结合页面 JS 变量里的 cookie 会话值实施窃取。

## PoC

```text
https://tiket.tokopedia.com/kereta-api/search/Jakarta-Gambir-GMR/Bandung-Bandung-BD?dep_date=26-06-2019&adult=1&infant=0&trip=departure&ori=</script//&dest=><svg/onload=alert(document.location.href))//.
```

```html
<!-- 页面拼出的 JS（示意） -->
<script type="text/javascript">
dataJs.query = {"ori":"GMR</script//","dest":"><svg/onload=alert(document.location.href))//","adult":"1",...};
</script>
<!-- HTML 解析器在 </script/ 处结束 script，随后 <svg onload=...> 作为 HTML 元素执行 -->
```

## 变体与关联

- 同上下文其它绕过：[[web-generic-xss-hpp-duplicate-callback-param-script-reflection]]（同名参数 HPP 拼接闭合引号）、[[web-generic-xss-filter-bypass-encoding-obfuscation]]、[[web-generic-xss-chrome-xss-auditor-reflection-mismatch-bypass]]。
- 变体：`</script` 后的分隔符允许 `/`、空格、tab、换行（HTML 规范）；可以换任意标签/事件（`<img src=x onerror=...>`）。也可把 `</script>` 整个拆到不同参数。
- 同 JS 上下文另一条路 `"};alert(1);//` 依赖引号未转义；本例 `"` 被编码所以不可用。
- 边界：过滤基于合并输出或做 HTML/JS 上下文编码时不成立；新版 Chrome 已移除 XSS Auditor。

## 检测与防御

- 按输出上下文编码（HTML 文本/属性/JS 字符串各用对应转义；JS 数据用 `json_encode` 带 HEX_TAG 等选项）而不是逐参数正则。
- 不要把会话 cookie 等敏感数据放进 JS 变量；HttpOnly 只有在 JS 拿不到值时才有效。
- 检测：参数中出现 `</script`、`/script`、`<svg/` 等被截断的标签片段；在 WAF/日志侧先做跨参数拼接再匹配。
