---
id: web-generic-xss-ruby-sanitize-svg-style-foreign-content-css-comment-bypass
title: CVE-2020-4054：Ruby Sanitize(RELAXED) 借 svg 外来内容解码实体 + style 文本不转义 + CSS 注释藏标签，净化后输出触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: ruby-sanitize-svg-style-foreign-content-css-comment-xss
tags:
- xss
- sanitizer-bypass
- mxss
- ruby
- sanitize
- svg
- mathml
- html5
- parser-differential
- css-comment
cve:
- CVE-2020-4054
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
affected_versions: Sanitize < 5.2.1（RELAXED 配置）
verification:
  verified_by: verifier-V988
  verified_at: '2026-11-21T02:14:00+08:00'
  notes: 已对照原文与全部8张图核对；RELAXED 白名单允许 style 不允许 svg/math、Gumbo 外来内容实体解码、style 文本序列化不转义、删除 svg 保留子文本、CSS 注释放行与 payload 及净化输出均一致；affected_versions 保留 Sanitize < 5.2.1（RELAXED 配置）；PoC 未在本机执行
url: /docs/web/generic/xss/web-generic-xss-ruby-sanitize-svg-style-foreign-content-css-comment-bypass/
draft: false
kb_aliases:
- CVE-2020-4054
- Ruby Sanitize 绕过
- Sanitize < 5.2.1
- RELAXED 配置绕过
- svg style XSS
- foreign content 实体解码
- CSS 注释注入 XSS
---

## 一句话结论

当 Ruby Sanitize 以 `RELAXED` 配置（允许 `<style>`、不允许 `<svg>/<math>`）过滤用户 HTML 时，由于 Gumbo 解析器在 `<svg><style>` 的外来内容（foreign content）中会解码 HTML 实体、而 Sanitize 序列化时对 `<style>` 文本不做实体编码，且删除不在白名单的 `<svg>` 但保留其文本子节点，攻击者用 `<svg><style>/*&lt;/style>&lt;img src onerror=alert(1)*/` 把标签藏进 CSS 注释即可绕过过滤，最终输出 `<style>/*</style><img src onerror=alert(1)>*/` 触发 XSS（CVE-2020-4054）。

## 原理

- **Sanitize 的三步模型**：把输入 HTML 解析为 DOM 树 → 删除不在白名单内的标签与属性 → 把新 DOM 树序列化回 HTML。安全性依赖「解析规则」「白名单」「序列化规则」三者与浏览器最终解析行为一致。
- **`<style>` 的 rawtext 特性**：HTML 解析器不把 `<style>` 内容当普通文本处理，其中的 HTML 实体**不会**被解码；同时 Sanitize 序列化时对 `<style>` 的文本节点**不做** HTML 实体编码（普通元素里的 `<` 会变成 `&lt;`，style 里不会）。因此只要 DOM 里 style 的文本节点包含 `</style><img ...>`，序列化就会原样输出，浏览器重新解析时 `</style>` 直接结束 style 元素，后面的 `<img>` 成为真实标签。
- **foreign content 改变解析规则**：HTML5 规范规定 `<svg>`/`<math>` 内部使用「外来内容」树构建规则，其中 `<style>` 等元素的文本**会**做实体解码。于是输入 `<svg><style>/*&lt;/style>&lt;img ...*/` 在 DOM 中变成 `svg > style > text("/ *</style><img ...*/")`——`&lt;` 已还原成 `<`，为后面的 breakout 准备好了文本。
- **删除标签但保留内容**：`RELAXED` 允许 `<style>` 但不在白名单里放 `<svg>`。Sanitize 删除 `<svg>` 元素时，其子节点（含准备好的 style 文本节点）仍留在 DOM 中被继续处理；此时白名单里 style 合法，文本不再被转义。
- **CSS 注释用于通过 CSS 过滤**：Sanitize 还会对 style 内容做 CSS 安全过滤。把整段 payload 包在 `/* ... */` 里，过滤逻辑看到一个 CSS 注释（无危险属性/表达式）而放行；但在浏览器重新解析时，`</style>` 在注释语义之前就终止了 style 元素，`<img src onerror=alert(1)>` 被当作 HTML 执行。这正是「净化器看到的语法」与「浏览器看到的语法」不一致造成的 mXSS。
- **修复**：Sanitize 5.2.1 起修复该问题；本质是让外来内容/rawtext 的解析与序列化行为对齐，并阻止 style 文本中的标签结束序列。

## 触发条件

- 使用 Ruby Sanitize < 5.2.1，且过滤配置为 `RELAXED`（`lib/sanitize/config/relaxed.rb`：允许 `<style>`，不允许 `<svg>/<math>`）。
- 用户可控 HTML 经 Sanitize 过滤后被服务端存储或直接返回，再由浏览器渲染（存储型或反射型均可）。
- 浏览器按 HTML5 规则解析输出（现代浏览器均符合）。

## 利用步骤

1. 确认目标使用 Ruby Sanitize 且版本 < 5.2.1；通过组件指纹/报错/源码确认使用 `RELAXED` 配置。
2. 构造 payload：`<svg><style>/*&lt;/style>&lt;img src onerror=alert(1)*/`。
3. 提交到经过 Sanitize 处理的富文本/评论/个人简介等字段。
4. 观察处理过程：Gumbo 在 `<svg><style>` 外来内容中把 `&lt;` 解码为 `<`；Sanitize 删除 `<svg>` 但保留 `/*</style><img src onerror=alert(1)*/` 文本；CSS 过滤把整段视为注释而放行。
5. 序列化输出：`<style>/*</style><img src onerror=alert(1)>*/`。
6. 浏览器渲染时 `</style>` 结束 style 元素，`<img>` 触发 `onerror` 执行 JS。
7. 按需替换 `alert(1)` 为读取 Cookie/令牌并外带的载荷。

## PoC

```html
<svg><style>/*&lt;/style>&lt;img src onerror=alert(1)*/
```

原文处理后的输出（Sanitize 净化结果，即落入页面的内容）：

```html
<style>/*</style><img src onerror=alert(1)>*/
```

关键中间态：Gumbo 解析出的 DOM 为 `svg → style → text("/*</style><img src onerror=alert(1)*/")`，删除 `<svg>` 后 style 文本被原样序列化（style 内容不做实体编码），从而在浏览器中 break out。

说明：PoC 为原文给出的最小载荷，未在本地环境执行；仅用于授权测试。

## 变体与关联

- **`<math>` 变体**：与 `<svg>` 同为外来内容，同样会触发实体解码差异；把外层换成 `<math><style>...` 可构造等价载荷。
- **其他 mXSS/净化器绕过**：DOMPurify 的 MathML 命名空间混淆（`web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss`）、Froala MathML 注释吞标签（`web-generic-xss-froala-cve-2021-28114-mathml-namespace-comment-mxss`）、BeautifulSoup 解析器差异（`web-generic-xss-beautifulsoup-findall-parser-differential-bypass`）、多层解码顺序差异（`web-generic-xss-decode-order-html-url-js-svg-entity`）均为同一类「净化器与浏览器解析不一致」问题，本卡区别在 Ruby Sanitize + style rawtext/foreign content + CSS 注释组合。
- **边界**：RELAXED 自定义白名单若移除 `<style>` 或额外禁止 foreign content，本链不成立；升级到 5.2.1+ 后失效。

## 检测与防御

- **修复**：升级 Ruby Sanitize 到 5.2.1 及以上（官方安全公告 GHSA-p4x4-rw2p-8j8m）。
- **白名单收紧**：除非业务确实需要，移除 `<style>`/`<svg>`/`<math>` 及 foreign content 相关标签；对 style 内容使用专门的 CSS 解析器做语义级过滤，而不是按字符串/注释判断。
- **检测**：对净化后的 HTML 做「二次解析 + 差异比对」（reparse-and-compare）检测 mXSS；监控包含 `<svg>`/`<math>` 与 `<style>` 组合、`&lt;/style>`、`/*` 注释包裹标签的输入；对富文本输出做 CSP 限制与 Trusted Types。
- **防御纵深**：前端使用经过验证的净化库并对输出做 CSP；服务端存储前与渲染后各做一次规范化解析校验；定期做组件版本与安全公告核查。
