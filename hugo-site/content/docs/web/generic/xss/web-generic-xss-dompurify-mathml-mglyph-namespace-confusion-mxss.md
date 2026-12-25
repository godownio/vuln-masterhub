---
id: web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss
title: DOMPurify < 2.0.17 命名空间混淆 mXSS：嵌套 form 重解析消失 + mglyph/malignmark 在 MathML 文本集成点下切到 MathML 命名空间，使 style 文本变成可解析节点逃出 img onerror
type: scenario
domain: web
path: web/generic/xss
technique: dompurify-mathml-mglyph-namespace-confusion-mxss
tags:
- dompurify
- xss
- mxss
- mathml
- namespace
- html-sanitizer
- bypass
- javascript
cve: []
affected_versions: DOMPurify < 2.0.17（原文标题标记）
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:27:42+08:00'
  notes: 已对照原文与全部 10 张图片核对：01/02 正常 A<img onerror> 解析-过滤树、04 form 内容模型、05 嵌套 form 第二个被省略、06 规范示例产生嵌套 form、08 html style 文本 vs svg style 元素、09 math style vs mtext 内 html style、10 mtext 直接子 mglyph 为 MathML 而 a 下 mglyph 为 HTML、11 首次解析树（html form>math>mtext>html form>html mglyph>html style>文本 </math><img...>）、12 重解析树（math mglyph>math style + html img onerror），payload、两棵树与变体 payload 均与卡片一致。affected_versions 依原文标题明确标记 DOMPurify < 2.0.17 保留；原文无 CVE，cve 留空正确。修正：aliases 中『Michał Bentkowski DOMPurify』含原文作者姓名，按卡内不得含作者规则替换为 DOMPurify MathML mXSS（knowledge 与 staging 同步）。dedup：caption flattening 0.9179、Froala MathML 0.8861、marked/sanitize-html 0.9041 等均不同 sanitizer/根因/payload，非同一条链；在线 PoC 未验证。
url: /docs/web/generic/xss/web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss/
draft: false
kb_aliases:
- DOMPurify bypass
- DOMPurify 2.0.17
- MathML 命名空间混淆
- mglyph mXSS
- malignmark
- MathML 文本集成点
- 嵌套 form 突变
- 序列化重解析不往返
- mutation XSS
- DOMPurify MathML mXSS
---

## 一句话结论

DOMPurify 的典型用法 `div.innerHTML = DOMPurify.sanitize(html)` 会经历「解析→过滤→序列化→innerHTML 再解析」，而 HTML 规范并不保证序列化-再解析能还原原 DOM 树；在 DOMPurify < 2.0.17 中，把「畸形嵌套 form + MathML 文本集成点 mtext + 特殊元素 mglyph」组合起来，可以让第一次解析出的树完全无害（mglyph 在 HTML 命名空间、`</math><img onerror=...>` 只是 style 的文本），而序列化后再次解析时嵌套 form 消失、mglyph 变成 mtext 的直接子元素从而进入 MathML 命名空间，style 随之按 MathML 解析，`</math>` 提前结束 MathML，img 落在 HTML 命名空间并执行 onerror。

## 原理

- **sanitize 的往返**：DOMPurify 把不可信 HTML 解析为 DOM 树，遍历允许列表删除危险节点/属性，再序列化成字符串返回；调用方把它赋给 `innerHTML` 时浏览器第二次解析。规范明确警告：序列化片段再用 HTML 解析器解析，可能得不到原树结构——这正是 mXSS 的根源。
- **嵌套 form 的规范怪癖**：HTML 不允许 form 嵌套，解析器用「form element pointer」控制：打开 form 时若指针非空则不创建新 form；`</form>` 总是把指针置空。于是 `<form id=outer><div></form><form id=inner><input>` 会生成一个真正嵌套在 div 中的 form；再序列化得到无畸形嵌套的字符串 `<form id=outer><div><form id=inner><input></form></div></form>`，重新解析时内层 form 因指针非空而被丢弃——两次解析的树不同，且这是符合规范的行为。
- **命名空间与外来内容**：`<svg>`/`<math>` 切换到 SVG/MathML 命名空间；外来内容中的 `<style>` 可以有子元素、实体也会解码（与 HTML 命名空间中 style 只能含文本不同）。MathML 文本集成点（math mi/mo/mn/ms）的子节点默认回到 HTML 命名空间，但 **mglyph 与 malignmark 是例外**：当它们是文本集成点的直接子元素时保持在 MathML 命名空间；作为 HTML 元素（如 `<a>`）的子元素时则处于 HTML 命名空间。
- **利用链**：payload 第一次解析时，`<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>` 中 mglyph/style 都在 HTML 命名空间（HTML style 把 `</math><img ...>` 当作纯文本），DOMPurify 允许全部节点并原样序列化；赋给 innerHTML 重解析时，嵌套的内层 form 被丢弃，mglyph 成为 mtext 的直接子元素 → MathML 命名空间 → 其子元素 style 也变成 MathML style → style 内容不再按文本吞掉标签 → `</math>` 关闭 math，`<img src onerror=alert(1)>` 在 HTML 命名空间创建并触发 XSS。
- **为什么过滤通过**：DOMPurify 看到的所有节点都在白名单内（form/math/mtext/mglyph/style/img 及其属性），危险语义只在浏览器的第二次解析中才出现，过滤时刻的 DOM 与执行时刻的 DOM 不一致。

## 触发条件

- DOMPurify 版本 < 2.0.17，且使用默认的字符串返回方式（`RETURN_DOM`/`RETURN_DOM_FRAGMENT` 不经过序列化-重解析往返）。
- 应用把 `DOMPurify.sanitize(userInput)` 的结果字符串赋给 `innerHTML`（常见用法），用户可控 HTML 进入该 sink。
- 浏览器按 HTML5 规范解析（现代浏览器均符合该嵌套 form / MathML 集成点行为）。
- 页面 CSP 未阻止该内联事件（若允许块被 sanitizer 后续插入的事件处理器）。

## 利用步骤

1. 确认目标使用 DOMPurify 且版本低于 2.0.17、sanitize 返回值被赋给 innerHTML。
2. 提交 payload：`<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>`。
3. 观察第一次解析的 DOM：嵌套 form、mglyph 在 HTML 命名空间、style 文本为 `</math><img ...>`，DOMPurify 不做删除。
4. 序列化字符串包含嵌套 form；innerHTML 重解析时内层 form 消失、mglyph 进入 MathML 命名空间、style 变 MathML style，`</math>` 关闭 math，img 在 HTML 命名空间创建并执行 onerror。
5. 变体（同根因）：`<math><mtext><table><mglyph><style><math><table id="</table>"><img src onerror=alert(1)">`。

## PoC

```html
<!-- 主 payload -->
<form><math><mtext></form><form><mglyph><style></math><img src onerror=alert(1)>

<!-- Cure53 更新后又发现的一个同根因 bypass -->
<math><mtext><table><mglyph><style><math><table id="</table>"><img src onerror=alert(1)">
```

第一次解析的无害树（示意）：`html form > math > mtext > html form > html mglyph > html style > #text "</math><img src onerror=alert(1)>"`。

重解析后的树（示意）：`html form > math > mtext > math mglyph > math style`，`</math>` 之后的 `html img` 带 `onerror="alert(1)"`。

## 变体与关联

- 同类 DOMPurify mXSS：[[web-generic-xss-dompurify-mxss-caption-flattening]]（嵌套 div 触发扁平化 + table/caption 命名空间切换）、[[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]、[[web-generic-xss-dompurify-parentnode-clobbering-depth-bypass]]；本卡根因是嵌套 form 的重解析差异 + mglyph/malignmark 的 MathML 命名空间例外。
- 其它 sanitizer 的序列化-重解析 mXSS：[[web-generic-xss-marked-sanitize-html-node-html-parser-mxss]]、[[web-generic-xss-justhtml-rawtext-style-serialization-mxss]]、[[web-generic-xss-tinymce-cve-2020-12648-context-state-order-mxss]]。
- Vue 模板重解析导致的 mXSS 见 [[web-generic-xss-vue-attribute-quote-svg-noscript-mxss]]。

## 检测与防御

- 升级 DOMPurify 到 >= 2.0.17；更稳妥的做法是向 sanitize 传入 `RETURN_DOM`/`RETURN_DOM_FRAGMENT`，直接在 DOM 层使用结果，避免「序列化→innerHTML 重解析」这一 mXSS 温床。
- 不要用字符串 sanitize 结果拼接 innerHTML；对不可信 HTML 使用上下文感知编码与 Trusted Types；配合 CSP 限制内联事件处理器。
- 检测：输入中出现嵌套 `<form>` 与 `<math><mtext><mglyph><style>` 组合、`</math><img` 文本、`mglyph`/`malignmark` 与 style 的异常嵌套；客户端监控 sanitize 前后 DOM 差异（尤其命名空间与 form 结构变化）。
