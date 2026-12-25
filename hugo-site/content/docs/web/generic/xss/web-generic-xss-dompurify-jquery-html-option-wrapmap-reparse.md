---
id: web-generic-xss-dompurify-jquery-html-option-wrapmap-reparse
title: DOMPurify 默认配置 + jQuery html() 二次解析 mXSS：option 触发 wrapMap 补包 select 重解析，style rawtext 里的 img onerror 被拼接进 DOM 执行
type: scenario
domain: web
path: web/generic/xss
technique: dompurify-jquery-html-option-wrapmap-parser-differential-mxss
tags:
- web
- xss
- mxss
- dompurify
- jquery
- html-sanitizer
- parser-differential
- reparse
- dom-parsing
- wrapmap
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1335
  verified_at: '2026-12-16T22:21:32+08:00'
  notes: 已对照原文全文与3张截图核对：jQuery html()->empty().append()->domManip->buildFragment 调用链、wrapMap.option/optgroup 的 select multiple 包裹、A/B 解析对照 DOM 树与 PoC 载荷均与原文代码和截图一致；已修正利用步骤中一个乱码词；原文未给受影响版本，cve 为空成立；未实测真实浏览器弹窗。
url: /docs/web/generic/xss/web-generic-xss-dompurify-jquery-html-option-wrapmap-reparse/
draft: false
kb_aliases:
- DOMPurify jQuery 绕过
- jQuery html() DOMPurify bypass
- jQuery wrapper 解析差异 mXSS
- option select 重解析 XSS
- wrapMap option select XSS
- DOMPurify mXSS
- jQuery buildFragment 解析差异
- innerHTML 与 jQuery 解析差异
---

## 一句话结论

DOMPurify 默认配置在普通 `div`/`innerHTML` 上下文把输入解析一遍（此时 `<style>` 处于 rawtext，后面的 `<img onerror>` 只是文本，消毒器认为无害），但应用若把消毒后的 HTML 字符串交给 jQuery 的 `.html()`/`.append()` 渲染，jQuery `buildFragment` 会对 `option` 等标签用 `wrapMap` 额外补一层 `<select multiple='multiple'>` 再 `innerHTML` 解析一次：`<select>` 的 "in select" 插入模式忽略 `<style>` 开始标签，令其后的 `</option></select><abc><img src=xx onerror=...>` 按真实标签解析，img 成为可执行节点，`onerror` 触发 XSS。

## 原理

- **jQuery `html()` 的解析路径**：`$(sel).html(value)` → `access` 回调里 `this.empty().append(value)` → `append` → `domManip` → `buildFragment`。`buildFragment` 取字符串最外层标签名 `tag = (rtagName.exec(elem) || ["",""])[1].toLowerCase()`，然后 `wrap = wrapMap[tag] || wrapMap._default`，再执行 `tmp.innerHTML = wrap[1] + jQuery.htmlPrefilter(elem) + wrap[2]`。
- **wrapMap 给 option 补 select 包裹**：`wrapMap.option = [1, "<select multiple='multiple'>", "</select>"]`（`optgroup` 同；`tr/td/tbody/tfoot/th/thead` 等用 table 包裹；`_default = [0, "", ""]`）。当 payload 以 `<option>` 开头时，jQuery 实际让浏览器解析的是 `<select multiple='multiple'>` + payload + `</select>`，与原样 `div.innerHTML = payload` 不是同一棵解析树。
- **两种解析结果差异**：
  - 解析 A（DOMPurify 所在环境，普通 `div.innerHTML` 或等价上下文）：`<option><style></option></select><abc><img src=xx onerror=alert(1)></style></option>` 中 `<style>` 进入 rawtext，`</option></select><abc><img ...>` 全部只是 style 的文本内容，`<img>` 不是元素，DOMPurify 默认配置认为这段 HTML 无害并原样保留/放行。
  - 解析 B（jQuery 补了 select 包裹）：HTML 解析器处于 "in select" 插入模式，`<style>` 开始标签被忽略（select 模式只处理 option/optgroup/select/input/textarea 等），因此不从此时进入 rawtext/RCDATA；`</option>` 与 `</select>` 按标签正常闭合，后面的 `<abc><img src=xx onerror=alert(1)>` 在普通插入模式下被解析为真实元素（`select > option` 空壳 + `abc > img[onerror]`）。
- **jQuery 剥离包裹时错位拼接**：`buildFragment` 通过 `j = wrap[0]; while (j--) tmp = tmp.lastChild;` 向下取内容节点再 `jQuery.merge(nodes, tmp.childNodes)`。解析 B 下 `div` 的直接子节点变成 `select` 与 `abc` 两个，`lastChild` 落到 `abc` 而不是包裹用的 `select`，于是 `abc` 的子节点 `img` 被 merge 进 `nodes` 并 append 到 fragment/真实 DOM —— 原文表述为"去掉自己添加的 select 标签的方法有误，结果只留下 `<img src=xx onerror=alert(1)>` 被拼接进了 DOM 树"。img 的 `src=xx` 加载失败即触发 `onerror`。
- **为什么能绕过 DOMPurify**：消毒器与最终渲染端对同一字符串的解析上下文不同（DOMPurify 按普通容器解析得到 A，jQuery 加 select 包裹后得到 B），属于"按一次解析结果判安全、浏览器二次解析结构改变"的 mXSS 解析差异类，而非消毒器标签/属性白名单本身有洞。同理，任何只按普通 `innerHTML` 语义评估安全性的过滤器/WAF，遇到 `.html()` 渲染也会出现该差异。
- **官方缓解**：DOMPurify 官方文档已指出配合 jQuery 使用需要正确配置；文中说明 DOMPurify 的解决办法是把 `<style>` 标签内文本中的前 `<` 转义为 HTML 实体，使 `<style>` 内容无论如何都不会再被当作 HTML 解析。

## 触发条件

- 应用先对用户输入做富文本净化（如 DOMPurify 默认配置），再把净化后的 HTML 字符串交给 jQuery 的 `.html()`/`.append()` 等走 `buildFragment` 的方法渲染进页面（常见于评论、富文本、消息、模板预览）。
- DOMPurify 版本/配置未对 `<style>` 内容中的 `<` 实体化（或未按官方说明配置 jQuery 兼容）；且浏览器按标准 HTML 解析器处理 "in select" 模式（现代 Chrome/Firefox/Safari 均如此）。
- 无严格 CSP（未禁止内联事件处理器），或存在可执行的 `onerror` 等事件路径。
- 外层标签需命中 `wrapMap` 的包裹条目（如 `option`/`optgroup`，对应 select 包裹）才能触发该解析差异；`_default`（0 层包裹）走普通路径不成立。

## 利用步骤

1. 确认数据流：输入是否经 DOMPurify（或其它按普通 DOM 上下文的过滤器）消毒后，再由前端 `$(...).html(x)`/`.append(x)` 渲染，或由服务端渲染的富文本经 jQuery 插入。
2. 触发解析差异：在普通 `div` 上下文和 jQuery `.html()` 下分别注入对照载荷，观察 DOM 树（见 PoC 的对照 A/B）。
3. 确认 `img` 在 jQuery 渲染后成为真实元素并触发 `onerror`；无 CSP 时 `alert(1)` 弹窗。
4. 替换为实际利用代码（窃取非 HttpOnly Cookie/发起请求/键盘记录等，授权环境内验证）。

## PoC

```html
<option><style></option></select><abc><img src=xx onerror=alert(1)></style></option>
```

```js
// 解析对照 A（DOMPurify/普通 innerHTML 语义，无 img 元素，仅 style 文本）
document.body.innerHTML = "<option><style></option></select><abc><img src=xx onerror=alert(1)></style></option>";

// 解析对照 B（等价于 jQuery 为 option 补的 <select multiple='multiple'> 包裹后的解析；img 成为真实元素）
document.body.innerHTML = "<select><option><style></option></select><abc><img src=xx onerror=alert(1)></style></option>";

// 典型漏洞链路：消毒器看到的是 A，渲染端 jQuery 解析出 B
document.body.innerHTML = DOMPurify.sanitize(input); // 认为无害
$("body").html(input); // 走 buildFragment -> wrapMap.option 补 select -> img onerror 执行
```

截图结论：解析 A 的 DOM 为 `option > style`（`</option></select><abc><img ...>` 是 style 的文本）；解析 B 的 DOM 为 `select > option` 与 `abc > img[onerror]`，无 CSP 时 img 加载失败即弹窗。

## 变体与关联

- 与 jQuery htmlPrefilter 自闭合重解析（CVE-2020-11022/11023，[[web-generic-xss-jquery-htmlprefilter-self-closing-reparse]]）同属"jQuery html() 与直接 innerHTML 解析结果不一致"，但机制不同：本卡是 `buildFragment` 的 `wrapMap` 为 `option` 补 select 包裹 + `lastChild` 剥离错位，不依赖自闭合标签改写。
- 与 DOMPurify 其它 mXSS 卡（MathML 命名空间混淆 [[web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss]]、svg/style 突变 [[web-generic-xss-dompurify-svg-p-style-mutation-mxss]]、caption 扁平化 [[web-generic-xss-dompurify-mxss-caption-flattening]]）同属消毒器解析差异，但本卡差异发生在"消毒器上下文 vs jQuery 渲染上下文"之间。
- 与原型污染覆盖 wrapMap 的 gadget（[[web-generic-xss-client-prototype-pollution-library-wrapmap-gadget]]）共享 wrapMap 代码位置，但本卡不需要原型污染，纯靠 `option` 自带包裹条目 + 解析模式差异。
- 同理适用于所有把消毒/过滤结果交给 `jQuery.fn.html()` 的设置，以及未做 style 文本 `<` 实体化的其它消毒器/WAF。

## 检测与防御

- **检测**：审查"消毒 → `$().html()`/`.append()`"组合；富文本中出现 `<option>` 开头且含 `<style>`/`</option></select>`/`<img onerror>` 的载荷要重点拦截（对应 mXSS 重解析特征）。用无头浏览器比对 DOMPurify 输出串经 jQuery `.html()` 渲染后的 DOM 是否出现新的元素/事件属性。
- **修复**：DOMPurify 按官方文档做 jQuery 兼容配置并保持更新（新版已将 style 文本中的 `<` 实体化）；更稳妥的是不要把净化后的字符串再走 jQuery `html()`，可改用 `RETURN_DOM`/`RETURN_DOM_FRAGMENT` 后 `appendChild` 插入，或前端渲染改用 `.text()`/框架安全绑定。
- **加固**：严格 CSP 禁止内联事件处理器与 `unsafe-inline`；Cookie 加 HttpOnly；服务端对富文本再做一次白名单清洗（禁用 style/option 等易重解析组合）。
