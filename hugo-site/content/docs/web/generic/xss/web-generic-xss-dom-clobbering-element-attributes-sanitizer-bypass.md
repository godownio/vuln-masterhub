---
id: web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass
title: DOM Clobbering 覆盖 element.attributes 让属性黑名单清洗器跳过 form：onclick 留存触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-element-attributes-iteration-bypass
tags:
- web
- xss
- dom-clobbering
- sanitizer-bypass
- form
- named-property
- legacy-override-builtins
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:42:54+08:00'
  notes: 已对照原文全文与 3 张图片核对：form 内 input id=attributes 遮蔽 element.attributes 使 length 为 undefined、循环跳过、onclick 留存弹窗，与原文 PoC 及截图一致；id=random 对照组行为亦与图一致。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass/
draft: false
kb_aliases:
- element.attributes 覆盖
- HTMLFormElement 命名属性遮蔽
- 属性黑名单过滤器绕过
- form 内 input id=attributes
- 遍历 attributes 清洗绕过
---

## 一句话结论

当 HTML 清洗器通过遍历 `element.attributes` 删除 `onclick`、`onerror` 等黑名单属性时，攻击者在注入的 `<form onclick=alert(1)>` 内放一个 `id=attributes` 的表单控件，会让 `form.attributes` 经 HTMLFormElement 的命名属性解析成该控件元素（而非 NamedNodeMap）；该控件没有 `length`，清洗循环条件为假直接跳过整个 form，`onclick` 原样保留，元素挂载后点击即执行 XSS。

## 原理

- HTMLFormElement 是 [LegacyOverrideBuiltIns] 的 legacy platform object：它带有命名属性 getter，按 `id`/`name` 返回其表单控件（listed elements），且命名属性会遮蔽原型链上的同名属性。
- `attributes` 本身是 Element.prototype 上的访问器（返回 NamedNodeMap），不是 form 实例的自有属性，因此 form 内一个 `id=attributes` 的 input 会赢得查找，使 `form.attributes` 返回该 HTMLInputElement。
- HTMLInputElement 没有 `length` 属性，`for (a = 0; a < element.attributes.length; a++)` 中 `undefined` 使比较为假，循环体一次都不执行，form 上的 `onclick` 不会被检查、更不会被删除。
- 清洗器随后把清理过的 DOM 挂到页面，form 的 `onclick=alert(1)` 仍在，用户点击表单即触发脚本——过滤器"删事件属性"的保证被整体绕过。
- 这是"借被清洗元素自身的命名属性干扰清洗逻辑"的通用模式：凡是在可容纳子控件的 form 上直接读取 `attributes`、`children`、`innerHTML` 等原型属性做安全判断的代码，都可能被同名子元素遮蔽。

## 触发条件

- 注入的 HTML 允许 `form`、`input`（或 button/select 等表单控件）以及 `id` 属性；事件属性是否被服务端拦截不影响本手法（它绕过的正是前端清洗这一步）。
- 清洗器在浏览器端对 DOM 元素直接遍历 `element.attributes` 做黑名单删除，且先解析 HTML 再清理、清理后原样挂载。
- 用户交互（点击注入的 form 内容）触发留存的事件属性。

## 利用步骤

1. 定位前端清洗逻辑，确认其以 `element.attributes` 迭代方式删除 `onclick`/`onerror` 等属性。
2. 注入 `<form onclick=alert(1)>` 并在其中放 `<input id=attributes>`，控件须是 form 的后代（listed element）。
3. 清洗器遍历到 form 时 `element.attributes` 被遮蔽为 input，`length` 为 undefined，跳过该 form。
4. 挂载后点击 "Click me" 触发 alert(1)。

## PoC

页面清洗逻辑（示意）：

```javascript
let blockAttributes = ["onclick", "onerror"];
function formSubmit() {
    let f = document.getElementById("form1");
    let sandbox = document.implementation.createHTMLDocument('');
    let root = sandbox.createElement("div");
    root.innerHTML = f.payload.value;
    DomBFS(root, function(element){
        for (var a = 0; a < element.attributes.length; a += 1) {
            let attr = element.attributes[a];
            if (blockAttributes.indexOf(attr.name) != -1) {
                element.removeAttribute(attr.name);
                a -= 1;
            }
        }
    });
    document.body.appendChild(root);
}
```

payload：

```html
<form onclick=alert(1)><input id=attributes>Click me
```

验证：遍历到 form 时 `element.attributes` 输出 `[object HTMLInputElement]`、`length` 为 `undefined`，循环被跳过；挂载后点击表单触发 `alert(1)`。对照：把 input 的 id 改为随机值（如 `id=random`）时 `form.attributes` 恢复正常 NamedNodeMap，`onclick` 被删除，点击无反应。

## 变体与关联

- 属性名变体：遮蔽目标不限于 `attributes`，凡清洗器在 form 上读取的原型属性（`children`、`innerHTML`、`tagName` 等）都可用同名子控件遮蔽。
- 控件类型变体：input 之外，button/select/textarea 等 listed element 均可作为遮蔽元素；`name=attributes` 与 `id=attributes` 等效。
- 关联：[[web-generic-xss-dom-clobbering-document-getelementbyid-bypass]]（同样利用 LegacyOverrideBuiltIns 遮蔽原型方法/属性，目标是 document）；[[web-generic-xss-dom-clobbering-window-name-collision]]（命名属性基础）；[[web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection]]（同一篇文章的二层引用构造）。
- 边界：清洗器若先把元素复制到不含命名控件的结构、或直接使用 `getAttributeNames()` 的快照/受控解析器，本手法不成立；原文未涉及版本区间。

## 检测与防御

- 检测：注入内容中出现 `id/name` 与清洗代码所用属性名（attributes、children、innerHTML 等）同名的表单控件；清洗前后属性数量/类型异常。
- 防御：不要直接信任 `element.attributes` 的读取结果——用 `Object.getOwnPropertyDescriptor(Element.prototype, 'attributes').get.call(element)` 直接调用原型 getter 取真实 NamedNodeMap，或先用 `Array.from(element.attributes)` 快照再处理；更稳妥的是使用 DOMPurify 等经过对抗性测试的净化库，并禁止 `form`/`input` 或 `id`/`name` 属性；CSP/Trusted Types 作为纵深防御。
