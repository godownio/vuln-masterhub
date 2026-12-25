---
id: web-generic-xss-iframe-marginwidth-body-attribute-eval
title: 跨源 iframe marginwidth/marginheight 注入子文档 body 属性：对 body 属性求值的页面形成 DOM XSS
type: scenario
domain: web
path: web/generic/xss
technique: iframe-marginwidth-body-attribute-injection
tags:
- web
- xss
- dom-xss
- iframe
- marginwidth
- marginheight
- cross-origin
- browser-quirk
- eval
- safari
- chromium
- firefox
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V997
  verified_at: '2026-11-21T20:03:44+08:00'
  notes: 已对照原文及全部 6 张图核对：Safari 原样写入子文档 body marginwidth（图 05）、Chromium 整数化写 body（图 03）并监听变化、Firefox 仅 getComputedStyle 可读、跨源生效与规范警告、挑战 PoC 与沙箱 iframe 通信 demo（图 06）均一致；XS-Leak 仅原语未打通已在卡内如实标注。修正了规范映射中 margin-right 的 rightmargin 漏写及失效 wikilink（指向 web-generic-clickjacking-transparent-iframe-ui-redress）。浏览器行为为 2020 年实测，当前版本可能变化，未实测。
url: /docs/web/generic/xss/web-generic-xss-iframe-marginwidth-body-attribute-eval/
draft: false
kb_aliases:
- marginwidth XSS
- marginheight 属性注入
- body 属性 eval
- 跨源属性注入
- iframe 隐藏属性注入
- Safari marginwidth 任意字符串
- marginwidth 跨源通信通道
---

## 一句话结论

HTML 渲染规范允许 `<iframe marginwidth>`/`<iframe marginheight>`（以及 `<frame>` 的同名属性）跨源影响被嵌入文档 `<body>` 的边距；Safari 会把该属性值**原样**作为 `marginwidth`/`marginheight` 属性写进子文档的 `<body>`，Chromium 会整数化后写入，Firefox 只体现在计算样式里。若目标页面把 `<body>` 的属性值当代码执行（如 `for (attr of document.body.attributes) eval(attr.value)`），攻击者只需在自己的页面里用 `<iframe src="目标" marginwidth="alert(document.domain)">` 嵌入目标，即可在目标源内执行任意 JS——目标站无需任何可控输入点。

## 原理

- **规范中的边距映射**：HTML 渲染规范把 body 的 CSS 边距按优先级映射到属性——`margin-top` 取 body 自身 `marginheight`、`topmargin`，否则取**容器 frame 元素**的 `marginheight`；`margin-left`/`margin-right` 分别取 body 自身 `marginwidth` 与 `leftmargin`/`rightmargin`，否则取容器 frame 元素的 `marginwidth`（bottom 同理用 marginheight/bottommargin）。规范还明确警告：这允许一个页面（含跨源页面）通过 iframe 改变另一个页面的边距，可能被用于钓鱼或误导用户。
- **浏览器实现差异**（本文实测）：
  - **Safari**：`<iframe marginwidth="Ridiculous! 😜">` 的值不做任何转换就出现在子文档 `<body marginwidth="Ridiculous! 😜">` 上；不监听后续属性变化。
  - **Chromium**：值被强制转成整数后写入子文档 `<body marginwidth="100">`（如 `100px` → `100`），并监听属性变化、动态更新。
  - **Firefox**：值不写入子文档 DOM 树，但通过 `getComputedStyle(document.body).marginLeft` 可读到并实际生效。
  - 三者都**跨源生效**：嵌入页无需同源，也就无需目标站存在任何反射/存储型输入点。
- **为什么能变成 XSS**：攻击者控制的是「被嵌入文档 body 上的一个属性值」。任何把 body 属性值当代码/标记处理的页面都会中招。挑战页在 `DOMContentLoaded` 时遍历 `document.body.attributes` 并对每个 `attr.value` 执行 `eval`，于是 iframe 的 `marginwidth` 值 `alert(document.domain)` 被当作 JS 执行。Safari 保留任意字符串，所以 payload 可含括号、引号等字符；Chromium 整数化后会丢弃这些字符，Firefox 根本不进 DOM，故该挑战实际需用 Safari（作者提示「使用 Safari 可能会稍微好一点」）。
- **更广的影响面**：跨源边距操纵本身即一种 UI Redress/钓鱼原语（规范警告的场景）；同样的属性通道还可当作**父页 → 被嵌入页的单向跨源通信通道**（父页逐字节设置 marginwidth，子页观察 body 属性或 `getComputedStyle` 的 margin 值），本文用它向 sandboxed iframe 传递消息并成功显示——作者认为它适合 XS-Leak，但未给出可行泄露方案。

## 触发条件

- 目标页面（或目标站上的组件）把 `<body>` 的属性值当代码或标记处理，例如遍历 `document.body.attributes` 后 `eval`/`Function`/`innerHTML`，或把 body 属性值当配置/模板输入。
- 目标页面允许被 iframe 嵌入（无 `X-Frame-Options`、CSP `frame-ancestors` 限制）。
- 浏览器为 Safari（任意字符串进入子文档 DOM）；Chromium 只有整数化后的值可进 DOM，Firefox 值不进入 DOM 但会影响布局。
- 目标页无禁止 `eval` 的 CSP（挑战场景无 CSP；真实站点若有 `unsafe-eval` 限制则 eval 型 sink 不成立，但样式操纵/通信通道仍成立）。

## 利用步骤

1. 确认目标的 DOM 消费模式：是否存在遍历/读取 `document.body.attributes` 并把值当代码或标记的代码路径（可通过源码、浏览器插件或行为探测发现）。
2. 确认目标可被嵌入：响应头无 `X-Frame-Options`，CSP 无 `frame-ancestors 'none'|'self'`。
3. 在攻击者页面构造带 payload 的 iframe：`<iframe src="https://target/challenge" marginwidth="alert(document.domain)">`。
4. 用 Safari 打开攻击页：被嵌入文档的 `<body>` 获得 `marginwidth="alert(document.domain)"`，目标页的遍历求值逻辑执行 payload。
5. 需要更复杂 payload 时继续利用该属性通道：把数据编码进 marginwidth 数值序列，由被嵌入页读取（Safari 读 body 属性、Chromium 读 body 属性变化、Firefox 读 `getComputedStyle(document.body).marginLeft`）。

## PoC

```html
<!-- 攻击页：目标页会 eval 每个 body 属性值 -->
<iframe src="https://securitymb.github.io/xss/3/"
        marginwidth="alert(document.domain)"></iframe>
```

```javascript
// 目标页（挑战）中的危险消费点
document.addEventListener("DOMContentLoaded", () => {
    for (let attr of document.body.attributes) {
        eval(attr.value);
    }
});
```

```html
<!-- 验证跨源边距注入（Safari 原样写入；Chromium 整数化；Firefox 仅在计算样式） -->
<iframe src="https://sekurak.pl/.htaccess" marginwidth="Ridiculous!"></iframe>
```

## 变体与关联

- **属性通道做跨源通信**：父页逐字节设置 `marginwidth`，被嵌入页按浏览器分支读取（Safari/Chromium 读 `document.body` 的 `marginwidth` 属性或属性变化，Firefox 读 `getComputedStyle(document.body).marginLeft`），可向 sandboxed 跨源 iframe 单向传数据；本文演示了向 sandboxed iframe 发送文本并显示，但未证明可实际利用的信息泄露（XS-Leak 用途仍属推测）。
- **同类 body 属性注入面**：除 `marginwidth`/`marginheight` 外，规范同样允许容器 frame 的对应属性影响子文档边距；`<body>` 自身的 `marginwidth`、`marginheight`、`leftmargin` 等属性也走同一映射，消费 body 属性的页面应把这些全部视为外部不可信输入。
- **跨源 UI Redress**：即使没有 eval sink，跨源设置子页边距即可改变被嵌入页的渲染布局（规范警告的钓鱼/误导场景），可与 [[web-generic-clickjacking-transparent-iframe-ui-redress]] 一类的框架嵌入问题结合评估。
- **对比 [[web-generic-xss-iframe-name-eval-name-length-limit]]**：同样借 iframe 属性给目标页注入运行时可读数据并配合 eval，但该卡注入的是 `window.name`（由 iframe `name` 属性进入 JS 运行时，需要目标页自己执行 `eval(name)`），本卡注入的是**被嵌入文档 body 的 DOM 属性**（由浏览器渲染层跨源复制），不要求目标页主动读取 `window.name`，且完全不需要目标站有可控输入参数。
- **对比 [[web-generic-xss-dom-clobbering-window-name-collision]] 等 DOM clobbering 卡**：均为「把数据塞进 DOM/属性影响页面逻辑」，本卡的写入方是浏览器的 margin 渲染映射而非 HTML 注入。

## 检测与防御

- **代码侧**：不要对 body 属性值或任何 DOM 属性值做 `eval`/`Function`/`innerHTML` 等动态执行；配置/数据通过显式接口传递，不应寄生在 DOM 属性上。
- **嵌入防御**：目标页设置 `X-Frame-Options: DENY/SAMEORIGIN` 或 CSP `frame-ancestors`，可直接阻断该链（也阻断边距操纵与通信通道）。
- **CSP**：禁止 `unsafe-eval`，可使 eval 型消费点失效。
- **边界认知**：body 的 `marginwidth`/`marginheight` 等属性可被任意嵌入方跨源设置，服务端输入过滤无法覆盖；检测与审计应把「读取 body 属性」的代码模式列为不可信数据源。
- **检测**：客户端若上报 body 属性异常值（非数字的 marginwidth/marginheight、异常边距变化）可作为告警；注意普通访问日志看不到该攻击，需依赖浏览器侧遥测或 CSP 报告。
