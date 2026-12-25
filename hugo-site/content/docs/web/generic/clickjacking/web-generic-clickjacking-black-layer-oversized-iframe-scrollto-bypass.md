---
id: web-generic-clickjacking-black-layer-oversized-iframe-scrollto-bypass
title: 点击劫持遇「全页黑层」防 JS 失效的绕过：目标在 top!=self 时写入 9999×9999 半透明黑层并 onClick 跳转；攻击页用 21800px 超大 iframe + window.scrollTo 把黑层移出可见点击区
type: scenario
domain: web
path: web/generic/clickjacking
technique: clickjacking-black-layer-oversized-iframe-scrollto-bypass
tags:
- web
- clickjacking
- iframe
- frame-busting
- overlay
- scrollto
- javascript
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:32:11+08:00'
  notes: 已对照原文及 img06 核对：top!=self 时 document.write 9999x9999 半透明黑层 div + onClick top.location.href=window.location.href，以及 21800px 超大 iframe + window.scrollTo(10200, 0) 绕过 PoC 与原文一致（域名占位、笔误 scirpt 已改正）；原文未注明该绕过的浏览器环境，卡内「宽屏 Chrome 成功」表述已改为「沿用论文图示、未注明浏览器」；原文未给受影响版本，未设 affected_versions。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-black-layer-oversized-iframe-scrollto-bypass/
draft: false
kb_aliases:
- 黑层 点击劫持 绕过
- 全页黑层 frame-busting
- scrollTo 移出点击区
- 超大 iframe 绕过点击劫持防御
- 覆盖层 反点击劫持 绕过
- 点击劫持 黑层 防御绕过
---

## 一句话结论

当站点因深知 JS frame-busting 可被绕过而改用「全页黑层」防御——`if (top != self)` 时用 `document.write` 向被嵌页写入一个 `position:absolute; top:0; left:0; width:9999px; height:9999px; background:black; opacity:0.5; z-index:1000001` 的 div 并带 `onClick='top.location.href=window.location.href'`（点击就跳走、不跳点也没用）——攻击页可嵌入一个远大于视口的 iframe（`width=21800px height=2500px`）再用 `window.scrollTo(10200, 0)` 把外层页面滚到 iframe 靠右的位置：黑层只覆盖被嵌文档坐标 0..9999px，滚过去后的可见区域已在黑层之外，点击直接落在被嵌页的真实内容上，黑层与 onClick 跳转均失效。

## 原理

- 该防御在黑层 div 上以 `onClick` 触发 `top.location.href = window.location.href`：只要攻击者让用户点到的不是黑层，就既不会跳转也没有任何阻断。
- 黑层是 `position: absolute` 写在**被嵌文档内部**，尺寸固定 `width: 9999px; height: 9999px`，从文档左上角 `(0,0)` 起算；它并不跟随 iframe 视口（不是 fixed/100vw）。
- iframe 的可见内容由 iframe 尺寸与外层页面的滚动位置决定：攻击页把 iframe 做成 21800px 宽（远大于黑层宽 9999px），再 `window.scrollTo(10200, 0)` 把外层页面横向滚到 10200px 处，视口对应的被嵌文档横坐标已经越过 9999px，黑层被留在视口左侧外面。
- 黑层 z-index 再高、opacity 半透明都无所谓——它根本不在视口覆盖范围内；视口里是 iframe 中未被黑层覆盖的真实页面，点击命中真实按钮，点击劫持成立。
- 为什么成立：覆盖层用「固定像素尺寸的绝对定位元素」去盖「可被 iframe 无限放大的被嵌文档」，攻击者只要放大 iframe 并滚动就能把覆盖层挤出视口；防御正确做法应是浏览器层 X-Frame-Options / CSP frame-ancestors，或至少用 `position: fixed; inset: 0; width: 100vw; height: 100vh` 覆盖视口。

## 触发条件

- 目标站点仅用 JS 黑层防御（无 X-Frame-Options / CSP frame-ancestors，可被跨站 iframe 嵌入）。
- 黑层使用固定像素尺寸（如 9999×9999）的 absolute 定位，未覆盖整个可滚动/可放大区域。
- 攻击者页面可自由滚动（`overflow-x: hidden` 只隐藏滚动条，仍可 `scrollTo`），受害者视口足够宽以显示 10200px 之外的内容（原文仅给出该 PoC 与论文图示，未注明浏览器；宽视口下可把黑层滚出可见区，窄视口需相应调整偏移或配合 scale）。
- 目标敏感操作可由一次点击触发，受害者已登录。

## 利用步骤

1. 确认目标无 XFO/frame-ancestors，且嵌入后会写入大尺寸黑层（页面可见半透明黑层 div，onClick 跳转当前 URL）。
2. 攻击页放一个超宽的 iframe 指向目标页面，并把 body 边距清零、隐藏横向滚动条。
3. 用 `window.scrollTo(<黑层宽度+若干>, 0)` 把外层页面滚到黑层范围之外，使可见区域落在黑层的右侧。
4. 在目标真实按钮对应的视口坐标上放置诱饵/透明覆盖，诱导点击；点击落在被嵌页真实元素上，黑层 onClick 不会触发。
5. 根据目标页布局调整 iframe 尺寸与 scrollTo 偏移。

## PoC

```html
<body style="overflow-x: hidden; border: 0px; margin: 0px;">
  <iframe width="21800px" height="2500px" src="http://victim.example/" frameborder="0"
          marginheight="0" marginwidth="0"></iframe>
  <script>window.scrollTo(10200, 0);</script>
</body>
```

说明：`21800px` 与 `scrollTo(10200, 0)` 来自原文 PoC（沿用论文做法，针对 9999px 宽黑层）；示例域名 `victim.example` 为占位。原文中 `</scirpt>` 为笔误，此处已改正。

## 变体与关联

- 关联 `[[web-generic-clickjacking-transparent-iframe-ui-redress]]`：基础透明 iframe 点击劫持（本卡是其「全页覆盖层防御的绕过」变体）。
- 关联 `[[web-generic-clickjacking-js-frame-busting-bypass-methods]]`：JS frame-busting（onbeforeunload、location 重写、双层框架等）的绕过手法集。
- 关联 `[[web-generic-clickjacking-scaled-iframe-same-cursor-multi-step]]`：用 transform scale 放大 iframe 的对齐技巧，可与本卡结合放大被嵌文档。
- 变体：黑层若改成 `position: fixed` 或 `inset: 0` 覆盖视口则本案失效；攻击者可用 `transform: scale()` 把被嵌页放大后再对齐目标按钮，也可针对其他「固定尺寸绝对定位覆盖层」做同类绕过。
- 边界：X-Frame-Options/CSP frame-ancestors 仍然有效；现代浏览器视口宽度不足 10200px 时需调整方案；原文沿用论文图示，未注明浏览器环境。

## 检测与防御

- 正确防御：用 `X-Frame-Options: DENY/SAMEORIGIN` 与 `Content-Security-Policy: frame-ancestors` 在浏览器层禁止嵌套，不要把安全寄托在页面内覆盖层上。
- 若坚持用覆盖层：覆盖元素应用 `position: fixed; top:0; left:0; width:100vw; height:100vh`（或 `inset:0`）跟随视口，而不是固定 9999px 的绝对定位。
- 检测：页面被外来 iframe 嵌套（`Sec-Fetch-Dest: iframe` + `Sec-Fetch-Site: cross-site`）、异常大的 iframe 尺寸与来自外站的滚动/嵌套流量；CSP frame-ancestors 违规报告。
