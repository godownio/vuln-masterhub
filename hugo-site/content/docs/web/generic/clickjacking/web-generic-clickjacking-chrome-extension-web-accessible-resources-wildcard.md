---
id: web-generic-clickjacking-chrome-extension-web-accessible-resources-wildcard
title: Chrome 扩展 web_accessible_resources 配成 "*"：扩展页面/资源可被任意站点 iframe 嵌入，含特权操作的扩展页可被点击劫持
type: scenario
domain: web
path: web/generic/clickjacking
technique: chrome-extension-web-accessible-resources-wildcard-clickjacking
tags:
- clickjacking
- browser-extension
- chrome
- web-accessible-resources
- wildcard
- iframe
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:07:30+08:00'
  notes: 已对照原文核对：web_accessible_resources 配成 '*' 使全部扩展资源可被任意第三方站点嵌入，扩展中执行特权操作且属于该策略的页面因此面临点击劫持；原文仅给概念并援引外部案例链接、无 PoC，卡内已如实注明，confidence low 与原文支撑度一致；未实测。
url: /docs/web/generic/clickjacking/web-generic-clickjacking-chrome-extension-web-accessible-resources-wildcard/
draft: false
kb_aliases:
- web_accessible_resources 通配
- 扩展页面 点击劫持
- 扩展资源 iframe 嵌入
- web_accessible_resources 通配符
- 扩展特权页 clickjacking
---

## 一句话结论

Chrome 扩展默认禁止任意网页在 iframe 中嵌入扩展页面、也不允许用 script/style 标签加载扩展资源；若 manifest 为了省事把 `web_accessible_resources` 配成 `"*"`（或过宽的目录通配），扩展的全部资源都会可被任意第三方站点嵌入——当扩展中存在执行特权操作的页面（且属于可嵌入资源）时，攻击者用 iframe 叠放该扩展页面即可实施点击劫持（文章只指出该风险并举了一个扩展 UXSS 案例的引用，未给复现细节）。

## 原理

- **web_accessible_resources 的作用**：manifest 该指令列出「可被任意网站嵌入/加载」的扩展资源（扩展页面、图片、JS、CSS、模板等）；默认情况下扩展页面不能被网页 iframe 嵌入，扩展资源也不能被网页的脚本/样式标签加载。
- **反模式**：开发者在遇到「Chrome 阻止嵌入扩展资源」时，把配置写成 `"web_accessible_resources": ["*"]`——本质上所有扩展资源都可被第三方网站嵌入。
- **点击劫持面**：若扩展包含执行特权操作的页面（options/管理/授权等）且该页面在 web_accessible_resources 里，则任意网页都能 iframe 该 `chrome-extension://<id>/...` 页面，把它透明叠在诱饵 UI 上；受害者的点击落在扩展页面按钮上，以其已安装扩展的身份完成特权操作。
- **附带影响**：`"*"` 还会把扩展资源暴露为可被网页探测的指纹（文章配套工具 tarnish 就是利用 web_accessible_resources 自动生成扩展指纹 JS）。

## 触发条件

- 扩展 manifest 的 `web_accessible_resources` 为 `"*"` 或包含特权页面/过宽通配；
- 扩展特权页面可被 iframe 渲染，且其操作不需要额外确认（或可被诱导确认）；
- 受害者安装该扩展并访问攻击者页面。

## 利用步骤

1. 读扩展 manifest 的 `web_accessible_resources` 与页面列表：确认是否为 `"*"`（或含页面目录通配），列出可 iframe 的 `chrome-extension://<id>/<page>`。
2. 在攻击者页面用 iframe 载入该扩展页面（可按标准点击劫持做透明/缩放/叠层对齐）。
3. 诱导用户点击，实际点到扩展页面的特权按钮。
4. 文章未给出本篇 PoC；仅援引一个库存辅助类扩展的 UXSS 案例链接说明此类问题的可行性。

## PoC

无 PoC（原文仅给出概念与外部案例引用，未提供可运行载荷）。结构示意：

```html
<iframe src="chrome-extension://<extension-id>/<privileged-page>.html"
        style="opacity:0.01;position:absolute;top:0;left:0;width:100%;height:100%"></iframe>
```

## 变体与关联

- 关联 [[web-generic-clickjacking-transparent-iframe-ui-redress]]：通用透明 iframe 点击劫持手法（本卡是其扩展资源面变体）。
- 关联 [[web-generic-xss-chrome-extension-popup-dom-injection-csp-bypass-uxss]]：那条是把 `web_accessible_resources: ["*"]` 用于 iframe 扩展 popup 触发 DOM XSS 升级 UXSS（免交互渲染），与点击劫持不同。
- 变体：`web_accessible_resources` 通配目录（如 `"templates/*"`）若含特权页面同样可被嵌入；扩展资源还可被做指纹识别。
- 边界：只暴露静态图片/样式等非特权资源，或特权页面加了不可被 iframe 的 CSP（frame-ancestors）/操作需用户确认时，点击劫持价值有限。

## 检测与防御

- 防御：`web_accessible_resources` 最小化，只列必要资源；禁止 `"*"`；不要把特权页面放入可嵌入资源；扩展页面自身加 CSP `frame-ancestors 'none'`；敏感操作加二次确认。
- 检测：审计 manifest 的 `web_accessible_resources` 通配；扫描网页是否 iframe `chrome-extension://` 资源；扩展商店审核。
- 分析侧：看到 `web_accessible_resources: ["*"]` 先找可 iframe 的扩展页面，评估其特权操作与点击劫持可行性。
