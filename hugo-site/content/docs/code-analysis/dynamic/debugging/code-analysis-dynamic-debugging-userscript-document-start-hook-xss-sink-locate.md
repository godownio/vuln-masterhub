---
id: code-analysis-dynamic-debugging-userscript-document-start-hook-xss-sink-locate
title: 油猴脚本 @run-at document-start 提前 hook alert/console：动态生成型 XSS 无节点特征时靠调用栈定位真实生成函数
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: userscript-document-start-hook-callstack-xss-sink-locate
tags:
- javascript
- userscript
- tampermonkey
- hook
- devtools
- xss
- call-stack
- dynamic-analysis
- root-cause
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V979
  verified_at: '2026-11-20T22:11:28+08:00'
  notes: 已对照原文核对：hook 原生函数保留原引用、@run-at document-start 最早注入、DevTools Sources→Tampermonkey 下断点、Call Stack 回溯到 all_async_search_ddca40b.js:182 与 Scope 中 fx 实参，均与正文及 8 张图一致；原文为脱敏教学（console 代替真实漏洞），卡片未夸大攻击链；dedup 无真正重复（top 候选为 document.write/hash DOM XSS 构造卡，verdict related/new），保留。原文无版本信息，affected_versions 未填。8/8 图已读。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-userscript-document-start-hook-xss-sink-locate/
draft: false
kb_aliases:
- 油猴 hook 前端函数
- Tampermonkey document-start hook
- '@run-at document-start'
- hook alert 定位 XSS
- 前端 hook 找生成函数
- 动态 XSS 生成函数定位
- Call Stack 回溯 sink
---

## 一句话结论

当 XSS 已实际执行、但页面 DOM 中找不到带恶意 payload 的节点或 `onerror=` 之类的特征（说明 payload 是运行时由 JS 动态拼接、`eval` 类调用或前端框架渲染生成的）时，可按「谁触发了 payload 必然经过的函数」来找生成点：用 Tampermonkey 的 `@run-at document-start` 在页面脚本之前把 `window.alert`（或 `console.log`/`eval` 等实际 sink）替换成一个先调用原函数、再留断点的包装函数，刷新触发后在 DevTools 里命中包装函数断点，沿 Call Stack 向上回溯，即可定位真正生成 payload 的业务函数及其文件行号。

## 原理

- **原生函数 hook**：`let real = window.alert; window.alert = function(fx){ real(fx); }` 保留原函数引用避免破坏功能；包装函数是普通 JS 函数，可以在 DevTools 里下断点，而浏览器原生实现本身通常无法直接观察/断点。
- **注入时机决定成败**：DevTools 在页面加载后再改 `window.alert` 往往已晚——业务脚本可能已执行完或已缓存原引用；Tampermonkey 默认 `document-idle` 注入同样偏晚。`@run-at document-start` 使 userscript 在页面最早时刻注入，保证在任何页面脚本之前完成替换。各注入时机：`document-start`（尽可能最早）＜`document-body`（body 存在时）＜`document-end`（DOMContentLoaded 时或之后）＜`document-idle`（默认）。
- **断点与调用栈**：DevTools → Sources → Tampermonkey 找到注入的 `userscript.html?...` 源码，在包装函数体内下断点；重新触发后断点命中，Call Stack 面板中包装函数及其上层帧就是真实调用链——调用 `alert` 的业务函数（可能位于压缩混淆的 webpack bundle 中）会以文件:行号出现（例如 `all_async_search_ddca40b.js:182`），Scope 里还能看到传入的 `fx` 实参是否为恶意 payload。
- **为什么有效**：即使生成函数在压缩/混淆代码里、DOM 中不留痕迹，运行时调用栈仍暴露真实调用位置；hook 点应选「payload 执行必然经过」的函数（例如 PoC 里弹窗的 alert），以最小代价取得回溯锚点。
- **边界**：payload 在 iframe/worker 中执行时需在对应上下文注入（@match 覆盖或 all-frames）；页面若保存了原生函数的早期引用或改用自定义弹窗/渲染函数，需要改 hook 实际使用的 sink（`console.log`、`document.write`、`eval`/`Function`、`innerHTML` setter、框架渲染函数）；本手法只解决「定位生成函数」，不构成利用或绕过。

## 触发条件

- 已确认 XSS 实际执行（如弹窗/控制台输出），但 DOM 中无可检索的 payload 特征节点或属性，怀疑由运行时动态生成。
- 浏览器可安装 Tampermonkey/Violentmonkey 等 userscript 管理器（授权测试/研究环境）。
- DevTools 可打开并能访问 Tampermonkey 注入的脚本源码。

## 利用步骤

1. 新建 userscript：`@match` 指向目标站点、`@run-at document-start`、`@grant none`。
2. 包装目标函数：保存原函数引用，替换成先调用原函数（可选额外输出实参）的普通函数。
3. 保存脚本后刷新页面；打开 DevTools → Sources → 左侧 Tampermonkey 分组 → 找到注入脚本，在包装函数体内下断点。
4. 重新触发 XSS 输入（刷新或重放请求）；断点命中后查看 Call Stack，逐帧向上找到业务函数；用 Scope/实参确认本次调用携带的就是目标 payload。
5. 结合该函数的入参来源（URL/hash/localStorage/postMessage 等）回溯可控输入，完成根因定位与修复建议。

## PoC

```javascript
// ==UserScript==
// @name         hook-alert-locate-xss-sink
// @match        https://target.example/*
// @run-at       document-start
// @grant        none
// ==/UserScript==
(function () {
  'use strict';
  const realAlert = window.alert;
  window.alert = function (msg) {
    debugger;                 // 命中后看 Call Stack，向上回溯生成函数
    return realAlert.apply(this, arguments);
  };
})();
```

说明：`alert` 只是演示 sink，可替换为 `console.log`、`document.write`、`eval`、`Function`、`innerHTML` setter 或自定义渲染函数；`debugger` 也可用 DevTools 行断点代替。该脚本仅用于授权环境定位 XSS 生成点。

## 变体与关联

- **属性/setter 型 sink**：hook `Element.prototype.innerHTML` 的 setter、`document.write`、jQuery `html()`、框架的渲染函数，可覆盖非 alert 型的动态注入。
- **多上下文**：iframe 内 payload 需让 `@match` 覆盖 iframe 域名或使用 all-frames 注入；worker/eval 封闭上下文需单独注入。
- **与前端加密 hook 的同构关系**：[[code-analysis-reverse-obfuscation-vjstools-plaintext-hook-encryption-locate]] 用 hook 常用函数 + 断点 + 调用栈在混淆代码中定位加密/明文点；本卡把同一思路用于 XSS 动态生成点的回溯定位。
- **前端调试关联**：[[code-analysis-dynamic-debugging-cdp-callframe-scope-local-variables]]（CDP 读取 callFrame 局部变量）。

## 检测与防御

- 服务端无可检测痕迹：userscript 在客户端扩展上下文注入，不改变服务端日志；该手法仅用于定位，不能作为攻击面。
- 对被测应用的防御：修复 XSS 根因（上下文输出编码、CSP、Trusted Types、避免 `eval`/`innerHTML` 拼接不可信输入），生成函数即使被定位也无法利用；CSP 不阻止用户脚本管理器注入，但可阻止页面内联脚本与多数 DOM XSS 执行路径。
- 研究侧注意：仅在使用者自有或获授权的环境使用；hook 输出可能包含敏感数据，避免外传。
