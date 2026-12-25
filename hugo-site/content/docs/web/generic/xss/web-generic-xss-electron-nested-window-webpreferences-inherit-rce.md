---
id: web-generic-xss-electron-nested-window-webpreferences-inherit-rce
title: Electron 嵌套窗口 webPreferences 不继承（nativeWindowOpen）：二级子窗口回落默认配置获 Node 能力 RCE（CVE-2018-15685）
type: scenario
domain: web
path: web/generic/xss
technique: electron-nested-window-webpreferences-inherit-rce
tags:
- web
- electron
- xss
- nodeintegration
- context-isolation
- nativewindowopen
- cve-2018-15685
- rce
- desktop
cve:
- CVE-2018-15685
severity: critical
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: Electron 3.0.0-beta.6 / 2.0.7 / 1.8.7 / 1.7.15（原文标记）
verification:
  verified_by: verifier-V1439
  verified_at: '2026-12-20T20:19:43+08:00'
  notes: 已对照原文核对：受影响版本 3.0.0-beta.6/2.0.7/1.8.7/1.7.15、webPreferences（nodeIntegration:false/contextIsolation:true/nativeWindowOpen:true/allowRunningInsecureContent:false）、PoC open('about:blank').open('data:text/html,...process.cwd()...')、iframe 内运行/可创建 iframe/nativeWindowOpen 或 sandbox 三类触发情形、根因为不安全默认值、安全建议与 new-window preventDefault 均与原文一致；原文中的公司/研究者/产品名已略去，仅保留 CVE-2018-15685 与技术标识；affected_versions 仅按原文明确列举的四个版本设置
url: /docs/web/generic/xss/web-generic-xss-electron-nested-window-webpreferences-inherit-rce/
draft: false
kb_aliases:
- CVE-2018-15685
- Electron WebPreferences RCE
- 嵌套子窗口 webPreferences 继承缺陷
- nativeWindowOpen 嵌套窗口 RCE
- Electron 嵌套窗口 Node 注入
- contextIsolation 不继承
---

## 一句话结论

Electron 的 webPreferences 不能正确继承到嵌套窗口：父窗口虽然设置了 `nodeIntegration: false` 与 `contextIsolation: true`，但只要窗口以 `nativeWindowOpen: true`（或 `sandbox: true`）创建，或攻击者代码运行在 iframe 内/可创建 iframe，其 `window.open()` 出的二级子窗口就会退回不安全的默认配置（nodeIntegration 默认开启），嵌套窗口里的脚本因此获得 Node 能力（`process`/`require`），可在客户端执行任意代码（CVE-2018-15685）。

## 原理

- **默认值不安全**：受影响版本 Electron 的默认配置为 nodeIntegration 开启、contextIsolation 关闭。应用通常显式设置安全项，如 `win.webPreferences = { allowRunningInsecureContent: false, contextIsolation: true, nodeIntegration: false, nativeWindowOpen: true }`。
- **漏洞点**：窗口属性无法通过嵌套窗口和 iframe 正确继承。用 `nativeWindowOpen: true`（或 `sandbox: true`）打开的窗口再 `open()` 二级子窗口时，子窗口不继承父窗口的 webPreferences，而是回落到不安全默认值（nodeIntegration 默认 true）。
- **后果**：即使应用遵循 Electron 安全指南（nodeIntegration:false、contextIsolation:true），只要攻击者先获得在应用窗口内执行网页代码的机会（例如应用内链接从合法站点重定向到攻击者内容、但仍在 Electron 应用窗口内；或任意 XSS/可嵌入 iframe），再打开嵌套窗口即可拿到 Node 绑定。
- **原文 PoC**：`open('about:blank').open('data:text/html,<script>document.write(process.cwd())</script>')` —— 第一层 `open` 开 about:blank，第二层 `open` 开的 data: 页面是嵌套窗口，其脚本里 `process.cwd()` 可用，证明拿到 Node 能力。
- **根本原因**：不安全的默认设置——属性未继承时回落到默认的 nodeIntegration:true、非隔离上下文；作者指出若默认值本身安全就不会出现此问题。

## 触发条件

- 受影响 Electron 版本（原文标记 3.0.0-beta.6、2.0.7、1.8.7、1.7.15）。
- 应用窗口使用 `nativeWindowOpen: true` 或 `sandbox: true` 打开窗口；或攻击者代码运行在 iframe 内 / 可创建 iframe。
- 攻击者能让应用窗口加载或执行自己的 HTML/JS（应用内重定向到攻击者页面、XSS、iframe 嵌入等），且应用未拦截新建窗口。

## 利用步骤

1. 确认目标 Electron 应用与版本；关注窗口是否以 nativeWindowOpen:true / sandbox:true 打开。
2. 在应用内取得可执行攻击者 JS 的立足点：如站内链接重定向到攻击者控制页面（仍在 Electron 窗口内），或任意 XSS / 可创建 iframe。
3. 执行嵌套打开：`open('about:blank').open('data:text/html,<script>document.write(process.cwd())</script>')`。
4. 二级嵌套窗口获得 Node 能力（process/require），可进一步执行系统命令（如 `require('child_process').exec(...)`）、读写本地文件。

## PoC

```js
open('about:blank').open('data:text/html,<script>document.write(process.cwd())</script>')
```

原文 PoC：第一层窗口打开 about:blank，第二层嵌套窗口打开 data:text/html 脚本页，页面内执行 `process.cwd()` 说明已获得 Node 能力（`process` 存在）。进一步用 `require('child_process').exec(...)` 执行命令是 Node 能力下的自然扩展，原文未给出。

## 变体与关联

- 关联：[[web-generic-xss-electron-nodeintegration-renderer-rce]]（nodeIntegration:true 渲染进程 XSS 直接 RCE）、[[web-generic-xss-electron-contextisolation-webpack-require-escape]]（contextIsolation:false 时借原型钩子窃取 webpack require）、[[web-generic-xss-electron-preload-exposed-require-file-system-abuse]]（preload 暴露 require）、[[pentest-initial-access-electron-protocol-handler-uri-quote-escape-switch-inject]]（Electron 协议 URI 注入 Chromium 开关的客户端 RCE）、[[web-generic-open-redirect-electron-shell-no-addressbar-302-inapp-phishing]]（Electron 壳内 302 重定向）。
- 变体：原文给出三类触发情形——代码在 iframe 内运行 / 可以创建 iframe / 使用 nativeWindowOpen:true 或 sandbox:true 打开窗口。
- 边界：升级修复版本；阻止新建窗口；不渲染用户可控 HTML/JS；单独设置 nodeIntegration:false + contextIsolation:true 在未修复版本上不够。

## 检测与防御

- 升级 Electron 到修复版本（原文标记 3.0.0-beta.6、2.0.7、1.8.7、1.7.15）。
- 遵循 Electron 安全指南：contextIsolation: true、nodeIntegration: false；尽可能不在窗口中使用用户可控 HTML/JS（或 XSS）；处理新建窗口方式，不需要则阻止：`mainWindow.webContents.on('new-window', e => e.preventDefault())`。
- 检测：渲染进程/子窗口出现 require/child_process/fs 调用；嵌套 window.open 链；应用内跳转到外部域后创建新窗口。
- 审计：梳理应用所有 `new BrowserWindow` 的 webPreferences 与 `nativeWindowOpen`/`sandbox` 使用，评估未修复版本上的继承回退风险。
