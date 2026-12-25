---
id: web-generic-xss-mweb-file-scheme-link-autoclick-launch-app-pseudo-rce
title: 桌面 Markdown 渲染器内 JS 自动点击 file:// 链接拉起本机应用：MWeb 中 file:///Applications/Calculator.app 弹计算器的「伪 RCE」
type: scenario
domain: web
path: web/generic/xss
technique: file-scheme-link-autoclick-launch-local-app-pseudo-rce
tags:
- xss
- desktop
- markdown
- file-protocol
- link-click
- macos
- pseudo-rce
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1348
  verified_at: '2026-12-17T06:32:01+08:00'
  notes: 已对照原文全文与图片01/03/05/06/08核对：原文 PoC 为 <a href="file:///Applications/Calculator.app" onclick="closewin();" id="alink"> 加 <script>document.getElementById("alink").click();</script>，GIF 演示弹计算器，作者自称 Joke Remote Code Execution；卡片标题/结论明确标为“伪 RCE”（只能拉起本机已有应用，不能带参执行命令），与原文定位一致；原文称 Windows 上其他 Markdown 编辑器若有同类 js 执行可结合 cmd 化为真 RCE 亦已注明为假设；img05 聊天思路、img06 GIF、img07 桌面 MWeb XSS2RCE.md 与 img08 回连一致。原文无 CVE、未写版本，未设 affected_versions 正确；dedup 候选均 new/related 无同 sink 卡；dup-scan.json 未涉及本卡。domain=web 与 path 首段一致，无 CTF/比赛名、无 sources/source_url。
url: /docs/web/generic/xss/web-generic-xss-mweb-file-scheme-link-autoclick-launch-app-pseudo-rce/
draft: false
kb_aliases:
- MWeb 伪 RCE
- file:// 链接自动点击
- file:///Applications 弹计算器
- file 协议拉起本机应用
- Joke Remote Code Execution
- Markdown 客户端 file 链接启动应用
---

## 一句话结论

在允许脚本的桌面 Markdown/KHTML 渲染器（MWeb for Mac）里，HTML 的 `<a href="file:///Applications/Calculator.app" id="alink">` 再由 `<script>document.getElementById("alink").click();</script>` 自动触发点击，即让系统按 `file://` 协议打开本机 `.app`（原文 GIF 演示弹出计算器），作者称之为「Joke Remote Code Execution」；若同类渲染器在 Windows 上允许脚本调 cmd（或其他命令原语），可升级为真实命令执行。

## 原理

- 渲染引擎把 Markdown 当 HTML 渲染且允许内嵌 `<script>`（MWeb 用 KHTML/WebKit 引擎，详见同文文件窃取卡），`<a>` 链接被脚本 `click()` 时会导航到 `file://` 目标。
- macOS 上 `file:///Applications/Calculator.app` 指向应用程序包（.app 为目录型 bundle）；引擎把该 `file://` URL 的打开操作交给系统，即启动该应用（原文给出 GIF 实测弹计算器）。
- 用 JS 模拟点击把「需要用户点一次」的 file:// 链接变成无交互触发（原文在聊天中写：用大量空白符号填充文字部分、再模拟点击，就可以把被动「自愿 RCE」变成无交互的 RCE）。
- 原文定位为「伪 RCE」：只能拉起本机已有应用，不能直接带参执行任意命令；作者指出该问题若出现在 Windows 平台其他 Markdown 编辑器，可结合 JS 执行 cmd 直接化为 RCE。

## 触发条件

- 受害者在 macOS 的 MWeb 中打开恶意 `.md`（内嵌 HTML 的 `<a href=file://...>` 与 `<script>` 均可执行）。
- 目标应用位于本机（如 `/Applications/Calculator.app`），且引擎/系统对 `file://` 导航会交由系统打开（原文 GIF 实测）。
- 非 macOS，或引擎拦截 file:// 导航/不交给 LaunchServices，则链断。

## 利用步骤

1. 写恶意 `.md`（原文 PoC 核心）：
   ```html
   <a href="file:///Applications/Calculator.app" onclick="closewin();" id="alink">
   <script>document.getElementById("alink").click();</script>
   ```
2. 发给目标，让对方在 MWeb 中打开（同文演示：聊天发送 `MWeb XSS.md`，对方点开即触发）。
3. 脚本 `click()` 链接 → 系统按 file:// 路径启动 Calculator.app（GIF 演示弹计算器）。

> 注：原文 PoC 里的 `<input id="btn" onclick="test()">` 与 `closewin()` 为演示残留，触发核心是 `document.getElementById("alink").click()`。

## PoC

```html
<a href="file:///Applications/Calculator.app" id="alink">x</a>
<script>document.getElementById("alink").click();</script>
```

（原文还带 `onclick="closewin();"` 及 `<input id="btn" onclick="test()">`；未复跑。）

## 变体与关联

- 前置卡：[[web-generic-xss-mweb-khtml-markdown-script-xhr-file-read-exfil]]（同文的 Markdown 渲染 XSS + file:// 本地文件读取链）。
- 同族：[[web-generic-xss-xhr-file-protocol-local-file-read]]（file:// XHR 读本地文件）、[[web-generic-xss-typora-cve-2023-2317-typora-protocol-updater-dom-xss-reqnode-rce]]、[[web-generic-xss-electron-nodeintegration-renderer-rce]]（桌面客户端 XSS→真 RCE 对照）。
- 变体：链接目标换任意 `file:///Applications/*.app` 或本机 HTML/脚本文件；Windows 上若渲染器允许脚本调 cmd，可尝试直接命令执行。

## 检测与防御

- 渲染器：sanitize 内嵌 `<script>`、事件属性与 `javascript:`/`file:` 链接；拦截 file:// 导航。
- 用户：不打开陌生人发来的 `.md`；在沙箱中打开附件。
- 检测：进程审计中出现 Markdown 阅读器拉起 Calculator 等非预期应用/子进程；客户端 file:// 导航日志。
