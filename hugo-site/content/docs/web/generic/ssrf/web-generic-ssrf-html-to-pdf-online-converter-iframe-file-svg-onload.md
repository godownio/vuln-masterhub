---
id: web-generic-ssrf-html-to-pdf-online-converter-iframe-file-svg-onload
title: 在线 HTML 转 PDF 转换器服务端渲染攻击者 HTML：svg onload 的 document.write(document.location) 泄露后端临时文件路径，iframe file:// 尝试读本地文件
type: scenario
domain: web
path: web/generic/ssrf
technique: html-to-pdf-online-converter-iframe-file-svg-onload
tags:
- ssrf
- html-to-pdf
- converter
- iframe
- file-read
- svg-onload
- document-location
- info-leak
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1367
  verified_at: '2026-12-18T15:58:09+08:00'
  notes: 已对照原文核对：转换站点与 Ssrf.html 两条 payload 与原文一致；图 06 中 PDF 顶部显示 file:///home/CloudConvert/tmp/in_work/<hash>.html 路径、iframe file:// 内容未在 PDF 呈现，卡片对已验证/未验证点的描述准确，confidence low 合理。
url: /docs/web/generic/ssrf/web-generic-ssrf-html-to-pdf-online-converter-iframe-file-svg-onload/
draft: false
kb_aliases:
- HTML转PDF SSRF
- HTML to PDF 转换器 SSRF
- 在线转换器 iframe file 协议
- pdfcrowd SSRF
- convertio SSRF
- svg onload document.location
- HTML 转 PDF 本地文件读取
---

## 一句话结论

在线 HTML 转 PDF 服务会在服务器端渲染攻击者提交的 HTML：用 `"><svg/onload=document.write(document.location)>` 可让后端渲染器把自身临时 HTML 的 `file://` 路径写进 PDF，泄露服务器路径与系统（该服务截图结果为 Linux 的 `/home/CloudConvert/tmp/in_work/<hash>.html`）；用 `"><iframe src="file:///etc/passwd"></iframe>` 试图把本地文件渲染进 PDF，但该公开服务上 iframe 内容未在 PDF 中呈现，本地文件读取部分未验证成立。

## 原理

- HTML→PDF 转换器通常用无头浏览器或专用渲染引擎在服务端加载待转换页面；页面中的脚本、iframe、SVG 会按渲染引擎的能力被执行/加载。
- `"><svg/onload=document.write(document.location)>`：开头的 `">` 用于闭合转换模板/HTML 上下文中的前一个属性（当输入被拼进某个 value/属性时打破引号），随后注入的 `<svg onload>` 在渲染时执行 JS，把 `document.location`（此例是 `file:///home/CloudConvert/tmp/in_work/<hash>.html` 这样的临时文件 URL）写入文档，于是路径与后端技术栈出现在生成的 PDF 里。该披露可帮助判断渲染器类型、工作目录与临时文件命名，为本地文件读取或路径猜解提供依据。
- `"><iframe src="file:///etc/passwd"></iframe>`：若渲染器允许页面以 `file://` 上下文加载本地文件（如无头浏览器从本地临时 HTML 打开且未禁用 local file access），iframe 会把本地文件内容渲染进 PDF——即「HTML 转 PDF 本地文件读取」。公开服务上这一步未成功（PDF 除路径行外为空白），说明服务端可能做了沙箱/协议限制或 iframe 未加载。
- SSRF 面：同类渲染器解析 `<img src>`、`<link href>`、iframe 的 http(s) URL 及 CSS url() 时由服务端发起请求，可打内网/云元数据。

## 触发条件

- 目标提供「上传 HTML / 粘贴 HTML → 生成 PDF」的服务（在线转换站点或自研导出功能），渲染在服务端执行且 PDF 返回给攻击者。
- 路径泄露：渲染器执行内联事件 JS。
- 读文件：渲染器允许 iframe 加载 file:// 且进程可读目标文件（本文未验证）。
- SSRF：渲染器对外部 http(s) 资源做服务端抓取且未过滤内网地址。

## 利用步骤

1. 向转换器提交含 SVG onload payload 的 HTML，下载生成的 PDF，查看是否出现 `document.location`（确认 JS 在服务端渲染器执行，并得到后端路径/OS）。
2. 再提交 iframe file:// payload，检查 PDF 是否包含目标文件内容；也可换 `<iframe src="file:///etc/hostname">`、`<embed>`、`<img src="file:///...">` 等载体。
3. 若可读文件，目标改为配置文件、源码、凭据；若只可请求 http，则用 iframe/img 打内网或云元数据（SSRF）。
4. 用路径泄露得到的工作目录猜其他文件位置（临时目录、应用源码路径）。

## PoC

Ssrf.html（原始测试载入内容，逐行尝试）：

```html
"><iframe src="file:///etc/passwd"></iframe>
"><svg/onload=document.write(document.location)>
```

## 变体与关联

- 关联：[[web-generic-ssrf-weasyprint-attachment-file-read]]（WeasyPrint `<link rel=attachment href=file://>` 嵌入 PDF）、[[web-generic-ssrf-docx-converter-image-local-file-read]]、[[web-generic-xss-wkhtmltopdf-local-file-read-shadow-login]]、[[web-generic-xss-pdf-renderer-option-injection-enable-local-file-access]] —— 同属「文档转换器本地文件读取」家族，sink/载荷不同。
- 变体：`<iframe src="http://169.254.169.254/latest/meta-data/">`、`<img src=...>` 走 SSRF；`<link rel=attachment>` 走附件嵌入（WeasyPrint）。
- 边界：渲染器禁用 JS/沙箱化/禁 local file access 时只留 SSRF 面；公开服务未必回传含渲染结果的 PDF。

## 检测与防御

- 不渲染不可信 HTML；若必须转换，用沙箱容器 + 禁用 JS + 禁用本地文件协议（自定义 URL fetcher 白名单只允许 https 且非内网）。
- 转换进程最小权限、不挂载敏感文件。
- 检测：HTML 输入中出现 `file://`、`<iframe>`、`<svg/onload`、`document.location`；渲染进程异常读取 `/etc/passwd` 等路径；出站请求指向内网/元数据。
