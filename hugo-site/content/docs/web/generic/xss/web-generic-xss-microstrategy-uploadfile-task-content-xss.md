---
id: web-generic-xss-microstrategy-uploadfile-task-content-xss
title: MicroStrategy Web SDK UploadFileTask 把上传文件内容未编码回显：HTML 表单把文本字段伪装成上传文件跨域提交，响应在目标域执行反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: microstrategy-uploadfile-task-content-reflection-xss
tags:
- xss
- reflected-xss
- microstrategy
- file-upload
- output-encoding
- bug-bounty
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1003
  verified_at: '2026-11-22T02:26:51+08:00'
  notes: 复核通过：PoC已按原文img09改为HTML表单文本字段伪装上传——JS把text输入框value设为payload、name改为文件名，enctype=multipart/form-data，action为.../taskProc?taskId=uploadFile&taskEnv=html&taskContentType=json&fileFieldName=fileToUpload，顶层form.submit()使响应在目标域渲染，与原文一致；title/一句话结论/原理/利用步骤/PoC已同步，无sources/URL/作者/文章ID；说明已注明fileFieldName与字段名按目标实际取值调整（原文img11抓包为part name=fileToUpload、filename=myfile.txt，与img09脚本存在字段名细节差异，卡片以调整说明兜底）；未实际复现
url: /docs/web/generic/xss/web-generic-xss-microstrategy-uploadfile-task-content-xss/
draft: false
kb_aliases:
- MicroStrategy XSS
- UploadFileTask XSS
- m-nexus.thefacebook.com XSS
- 文件上传内容回显 XSS
- WebTasks.jar UploadFileTask
---

## 一句话结论

部署在企业生产环境的 MicroStrategy Web SDK 暴露了预置任务 `uploadFile`（`com.microstrategy.web.tasks.UploadFileTask`）：其 `parseUploadedFile` 分支不校验有效 session、也不把文件落盘，而是把上传文件的**内容原样回显**给客户端且不做输出编码；攻击者用自建 HTML 页面把一个普通文本输入框的值设为脚本 payload，再用 JS 把该字段名改成上传文件名，以 `multipart/form-data` 表单 POST 到该任务；回显内容在目标域（原文为 `m-nexus.thefacebook.com`）窗口渲染执行，形成反射型 XSS。

## 原理

- **任务端点可枚举**：MicroStrategy Web SDK 以「task」形式暴露功能，通过枚举预置任务可发现 `uploadFile` 已注册且未授权可访问。
- **源码行为**：`WebTasks.jar` 中的 `UploadFileTask` 先校验 `fileFieldName` URL 参数与上传文件名匹配，再按扩展名分流——`xlsx/xls` 走 `parseUploadedExcelFile`（其中检查有效 session），其它扩展名走 `parseUploadedFile`（不检查 session）。
- **为什么不是 webshell**：`parseUploadedFile` 不把文件写入服务器，而是把上传内容处理后返回给客户端，因此没有落盘/解析执行面；真正的漏洞点是任务输出时未做 HTML 编码。
- **为什么用文本字段伪装上传**：普通 `<input type=file>` 表单上传只能提交受害者本机的真实文件，攻击者无法控制其内容；利用页面改为一个普通 `<input type=text>`，JS 把它的 `value` 设为脚本 payload、把 `name` 改成与 `fileFieldName` 匹配的文件名，再 `form.submit()`——浏览器按 `enctype=multipart/form-data` 编码提交，服务端按字段名取「文件内容」并回显，内容即完全由攻击者控制。
- **为什么 XSS 在目标域**：请求跨域 POST 到 MicroStrategy 实例，响应由该源的 window/iframe 渲染；未编码的文件内容中的脚本即在该源执行，攻击者可读取该域下可访问数据或冒充用户操作。

## 触发条件

- 目标部署 MicroStrategy Web SDK（或其 Web 任务框架）且 `uploadFile` 任务端点对外可达、未要求认证。
- 任务把上传内容回显到 HTML 响应且无输出编码（无 CSP 阻断内联脚本）。
- 攻击者能诱导受害者访问其托管页面（页面内 JS 自动构造并提交文件）。
- 原文环境：Facebook 生产域 `m-nexus.thefacebook.com` 上的 MicroStrategy Web SDK（原文未给出 SDK 版本）。

## 利用步骤

1. 枚举 MicroStrategy 实例已注册的 task，确认 `uploadFile` 可访问，记录端点与 `fileFieldName` 参数要求。
2. 在攻击者站点放置 HTML+JS：表单 `action` 指向 `.../taskProc?taskId=uploadFile&taskEnv=html&taskContentType=json&fileFieldName=<字段名>`，页面脚本把文本字段的值设为 payload 并把字段名改为匹配的文件名，然后 `form.submit()`。
3. 把响应加载到目标源的 window/iframe（如表单 target 指向新窗口），使回显内容在 MicroStrategy 源下渲染，脚本执行。
4. 将页面链接发给受害者；脚本可在目标域收集信息、读取页面数据或发起同源请求。
5. 用 `alert(document.domain)` 验证归属域，再替换为实际利用脚本。

## PoC

攻击者页面核心逻辑（示意，按原文 HTML+JavaScript 方式）：

```html
<html>
<body>
<form name="XSSForm" enctype="multipart/form-data"
      action="https://target/servlet/taskProc?taskId=uploadFile&taskEnv=html&taskContentType=json&fileFieldName=fileToUpload"
      method="POST">
  <input type="text" name="" value="" id="vulnerable" />
</form>
<script>
  var payload = '\x3cscript\x3ealert(document.domain);\x3c/script\x3e\r\n';
  var filename = 'myfile.txt';
  document.getElementById('vulnerable').value = payload;
  document.getElementById('vulnerable').name = filename;
  document.XSSForm.submit();
</script>
</body>
</html>
```

说明：原文 action 指向 `m-nexus.thefacebook.com`，`fileFieldName` 与字段名按目标实际取值调整；顶层表单提交使回显 HTML 在目标域渲染。

## 变体与关联

- 同一类 SDK 任务中凡「处理上传内容并回显」的接口都可套用（不限于 uploadFile）；关键判断是：是否落盘（webshell 面）还是回显（XSS 面）。
- 与 [[web-generic-xss-wikiscrapper-url-fetch-render-reflected]] 同属该 SDK 任务端点的未编码渲染问题，但一个是上传内容回显、一个是抓取 URL 内容回显，触发与构造方式不同。
- 与常规上传存储型 XSS（如 SVG 上传）区别：本卡内容不落盘，纯响应反射，生命周期仅一次请求。

## 检测与防御

- 修复：任务输出统一做 HTML 实体编码；上传内容按纯文本返回并设置 `Content-Type: text/plain`、`X-Content-Type-Options: nosniff`；敏感任务要求认证与授权。
- 加固：禁用不必要的预置 task；配置 CSP（禁止内联脚本与跨域表单提交）；对回显上传内容的接口做审计。
- 检测：`uploadFile` 等任务端点出现含 HTML 标签的上传内容、响应为 `text/html` 且回显文件内容；异常跨域表单提交。
