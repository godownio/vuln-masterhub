---
id: web-generic-file-upload-ueditor-13x-net-fileup-nodot-filenameformat-aspx
title: UEditor 1.3.x .NET fileUp.ashx 非常规 getshell：无点文件名骗过 getFileExt 白名单 + fileNameFormat 决定最终文件名写入 aspx
type: scenario
domain: web
path: web/generic/file-upload
technique: ueditor-13x-net-nodot-suffix-filenameformat-aspx
tags:
- web
- file-upload
- ueditor
- dotnet
- aspx
- webshell
- whitelist-bypass
- filename-injection
- iis
cve: []
severity: high
confidence: high
status: verified
affected_versions: UEditor .NET 1.3.x（原文分析 1.3.6，仅 aspx 环境可复现）
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1245
  verified_at: '2026-12-14T11:53:58+08:00'
  notes: 已对照原文全文与5张图核对：1.3.x 离散文件结构 ueditor3/net/fileUp.ashx 与 Uploader.cs（图01）、fileUp.ashx ProcessRequest 白名单数组（图02）、getFileExt 以点分割取末段前置点（图03）、checkType 用 getFileExt 结果做 Array.IndexOf（图04）、Format 中 Path.GetExtension 对无点文件名为空且 fileNameFormat 原样拼接（图05）均一致。原文明确『该利用方法也只能在 v1.3.x 的 aspx 环境下复现』并分析 1.3.6 源码，卡片 affected_versions 已按原文设置（UEditor .NET 1.3.x，原文分析 1.3.6），无需调整。dedup 首候选为卡自身，1.4.3 controller.ashx ContentType 卡及其他 UEditor 卡为不同版本/入口/成因，related 非同链；dup-scan 无本卡 pair。无 sources/source_url。未实网复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-ueditor-13x-net-fileup-nodot-filenameformat-aspx/
draft: false
kb_aliases:
- UEditor 1.3.x getshell
- fileUp.ashx 上传
- UEditor 无点文件名绕过
- fileNameFormat 任意文件名
- getFileExt 白名单绕过
- ueditor3 aspx webshell
---

## 一句话结论

UEditor 1.3.x .NET 版的上传入口是离散文件 `/ueditor3/net/fileUp.ashx`（不是 1.4.x 的 controller.ashx），其 `Uploader` 存在两处可组合的缺陷：`getFileExt()` 用 `.` 分割文件名取最后一段并前置 `.`，无点文件名（如 `pdf`）会被当成 `.pdf` 通过白名单；最终文件名模板 `fileNameFormat` 由前端传入，纯字符串可原样拼入文件名，而 `Path.GetExtension` 对无点文件名返回空——把 format 设为 `shell.aspx` 并上传内容为 ASPX 代码的无点文件，即可落盘 aspx webshell。

## 原理

- **版本结构差异**：UEditor 1.4.x 统一由 `controller.ashx` 分发；1.3.x 仍是离散功能文件，上传逻辑在 `/ueditor3/net/fileUp.ashx`，配套 `Uploader.cs`（同目录还有 imageUp.ashx、scrawlUp.ashx 等）。
- **白名单**：`fileUp.ashx::ProcessRequest` 里 `filetype` 数组为 `{ ".rar", ".doc", ".docx", ".zip", ".pdf", ".txt", ".swf", ".mkv", ".avi", ".rm", ".rmvb", ".mpeg", ".mpg", ... }`，`checkType()` 用 `getFileExt()` 的结果做 `Array.IndexOf` 白名单判断。
- **缺陷一（后缀函数逻辑）**：`Uploader.getFileExt()` 为
  `string[] temp = uploadFile.FileName.Split('.'); return "." + temp[temp.Length - 1].ToLower();`
  文件名不含 `.` 时，`Split('.')` 返回单元素数组（整个文件名），函数返回 `"." + 文件名`。例如上传文件名为 `pdf`（无点），返回 `.pdf`，直接命中白名单——而文件内容完全不受限制。
- **缺陷二（文件名由前端模板决定）**：`Uploader.Format(format, filename)` 中 `format` 来自前端参数 `fileNameFormat`（默认 `{filename}{rand:6}`）；先 `string ext = Path.GetExtension(filename);`——对无点文件名 `pdf` 返回空串；`format` 只做 `{filename}`、`{rand:n}`、时间占位符替换，再用正则 `[\\/:*?\"<>|]` 删除非法路径字符，其余字符原样保留；最后 `return format + ext;`。因此把 `fileNameFormat` 设为 `shell.aspx`，最终文件名就是 `shell.aspx`（ext 为空）。
- **组合效果**：无点文件名同时满足「过白名单（被当成 `.pdf`）」和「ext 为空（format 完全决定最终文件名）」。上传文件名为 `pdf`、内容为 ASPX 代码，`fileNameFormat=shell.aspx`，保存到 `upload/` 后由 IIS 按 aspx 解析执行。
- **环境限定**：php、jsp 版本与 1.4.3 使用语言自带的取后缀函数（如 .NET 的 `Path.GetExtension`），作者搭建对应靶场验证均无法复现，该利用只适用于 1.3.x 的 aspx 环境。

## 触发条件

- 目标使用 UEditor .NET 1.3.x（原文分析 1.3.6），`/ueditor3/net/fileUp.ashx` 可访问，上传目录位于 Web 根下且 IIS 允许执行 `.aspx`。
- 请求可控 `fileNameFormat` 参数与上传文件名（前端参数随请求提交，服务端未限制为固定模板）。
- 服务端仅按扩展名白名单校验、未校验文件内容，也未基于服务端解析出的最终文件名重新校验。
- 原文场景：渗透测试中发现编辑器路径，1.4.3 的公开利用方式 404（漏洞文件被删/版本不符），转向 1.3.x 离散文件结构后利用。

## 利用步骤

1. 确认版本与入口：`/ueditor3/net/fileUp.ashx` 存在说明是 1.3.x 离散结构（1.4.x 走 controller.ashx）；原文 1.4.3 的公开 payload 在此返回 404。
2. 构造上传请求：上传文件名设为无点字符串（如 `pdf`），内容为 ASPX webshell；同时提交 `fileNameFormat=shell.aspx`（前端文件名模板参数）。
3. 服务端 `getFileExt()` 返回 `.pdf` 通过白名单；`Format()` 中 `Path.GetExtension("pdf")` 为空，`format` 原样保留为 `shell.aspx`，最终以 `shell.aspx` 落盘。
4. 访问 `upload/` 下的 `shell.aspx` 确认执行，连接 webshell。
5. 原文提到 Burp 的后缀 fuzz 先行发现了该逻辑（无点文件名被当 `.pdf` 放行）。

## PoC

无独立脚本 PoC（原文为实网渗透记录，关键请求在截图中）；请求形态如下（字段名以实际页面为准）：

```http
POST /ueditor3/net/fileUp.ashx HTTP/1.1
Host: target.example
Content-Type: multipart/form-data; boundary=----b

------b
Content-Disposition: form-data; name="upfile"; filename="pdf"
Content-Type: application/octet-stream

<%@ Page Language="C#" %><%/* ASPX webshell 内容 */%>
------b
Content-Disposition: form-data; name="fileNameFormat"

shell.aspx
------b--
```

要点：文件名 `pdf` 不含点（过 `getFileExt` 白名单且 `Path.GetExtension` 为空），`fileNameFormat=shell.aspx` 决定最终文件名。

## 变体与关联

- 与 [[web-generic-file-upload-ueditor-net-controller-contenttype-aspx]] 区别：那是 1.4.3 `controller.ashx` 只校验 ContentType；本卡是 1.3.x `fileUp.ashx` 的后缀函数逻辑 + 文件名模板组合缺陷，版本/入口/成因均不同。
- 与 [[web-generic-file-upload-ueditor-filepathformat-traversal]] 区别：那是 `filePathFormat` 路径模板目录穿越；本卡是 `fileNameFormat` 决定文件名 + 无点后缀绕过白名单。
- 变体：`fileNameFormat` 也可写成 `{filename}.aspx`（最终 `pdf.aspx`）；或把 format 设为其他脚本后缀（`.ashx/.asp/.config`，取决于 IIS 解析配置）；其他语言版本需寻找对应取后缀函数的类似逻辑缺陷。

## 检测与防御

- 检测：`fileUp.ashx` 上传请求中 `fileNameFormat` 含 `.aspx/.ashx/.asp/.config` 等脚本后缀；上传文件名不含 `.`；上传目录出现脚本扩展名新文件；IIS 日志中 `upload/` 下 aspx/ashx 的访问。
- 防御：升级 UEditor 到 1.4.x 或修复版本；上传接口按服务端解析出的最终文件名与内容魔数做双重校验，忽略前端 `fileNameFormat`、文件名由服务端随机生成；上传目录移出 Web 根或禁止脚本执行；对 1.3.x 旧站点直接下线 `fileUp.ashx` 等离散上传入口。
