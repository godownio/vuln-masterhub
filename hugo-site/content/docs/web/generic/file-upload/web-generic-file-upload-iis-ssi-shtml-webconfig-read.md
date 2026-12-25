---
id: web-generic-file-upload-iis-ssi-shtml-webconfig-read
title: IIS SSI 扩展名上传绕过：黑名单漏掉 .shtml/.shtm/.stm，上传 <!--#include file="/web.config" --> 由 ServerSideIncludeModule 把 web.config（machineKey）include 进响应
type: scenario
domain: web
path: web/generic/file-upload
technique: iis-ssi-shtml-upload-webconfig-include-read
tags:
- file-upload
- iis
- ssi
- shtml
- server-side-include
- blacklist-bypass
- webconfig
- machinekey
- aspnet
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:49:09+08:00'
  notes: '已对照原文全文与7张截图核对：原文上传源码（Path.GetExtension 小写 + blacklists.Any(extension.Contains)、黑名单 15 项含 .aspx/.config/.ashx/.asmx/.asp 等不含 .shtml/.shtm/.stm、保存为 Guid+extension 到 /files/<REMOTE_ADDR>/ 并回显链接）与卡片一致；图03 Handler Mappings 确有 SSINC-shtm *.shtm、SSINC-shtml *.shtml、SSINC-stm *.stm（Enabled，ServerSideIncludeModule），卡片已按截图把原稿「Path 为 *」修正为 Request Path 分别为 *.shtm/*.shtml/*.stm；test.shtml 的 <!--#include file="/web.config" --> 与读出的 machineKey（decryption=DES validation=MD5、customErrors Off）与原文一致；#exec cmd 提示 The CMD option is not enabled for #EXEC calls 与原文一致；原文未给受影响版本，未设 affected_versions'
url: /docs/web/generic/file-upload/web-generic-file-upload-iis-ssi-shtml-webconfig-read/
draft: false
kb_aliases:
- IIS SSI 上传
- shtml 读取 web.config
- SSINC-shtml
- ServerSideIncludeModule
- include file web.config
- .shtml 传参读配置
- .stm 上传
---

## 一句话结论

ASP.NET 上传接口只用扩展名黑名单（`.aspx/.config/.ashx/.asmx/.asp` 等）拦 webshell，却漏了 IIS 默认映射给 `ServerSideIncludeModule` 的 `.shtml`、`.shtm`、`.stm`：上传内容为 `<!--#include file="/web.config" -->` 的 `.shtml`，访问上传后返回的链接时 SSI 在服务端把 IIS 禁止直接下载的 web.config include 进响应，读出 `<machineKey validationKey decryptionKey>` 等配置（`#exec cmd` 默认被禁，改走 include 读文件）。

## 原理

- **上传校验只看扩展名黑名单**：示例代码 `extension = Path.GetExtension(filename).ToLower(); blacklists.Any(extension.Contains)`，黑名单 `{".aspx",".config",".ashx",".asmx",".aspq",".axd",".cshtm",".cshtml",".rem",".soap",".vbhtm",".vbhtml",".asa",".asp",".cer"}`；`.shtml`/`.shtm`/`.stm` 不在其中。文件落到 `/files/<REMOTE_ADDR>/<Guid+extension>`，页面给出可访问链接。
- **IIS 的 SSI 处理器映射**：IIS 默认（启用 Server Side Includes 功能时）在 Handler Mappings 中存在 `SSINC-shtm → *.shtm`、`SSINC-shtml → *.shtml`、`SSINC-stm → *.stm`（Request Path 分别为 `*.shtm`/`*.shtml`/`*.stm`），处理程序为 `ServerSideIncludeModule`（截图 03）。上传这些扩展名后访问，IIS 由 SSI 引擎解析文件。
- **SSI include 是服务端文件读取**：`<!--#include file="/web.config" -->` 把 web.config 的内容嵌入响应（被 IIS requestFiltering 禁止直接 HTTP 读取的 web.config 也能经 SSI 读出）。于是泄露 `<machineKey validationKey="…" decryptionKey="…" decryption="DES" validation="MD5" />`（以及 customErrors 等）。
- **#EXEC 默认不可用**：尝试 `<!--#exec cmd="…" -->` 会返回 `The CMD option is not enabled for #EXEC calls`，所以 SSI 在这里的利用是「读文件拿 machineKey」而不是直接命令执行。
- **为什么有效**：黑名单只针对"可直接执行的脚本扩展"，忽略了 IIS 其它内置处理器（SSI）；上传目录在 Web 可访问路径且文件名带 GUID 但链接直接回显给上传者。
- **后续**：泄漏的 machineKey 是 ASP.NET ViewState 的完整性/加密秘密，可用于伪造 ViewState 反序列化 RCE（见关联卡）。

## 触发条件

- IIS + ASP.NET 站点存在仅按扩展名黑名单的上传功能，黑名单漏掉 `.shtml/.shtm/.stm`（可能还漏 `.ashx/.asmx/.cshtml` 等其它 IIS 处理器）。
- IIS 已启用 Server Side Includes（默认安装的 IIS 常有 `SSINC-*` 映射）。
- 上传目录在 Web 可访问路径，响应中回显文件链接。
- 目标 IIS 的 SSI `#EXEC` 未开启（默认），只能 include 读文件；SSI include 可读站点内路径（如 `/web.config`、`../web.config`）。

## 利用步骤

1. 读上传源码：确认扩展名黑名单内容与保存路径（`/files/<REMOTE_ADDR>/<Guid>+扩展名`）。
2. 对照 IIS Handler Mappings：`SSINC-shtm/shtml/stm` → ServerSideIncludeModule，均不在黑名单。
3. 制作 `test.shtml`：`<!--#include file="/web.config" -->`，上传并访问回显的链接 `/files/<ip>/<guid>.shtml`。
4. 响应中出现 web.config 的 XML 内容，读出 `machineKey`（validationKey/decryptionKey/validation/decryption）。
5. 试 `#exec cmd` 若返回 `The CMD option is not enabled for #EXEC calls` 即确认 #EXEC 禁用；把 machineKey 用于伪造 ViewState（见关联卡）。

## PoC

```html
<!-- test.shtml -->
<!--#include file="/web.config" -->
```

```text
GET /files/<ip>/<guid>.shtml
→ <?xml version="1.0" encoding="UTF-8"?>
<configuration>
<system.web>
<customErrors mode="Off"/>
    <machineKey validationKey="…" decryptionKey="…" decryption="DES" validation="MD5" />
</system.web>
</configuration>
```

```html
<!-- 探测 #EXEC（一般默认禁用） -->
<!--#exec cmd="whoami" -->
→ The CMD option is not enabled for #EXEC calls
```

## 变体与关联

- **Apache SSI 对照**：`web-generic-file-upload-shtml-apache-ssi-exec`（Apache `+Includes` 配置下 `.shtml` 用 `#exec cmd` 直接命令执行）；本卡是 IIS `ServerSideIncludeModule` 的 `#include` 文件读取（#exec 默认禁）。
- **SSI 注入**：`web-php-rce-ssi-injection-user-input-exec`。
- **.NET 上传黑名单漏 IIS 处理器**：`web-generic-file-upload-dotnet-blacklist-only-asp-aspx`（.ashx/.cshtml/.asmx 等）、`web-dotnet-cshtml-razor-webshell-include-module`（.cshtml Razor webshell）。
- **泄露 machineKey 下游**：`web-dotnet-deser-viewstate-machinekey-textformattingrunproperties`、`web-dotnet-deser-viewstate-machinekey-selfserialize-typeconfusedelegate`、`pentest-exchange-cve-2020-0688-static-machinekey-viewstate-rce`。
- **变体**：`.shtm`/`.stm` 同样映射；`<!--#include virtual="/web.config" -->`；include 相对路径读同目录/上级文件（受 SSI 路径限制）。

## 检测与防御

- **防御**：上传改用扩展名白名单（只允许明确安全的扩展名与内容校验），不要把用户文件放 Web 可访问目录或移除该目录的 IIS 处理器映射；IIS 移除 `SSINC-shtm/shtml/stm` 映射（禁用 SSI）；`web.config` 中 machineKey 用 `configProtectedData` 保护/自动生成，疑似泄露立即轮换 validationKey/decryptionKey。
- **检测**：上传文件名/链接出现 `.shtml/.shtm/.stm`；访问上传文件后响应中出现 `<configuration>`、`machineKey` 等 XML 内容；IIS 日志中 `/files/` 下对 SSI 扩展的访问。
- **响应**：轮换 machineKey，排查随后的 ViewState 反序列化告警与 w3wp 子进程。
