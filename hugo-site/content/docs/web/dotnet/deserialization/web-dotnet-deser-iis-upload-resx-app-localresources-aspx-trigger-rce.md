---
id: web-dotnet-deser-iis-upload-resx-app-localresources-aspx-trigger-rce
title: ASP.NET 上传 .resx/.resources 到 App_LocalResources：上传目录未禁用 ASP.NET 处理程序时，请求任意不存在的 .aspx 触发资源文件反序列化 RCE
type: scenario
domain: web
path: web/dotnet/deserialization
technique: iis-upload-resx-app-localresources-aspx-trigger-rce
tags:
- dotnet
- aspnet
- iis
- file-upload
- resx
- deserialization
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T10:51:42+08:00'
  notes: 已对照原文全文核对：上传 .resx/.resources 到上传目录任意子目录、上传目录可网络访问且未禁用 *.aspx/*.ashx/*.asmx/*_appservice.axd、App_GlobalResources 只能在应用根目录而 App_LocalResources 可在上传目录、请求不存在 .aspx 触发、resgen 编译 .resx 时 payload 亦执行、App_LocalResources::$Index_allocation / $i30:$Index_allocation 建目录、目录树示例均与原文一致；修正 resgen 编译触发措辞（编译过程中执行）。原文未给受影响版本区间，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无 CTF 名/URL/来源/文章 ID；未在本机复现 PoC。
url: /docs/web/dotnet/deserialization/web-dotnet-deser-iis-upload-resx-app-localresources-aspx-trigger-rce/
draft: false
kb_aliases:
- App_LocalResources 上传
- resx 上传 getshell
- App_GlobalResources 上传
- IIS resx upload RCE
- 上传目录 ASP.NET 处理程序
- App_LocalResources Index_allocation
---

## 一句话结论

在存在「可上传 `.resx`/`.resources` 且能上传到上传目录下任意子目录」的文件上传点时，若上传目录可通过网络访问且没有禁用 ASP.NET 处理程序（`*.aspx`、`*.ashx`、`*.asmx`、`*_appservice.axd`），攻击者把含反序列化 payload 的恶意资源文件上传到上传目录下的 `App_LocalResources`（应用根目录下则是 `App_GlobalResources`），再请求该目录下任意一个 `.aspx` 页面（文件本身不需要存在）——ASP.NET 为处理该页面会加载/编译同名本地化资源，触发资源文件反序列化，从而在服务器上执行任意代码。

## 原理

- **ASP.NET 本地化资源目录**：`App_GlobalResources` 只能放在应用根目录，`App_LocalResources` 可位于任意页面所在目录（子目录亦可）。ASP.NET 处理页面时会按约定读取 `App_LocalResources/<页面名>.resx`（或其编译产物 `.resources`）并解析其中的资源对象。
- **资源文件即 payload 载体**：`.resx`（XML）与 `.resources`（编译后）中的 data 标签可通过 `mimetype`（BinaryFormatter/SoapFormatter）或 `type`（TypeConverter）触发对象反序列化（见关联卡）。因此只要 ASP.NET 走到资源加载这一步，payload 就会执行。
- **为什么请求一个不存在的 .aspx 也能触发**：ASP.NET 的编译/资源查找发生在处理该 URL 对应的页面资源时，资源目录同名 `.resx` 被读取/编译不依赖页面文件存在——原文明确指出 `foobar.aspx` 文件不需要存在于服务器上。
- **为什么上传点需要满足三个条件**：能上传 `.resx` 或 `.resources` 扩展名；能上传到上传目录下的任意子目录（从而把文件放进 `App_LocalResources`）；上传目录可被 Web 访问且未禁用上述 ASP.NET 处理程序。原文还提示可直接上传 `resgen.exe` 编译好的 `.resources`（注意 resgen 编译 `.resx` 时漏洞利用代码也会在编译过程中执行）。
- **目录不存在时的技巧**：若服务器上还没有 `App_LocalResources` 目录，原文提到可用 `App_LocalResources::$Index_allocation` 或 `App_LocalResources:$i30:$Index_allocation`（OWASP 记录的 NTFS/IIS 技巧）尝试创建该目录。

## 触发条件

- 上传功能接受 `.resx` 或 `.resources` 扩展名，并允许上传到上传目录下的任意子目录。
- 上传目录对外可访问，且未禁用 ASP.NET 处理程序（`*.aspx`、`*.ashx`、`*.asmx`、`*_appservice.axd`）。
- 目标为 .NET Framework 的 ASP.NET 应用（资源读取/编译会走 System.Resources 反序列化路径）。
- 攻击者能构造含反序列化 payload 的资源文件（ysoserial.net BinaryFormatter 等，见关联卡）。

## 利用步骤

1. 确认上传点：扩展名允许 `.resx`/`.resources`，路径可控制到任意子目录；确认上传目录可通过 Web 访问且 ASP.NET 处理程序未被禁用。
2. 构造恶意 `.resx`（data 标签 `mimetype="application/x-microsoft.net.object.binary.base64"`，value 为 ysoserial.net 生成的 BinaryFormatter payload base64），或用 `resgen.exe` 编译为 `.resources`。
3. 上传到 `<上传目录>/App_LocalResources/test.resx`（或在应用根目录写 `App_GlobalResources`）。
4. 请求 `<上传目录>/foobar.aspx`（页面文件不必真实存在）。
5. ASP.NET 加载 `App_LocalResources` 资源 → 反序列化 payload 执行 → 命令执行（如 PowerShell 反弹）。

## PoC

上传后的目录结构（原文示例）：

```text
|_ wwwroot
     |_ MyApp
         |_ Userfiles
              |_ App_LocalResources
                     |_ test.resx
```

触发：

```text
GET /MyApp/Userfiles/foobar.aspx HTTP/1.1
Host: target
```

`foobar.aspx` 无需实际存在；`test.resx` 内含 BinaryFormatter 反序列化 data 标签（payload 生成见 [[web-dotnet-deser-resx-resource-mimetype-binaryformatter-typeconverter-rce]]）。`test.resx` 也可用其编译产物 `test.resources` 替代。

## 变体与关联

- 恶意资源文件本体与 payload 构造：[[web-dotnet-deser-resx-resource-mimetype-binaryformatter-typeconverter-rce]]（mimetype/type 反序列化）、[[web-dotnet-deser-resx-resxfileref-unc-smb-hash-file-enum-remote-resource]]（ResXFileRef 引远程资源）。
- 同族 SharePoint/WebPart 触发点：[[web-dotnet-deser-sharepoint-webpart-typeconverter-cve-2020-0932]]。
- 客户端/工具触发面：Visual Studio 等打开恶意 .resx/.resources，以及 resgen/winres（补丁后对 MOTW 文件有拦截/警告）。
- 边界：上传点过滤 `.resx`/`.resources`、限制子目录、上传目录禁用了 ASP.NET 处理程序、或上传目录不可访问时，该链不成立；`App_GlobalResources` 只能位于应用根目录，利用条件更高。

## 检测与防御

- 上传侧：扩展名白名单中排除 `.resx`、`.resources`；上传目录禁用所有 ASP.NET 处理程序（`*.aspx`、`*.ashx`、`*.asmx`、`*_appservice.axd`），上传文件不可执行/不可解析。
- 目录权限：禁止上传点创建任意子目录，尤其 `App_LocalResources`/`App_GlobalResources`。
- 检测：上传目录出现 `.resx`/`.resources` 文件；访问上传目录下不存在的 `.aspx` 返回非 404/出现编译错误；w3wp 进程发起可疑外连。
- 加固：应用层不从未受控资源目录加载资源；对 `System.Resources` 的反序列化能力做限制（只读字符串）。
