---
id: web-generic-file-upload-dotnet-mvc-empty-extension-config-referer-bypass
title: ASP.NET MVC 上传校验随配置为空而失效 + 仅校验 Referer：补 Referer 头上传 asmx 落 Web 目录 GetShell
type: scenario
domain: web
path: web/generic/file-upload
technique: dotnet-mvc-empty-extension-config-referer-header-upload
tags:
- web
- dotnet
- aspnet
- mvc
- file-upload
- webshell
- asmx
- referer
- config
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V996
  verified_at: '2026-11-21T20:10:33+08:00'
  notes: 已读全文并逐张核对14/14图：img02 Wappalyzer 为 ASP.NET 4.0.30319/IIS 8.5，img03 FOFA 48条，img05 御剑命中 bak.rar 200，img06 dnSpy 反编译出大量 Controller，img07-09 IniUserPhotoUpload-MakeThumbnailByImg 有 jpg/jpeg/bmp/gif/png/ico 白名单（此路不通），img10-12 UploadLabOrg-SaveLabOrganizationLogo-ValidateLabOrganizationLogoUpload 的代码与卡一致——扩展名白名单仅在 GetFileTypeLimitedSetting().Trim() 非空时比较，为空则短路放行且仅剩大小限制，原文文字称没有白名单校验，卡的代码解读更准确；img13 无 Referer 返回 出错,，img14 补 Referer 后 JSON 回显 fileId/fileType/filePath 且以 .asmx 结尾。卡内已注明原文未明示最终请求是否携带作者注册的登录态、执行目录可否执行需按实际环境复核，confidence=medium 合理；原文未直接展示最终 webshell 访问，属原文粒度。dedup 除自身外顶层为 dotnet-blacklist-only-asp-aspx、double-file-aspx 等 related（cosine<=0.913），本卡核心为空配置短路+Referer 过滤，非同链；原 dedup 报告 recommendation=new。无 sources/文章URL/作者信息；无版本区间。未验证点：未实际执行上传与访问。
url: /docs/web/generic/file-upload/web-generic-file-upload-dotnet-mvc-empty-extension-config-referer-bypass/
draft: false
kb_aliases:
- GetFileTypeLimitedSetting 为空
- ValidateLabOrganizationLogoUpload
- UploadLabOrg 上传
- Referer 过滤器绕过
- 补 Referer 上传
- asmx webshell 上传
- 配置项空白名单失效
---

## 一句话结论

ASP.NET MVC 上传动作把扩展名白名单放在配置项 `GetFileTypeLimitedSetting()` 里，只有该配置去掉空白后非空才做白名单比较——默认未配置时 `fileTypeLimitedSetting.Trim() == ""` 直接短路，任何扩展名都通过；若上传动作仅由全局 Filter 校验 `Referer` 这类客户端可控头，补上同源 `Referer` 即可上传 `.asmx` 等脚本到 Web 可访问目录并执行，拿到 GetShell。

## 原理

- **校验形同虚设**：`ValidateLabOrganizationLogoUpload` 先判断扩展名是否为空，再读取 `GetFileTypeLimitedSetting()`；代码为 `if (fileTypeLimitedSetting.Trim() != "" && !fileTypeLimitedSetting...Contains(fileExt.ToLower()))` 才拒绝。配置为空时条件短路，扩展名不参与任何白名单/黑名单判断，只剩文件大小限制（`GetFileSizeLimitedSetting()`，为 0 时不限制），因此 `.asmx`/`.aspx`/`.ashx` 均可通过。
- **落盘与命名**：`SaveLabOrganizationLogo` 用 `Guid.NewGuid()` 生成 fileId，用 `FileUtility.GetFileExtByPath(Request.Files[0].FileName)` 从原始文件名取后缀，交给 `IniLabOrganizationLogoUpload` 写入站点可访问目录；响应 JSON 回显 `fileId/fileType/filePath`，攻击者无需猜路径。
- **唯一的“防护”是 Referer 检查**：直接提交上传表单返回“出错,”；作者回溯 MVC Filter 发现其校验 `Referer`，在请求中补上同源 Referer 后上传成功。Referer 是客户端完全可控的请求头，不构成认证/授权，任何能构造 HTTP 请求的人都能通过。
- **为什么能执行**：IIS 默认把 `.asmx`（以及 `.aspx`/`.ashx`）映射给 ASP.NET 处理程序，上传目录位于站点内且未禁止脚本执行时，访问回显路径即触发编译执行。

## 触发条件

- 目标为 ASP.NET MVC/.NET 应用，存在接收 `Request.Files` 的上传动作且脚本可访问。
- 扩展名白名单依赖可空配置项，默认/实际配置为空；或校验逻辑存在类似“配置为空即跳过”的短路。
- 上传动作未做服务端会话/角色鉴权，仅依赖 Referer/Origin 等客户端头做过滤。
- 上传目录在 Web 根内，IIS 未移除 asmx/aspx 脚本映射。

## 利用步骤

1. 从备份包/目录下载的 DLL 用 dnSpy/ILSpy 反编译，搜索 `Controller`、`Request.Files`、`SaveAs`、`GetFileExtByPath`，定位上传动作（本例 `Lab/UploadLabOrg`，写入方法 `SaveLabOrganizationLogo`）。
2. 审计校验函数：确认 `GetFileTypeLimitedSetting()` 为空时跳过扩展名白名单，只余大小判断。
3. 构造 multipart 表单 POST 到 `/Lab/UploadLabOrg`（字段名 `Filedata`），先按原样请求，观察“出错,”类响应。
4. 回溯 Filter 发现 Referer 校验后，在请求中补 `Referer: http://target/`（同源页面地址），再次上传。
5. 响应 JSON 返回 `fileId` 与 `filePath`（本例以 `.asmx` 结尾）；访问该路径确认被 ASP.NET 解析，即可作为 WebShell 使用。

## PoC

```http
POST /Lab/UploadLabOrg HTTP/1.1
Host: target
Referer: http://target/
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="Filedata"; filename="shell.asmx"
Content-Type: application/octet-stream

<%@ WebHandler Language="C#" Class="Handler" %>
...（最小 asmx/aspx 脚本内容）
------boundary--
```

```text
# 成功响应示意（原文图14）
{"fileId":"<guid>","fileType":"OK","filePath":"/.../<guid>.asmx", ...}
```

## 变体与关联

- 变体：同类的“配置为空即跳过”还出现在大小限制、Content-Type 校验、后缀黑名单等设置项；审计时逐个看配置读取后的短路条件。
- 变体：Referer 过滤可替换为 Origin、X-Requested-With、自定义请求头或 Host 判断，均可由客户端伪造；补对应头即可。
- 变体：脚本后缀按服务器映射选择 `.asmx`/`.aspx`/`.ashx`（IIS）或 `.jsp`/`.php`；GUID 命名依赖响应回显路径。
- 关联：[[web-generic-file-upload-extension-zero-check]]（完全无扩展名校验的通用卡）、[[web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path]]（ApiController 未挂鉴权 Filter 的 .NET 上传）、[[pentest-recon-keyword-backup-filename-dictionary-source-leak]]（本例通过 bak.rar 备份获得 DLL）、[[pentest-recon-dotnet-dll-download-decompile-audit]]（.NET DLL 反编译转白盒方法论）。
- 边界：原文最终成功请求是否仍携带登录态未明示（作者注册过账号），是否完全未授权需按实际 Filter 复核；`fileType` 配置在生产环境可能非空，需以实际响应/代码为准，故 confidence=medium。

## 检测与防御

- 检测：上传请求缺少 Referer/携带异常 Referer 后成功；上传响应回显 GUID 路径；Web 目录新增 `.asmx/.aspx/.ashx` 文件；IIS 日志中对新脚本的首次访问。
- 检测：代码审计中 `GetFileTypeLimitedSetting().Trim() != ""`、`if (限制配置 != "")` 这类“空配置跳过校验”的模式。
- 防御：扩展名白名单硬编码或配置缺失时默认拒绝（fail-closed），不能“空即放行”；上传目录禁止脚本执行并移出 Web 根；上传动作加服务端会话/角色与 CSRF token 校验，Referer 只作辅助；对上传文件做魔数/内容检查与重命名。
