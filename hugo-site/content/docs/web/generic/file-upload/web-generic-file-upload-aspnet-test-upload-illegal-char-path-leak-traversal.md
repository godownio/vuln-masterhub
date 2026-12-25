---
id: web-generic-file-upload-aspnet-test-upload-illegal-char-path-leak-traversal
title: ASP.NET 测试上传页：文件名插 Windows 非法字符报错泄露物理路径与 SessionId 命名，再目录穿越出不可执行目录 GetShell
type: scenario
domain: web
path: web/generic/file-upload
technique: aspnet-upload-illegal-char-path-leak-filename-traversal
tags:
- web
- file-upload
- aspnet
- iis
- windows
- path-disclosure
- directory-traversal
- webshell
- sessionid
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V919
  verified_at: '2026-11-17T18:54:39+08:00'
  notes: 已对照原文全文与提取员所读 17/24 图中的关键证据图（本次复读 04、08、13、14、16、17、19、22、22_crop、23、24 等）核对：.as 上传成功（图08）、测试上传页与后缀无过滤（图13/14）、扩展名插 \ 触发『未能找到路径 D:\...\AdminUI\Upload\1a3xisnmccnjmchodbzzcyk15.a\sp 的一部分』（图17，与卡内路径/SessionId 命名一致）、按『原文件名+SessionId+后缀』拼路径、Upload 下访问 403 后文件名 ..\ 穿越、最终 WebShell whoami=nt authority\system（图23）均与卡一致；穿越上传报文原文未给出，卡已明确标注 PoC 穿越部分为按命名规则构造。dedup 相对 aspnet-avatar-extension 卡与 ashx/double-file 上传卡均为 related 非同链，dedup_review 成立；dup-scan 未涉及。组件为 IIS/ASP.NET 通用场景，原文未给版本，无 affected_versions 需求。未验证点：PoC 未复跑；登录响应替换与目录浏览场景已由既有卡覆盖（skipped 理由成立）。
url: /docs/web/generic/file-upload/web-generic-file-upload-aspnet-test-upload-illegal-char-path-leak-traversal/
draft: false
kb_aliases:
- 上传报错泄露物理路径
- Windows 非法字符文件名
- SessionId 文件名规则
- 上传目录 403 穿越
- IIS 测试上传页 getshell
---

## 一句话结论

IIS/ASP.NET 上传点在保存文件时把可控文件名拼进物理路径：在扩展名/文件名中插入 Windows 非法字符（如 `\`）会让保存抛 `DirectoryNotFoundException`，错误页回显 `D:\...\Upload\<原文件名><SessionId>.<后缀>` 形式的完整路径与命名规则；据此可精确定位落盘文件。若 Upload 目录禁止脚本执行（访问返回 403），再在文件名中加入 `..\` 穿越到站点可执行目录，写入 `.aspx` 后访问即可 GetShell（原文命令回显为 `nt authority\system`）。

## 原理

- **路径拼接**：ASP.NET 上传处理通常用 `Path.Combine(uploadDir, 构造名)` + `File.SaveAs/Copy`，构造名来自客户端原始文件名。Windows 文件名不允许 `\ / : * ? " < > |`，把 `\`（或其他非法字符）插入扩展名/文件名后，拼接结果在 Windows 上被解释成不存在的子目录，抛出 `DirectoryNotFoundException`/`ArgumentException`。
- **报错回显路径与命名规则**：IIS/ASP.NET 的详细错误页（`customErrors` 关闭或远程可看）会把异常的完整路径打印出来，例如 `D:\...\ResourcesPlatform.AdminUI\Upload\1a3xisnmccnjmchodbzzcyk15.a\sp`。路径中的 `1a3xi...cyk15` 是请求的 `ASP.NET_SessionId` 值，说明落盘命名规则为「原文件名 + SessionId + . + 后缀」；后半段 `.a\sp` 即被插入非法字符后的扩展名（`asp` → `a\sp`）。
- **为什么能定位文件**：上传成功时接口可能不返回路径；但按命名规则，攻击者知道原文件名、自己的 SessionId、后缀，即可拼出 `Upload/<原文件名><SessionId>.<后缀>` 精确访问。
- **上传目录不可执行**：访问 Upload 下的 `.aspx` 返回 403，说明目录被配置为禁止脚本执行（IIS 请求筛选/处理程序映射限制或目录权限）。此时仅上传成功无法直接执行。
- **目录穿越**：在文件名（拼接的 base 部分）中加入 `..\`，让最终保存路径跳出 Upload 目录、落到站点内允许执行脚本的目录（如站点根/AdminUI 其他子目录），文件仍保留 `.aspx` 后缀，IIS 即按 ASP.NET 编译执行。
- **生效条件**：应用信任客户端文件名、未做扩展名白名单与路径规范化，且应用池账户对目标目录可写。原文最终获得 `nt authority\system` 权限的 WebShell。

## 触发条件

- 目标为 IIS + ASP.NET 站点，存在暴露/可登录的上传页面（原文为测试上传页 `upload.aspx?action=uploadImg`，后缀无过滤）；
- 服务端用客户端文件名拼路径保存，未过滤 `..\` 与非法字符；
- 错误页可回显详细异常（详细路径）；
- Upload 目录禁止脚本执行但站点其他目录可执行且可写；
- 攻击者可访问上传接口（原文先通过弱口令 + 登录响应替换进入教师账户，上传页本身也可未授权直连）。

## 利用步骤

1. 正常上传文件，观察响应是否返回路径；若无可先做后缀 fuzz（aspx/ashx/asmx/asp/php/cshtml）判断过滤。
2. 在文件名/扩展名中插入 Windows 非法字符（如扩展名写成 `a\sp`），触发保存异常，从错误页读取完整物理路径与命名规则（含 SessionId）。
3. 按「原文件名 + SessionId + . + 后缀」拼出 Upload 目录下的访问路径，访问确认文件落地但返回 403（目录不执行脚本）。
4. 在文件名中加入 `..\` 穿越段（结合命名规则把穿越放在 base，保持最终后缀为 `.aspx`），重新上传，使文件落到可执行目录。
5. 按穿越后的路径访问 `.aspx`，验证执行（如 `whoami`）；替换为功能完整的 WebShell 扩权/横向。
6. 清理上传文件。

## PoC

命名规则探测（关键部分，`\` 需真实字节；存储名 = 原文件名 base + SessionId + `.` + 扩展名）：

```http
POST /Test/upload.aspx?action=uploadImg HTTP/1.1
Content-Type: multipart/form-data; boundary=----X
Cookie: ASP.NET_SessionId=a3xisnmccnjmchodbzzcyk15

------X
Content-Disposition: form-data; name="file"; filename="1.a\sp"
Content-Type: application/octet-stream

x
------X--
```

响应错误页回显（示例）：

```text
未能找到路径 "D:\...\ResourcesPlatform.AdminUI\Upload\1a3xisnmccnjmchodbzzcyk15.a\sp" 的一部分。
```

由命名规则得到访问路径 `/<应用前缀>/Upload/1<SessionId>.asp`（`1` 为原文件名 base），访问返回 403。

穿越上传（原文未给出完整报文，以下按命名规则构造；`..\` 放在 base 内，最终后缀保持 `.aspx`）：

```http
------X
Content-Disposition: form-data; name="file"; filename="..\..\shell.aspx"
Content-Type: application/octet-stream

<%@ Page Language="C#" %><% Response.Write(DateTime.Now); %>
------X--
```

上传后访问穿越落盘路径执行；原文最终命令回显 `nt authority\system`。

## 变体与关联

- 非法字符不限于 `\`：`: * ? " < > |` 以及尾点/尾空格都可能触发保存异常或落盘名变化，取决于 .NET/Windows 版本与代码路径。
- 同类“上传报错但文件已落地”见 `web-generic-file-upload-aspnet-avatar-extension-aspx-webshell`（错误页路径不同、结论是访问错误路径仍可执行）；本条进一步把报错当作路径/命名规则泄露手段。
- 通用 filename 目录穿越上传卡（IIS/ASP.NET 场景）：`web-generic-file-upload-eis-bulkinsert-aspx-filename-traversal`、`web-generic-file-upload-ccflow-iis-webconfig-aspx` 等；本卡的新增点是「报错泄露命名规则 → 拼路径 → 403 后再穿越」的完整步骤。
- 登录进入上传点的手法（弱口令 + 登录响应替换）见 `web-generic-auth-cookie-login-response-splice-username-cookie`。

## 检测与防御

- 检测：上传文件名含 `\`、`..\`、Windows 非法字符或尾点/尾空格；IIS 日志出现 `DirectoryNotFoundException`/`ArgumentException` 且路径包含用户文件名；Upload 目录出现脚本文件或对上传目录的 403 访问后紧跟脚本访问。
- 防御：服务端生成随机文件名与白名单后缀，完全不使用客户端文件名；对保存路径做 `Path.GetFullPath` 规范化并校验仍在上传目录内（拒绝 `..`）；关闭详细错误页（`customErrors=On`/`RemoteOnly`）；上传目录设置为禁止脚本执行且不可写；最小权限应用池账户。
