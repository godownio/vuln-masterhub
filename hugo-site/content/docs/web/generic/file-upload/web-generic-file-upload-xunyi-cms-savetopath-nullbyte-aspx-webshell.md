---
id: web-generic-file-upload-xunyi-cms-savetopath-nullbyte-aspx-webshell
title: 讯易 CMS 后台图片上传 SaveToPath 路径可控 + %00 截断：绕过后缀白名单写入 ASPX 冰蝎 Webshell
type: scenario
domain: web
path: web/generic/file-upload
technique: xunyi-cms-upload-savetopath-nullbyte-aspx-webshell
tags:
- file-upload
- whitelist-bypass
- null-byte
- aspx
- webshell
- iis
- dotnet
- cms
- edu-src
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V904
  verified_at: '2026-11-17T13:55:08+08:00'
  notes: '已对照原文与21张图片核对：后台（img14 IIS7.5 网站后台管理系统）、新闻图片上传表单（img15 JPEG/360x180 提示）、恶意 multipart（img17：filename=shell.jpg、Content-Type=application/octet-stream、SaveToPath=../../Upload/PicFiles/shell.aspx（末尾有不打印字符，对应原文所述 %00 转码截断）、冰蝎 ASPX 内容）、冰蝎 whoami=iis apppool\defaultapppool 与工作目录 D:/web/mainweb/zizhan/waiyuxi/Upload/PicFiles/（img18）均一致。修正：原卡写 Content-Type: image/jpeg，但原文恶意请求实为 application/octet-stream（说明白名单只校验文件名后缀），已改正；工作目录原写 D:/web/mainweb/yixi/...，按截图修正为 D:/web/mainweb/zizhan/waiyuxi/...。原文未给 CMS 版本/受影响区间，未设 affected_versions；dedup 无 duplicate（与固定长度文件名截断卡不同），dedup_review 成立；未复现，%00 生效依赖具体 .NET/框架版本，卡内已注明边界。'
url: /docs/web/generic/file-upload/web-generic-file-upload-xunyi-cms-savetopath-nullbyte-aspx-webshell/
draft: false
kb_aliases:
- 讯易 CMS 上传
- 讯易后台 getshell
- SaveToPath 路径可控
- 上传 %00 截断
- 后台图片上传绕过白名单
- ASPX 冰蝎 webshell
- rebe 冰蝎 asp
---

## 一句话结论

讯易 CMS 后台的新闻/图片上传点只在原始文件名（客户端可控元数据）层面做图片白名单校验，但落盘路径由请求中的 `SaveToPath` 参数控制且未限制目录；把文件名保持为 `shell.jpg`（过白名单）、`SaveToPath` 改为 `../../Upload/PicFiles/shell.aspx`，并按原文配合 URL 编码 `%00` 截断使校验与实际落盘不一致，即可把 ASPX 冰蝎 Webshell 写到 Web 可访问目录并解析执行（原文 whoami 回显 `iis apppool\defaultapppool`）。

## 原理

- **双参数校验不一致**：上传接口把“文件类型判断”绑定在 multipart 的 `filename`（`shell.jpg`）等客户端可控元数据上（原文恶意请求的 `Content-Type` 已是 `application/octet-stream` 仍通过校验，说明实际只校验文件名后缀），而真正决定保存位置的却是独立字段 `SaveToPath`（表单/隐藏参数）。服务端只校验前者、不约束后者，导致攻击者可把文件写到任意相对路径并指定任意后缀。
- **`%00` 截断的作用**：在路径/文件名拼接或白名单判断逻辑中，URL 编码的 `%00`（空字节）可截断后续字符串，使“校验看到的后缀”与“最终落盘的后缀”不一致（不同 .NET/ASP 版本与自定义字符串处理下行为不同）。原文对该上传点用尽常规绕过手段后，最终以“目录可控 + %00 转码截断”成功写入 `.aspx`。
- **为什么能执行**：上传目录 `.../Upload/PicFiles/` 位于 IIS 站点的 Web 根内且未禁止脚本执行，IIS/ASP.NET 会按 `.aspx` 后缀编译执行写入的文件；原文写入的是冰蝎（Behinder）ASPX 加密 Webshell（`Session["k"]` 保存密钥、`RijndaelManaged` 解密请求体、`Assembly.Load` 加载），默认连接密码 `rebeyond`，密钥为连接密码 32 位 MD5 的前 16 位。
- **前置条件**：需要先进入讯易 CMS 后台——原文通过“验证码刷新且前端校验”的后台登录点，用大字典爆破得到管理员账户；同厂子域站点大量复用同一后台，同样方法可批量拿下（原文称“小通杀”，并注明相关漏洞厂家已修复）。
- **边界**：原文为黑盒测试记录，未给出服务端代码，`%00` 生效依赖具体框架/版本对空字节的处理；不同版本或已修复环境可能需要换目录穿越/双后缀/解析漏洞等手法。

## 触发条件

- 目标为使用讯易 CMS 的 IIS/.NET 站点，攻击者已取得后台管理员权限（弱口令或验证码前端校验导致的爆破）。
- 后台新闻/图片上传功能存在 `SaveToPath`（或等价保存路径参数）且服务端未限制目录与后缀，或白名单判断可被 `%00` 截断绕过。
- 上传目录位于 Web 可访问路径，且 IIS 未禁止该目录执行 `.aspx` 等脚本。
- 文件内容未被上传组件按图片格式二次校验/重编码（原文直接投递 ASPX 代码成功）。

## 利用步骤

1. 通过后台登录点获取管理员账户：原文观察到验证码刷新与校验在前端完成，抓包后直接用字典爆破进入后台（`用户登录` 页面含 userid/password/secure code 三个字段）。
2. 在后台找到上传点（新闻/图片上传表单，提示 JPEG、360x180 等限制），正常上传一张图片并抓包。
3. 修改 multipart 请求：
   - 保持 `filename="shell.jpg"` 过白名单（原文恶意请求的 `Content-Type` 为 `application/octet-stream`，说明校验实际只看文件名后缀）；
   - 把 `SaveToPath` 改为 `../../Upload/PicFiles/shell.aspx`（按目标实际目录调整层级）；
   - 在路径/文件名合适位置加入 URL 编码的 `%00` 进行截断；
   - `FromFile` 部分替换为 ASPX Webshell 内容。
4. 提交后访问 `http(s)://<target>/Upload/PicFiles/shell.aspx` 确认解析。
5. 用冰蝎客户端连接（默认密码 `rebeyond`，密钥为密码 MD5 前 16 位），执行 `whoami` 得到 `iis apppool\defaultapppool`，后续进行文件管理/命令执行。
6. 用 FOFA 语法（如 `ip="<c 段>/24"` 或同 title/同系统特征）搜索同厂同类型站点，验证是否可复用同一后台与上传缺陷（原文称小通杀，漏洞已由厂家修复）。
7. 清理上传文件并恢复现场。

## PoC

原文抓包得到的上传请求关键字段（精简）：

```http
POST /<admin_path>/Upload.aspx HTTP/1.1
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...

------WebKitFormBoundary...
Content-Disposition: form-data; name="FromFile"; filename="shell.jpg"
Content-Type: application/octet-stream

<%@ Page Language="C#" %><% ... 冰蝎 ASPX 加密 Webshell（默认密码 rebeyond）... %>
------WebKitFormBoundary...
Content-Disposition: form-data; name="SaveToPath"

../../Upload/PicFiles/shell.aspx
------WebKitFormBoundary...--
```

（原文说明：`SaveToPath` 目录可控，配合 `%00` 转码截断绕过后缀白名单；成功写入后访问 `/Upload/PicFiles/shell.aspx`，冰蝎连接执行命令，whoami 回显 `iis apppool\defaultapppool`，工作目录为 `D:/web/mainweb/zizhan/waiyuxi/Upload/PicFiles/`。）

## 变体与关联

- 关联 [[web-generic-file-upload-roothub-custompath-traversal-no-extension]]、[[web-generic-file-upload-crond-path-traversal-rce]]：同为“保存路径参数可控 → 目录穿越写脚本”的上传链，区别是本卡还叠加了 `%00` 截断与图片白名单的组合。
- 关联 [[web-generic-file-upload-icpas-addmediadata-fullpath-upload-arbitrary-write]]：全路径上传参数导致任意写的同族问题。
- 变体：`SaveToPath` 可换为 `savePath`/`filePath`/`uploadDir` 等参数；截断可换双后缀、`.aspx;.jpg`、IIS 解析漏洞、大小写/空格/点号等；若上传目录禁止脚本执行，可改写到其他可解析目录或配合文件包含。
- 边界：`%00` 在较新框架/修复版本会被拒绝；后台弱口令与验证码前端校验是独立的前置弱点，修复上传逻辑后该链不成立。

## 检测与防御

- 检测：上传请求中出现 `SaveToPath`（或路径类参数）指向 `../`、绝对路径、非图片后缀；multipart 路径/文件名含 `%00` 或空字节；上传目录 `Upload/PicFiles` 下出现 `.aspx/.ashx/.asmx` 等可执行文件；IIS 日志中出现上传后立即访问新脚本的请求。
- 防御：服务端用固定目录 + 随机文件名保存，彻底忽略客户端保存路径参数；对最终落盘路径做规范化并校验必须位于上传根目录；按文件内容（魔数）/重编码校验图片，禁止脚本后缀；拒绝含 `%00`/空字节的路径；上传目录关闭脚本执行权限；后台登录改为服务端验证码 + 强口令 + 登录锁定；统一修复同厂站点的上传与登录缺陷。
- 审计：搜索上传接口的“保存路径参数”与文件名/类型校验逻辑，检查是否存在校验对象与落盘对象不一致的问题。
