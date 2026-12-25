# .NET Web

## 这层是什么

ViewState、BinaryFormatter、IIS 与 .NET 反序列化。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- [.NET 反序列化](deserialization/README.md) —— BinaryFormatter、LosFormatter、ObjectStateFormatter 等。
- [IIS](iis/README.md) —— IIS 配置、短文件名、WebDAV 与历史漏洞。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [.NET ashx 动作分发未授权任意文件删除：deleteBackground 直接 File.Delete(Request[name])](web-dotnet-ashx-action-deletebackground-arbitrary-file-delete.md) | verified | high | 2026-11-17 |
| [.NET IHttpHandler 上传用 GET fileName/filePath 直接 Server.MapPath 写文件：改后缀为 aspx 绕过前端白名单 getshell](web-dotnet-ashx-upload-query-filename-path-arbitrary-write.md) | verified | high | 2026-11-16 |
| [.NET 动态会话密钥 AES 加密一句话木马：GET 握手换 key，POST 密文 RijndaelManaged 解密后 Assembly.Load 加载 DLL 并 Equals(this) 进入 Payload](web-dotnet-dynamic-session-key-aes-aspx-webshell-assembly-load.md) | verified | high | 2026-12-20 |
| [ASP.NET WebShell 编译产物免杀：反射调用 RijndaelManaged/Assembly.Load + 变异 base64 字符串，绕过对 Temporary ASP.NET Files 动态编译 DLL 的查杀](web-dotnet-aspnet-webshell-compiled-assembly-evasion.md) | verified | high | 2026-11-08 |
| [ASP.NET 后台 include 模块只允许写 .cshtml：写入 Razor 页 @functions + Process.Start 直接 SYSTEM 命令执行](web-dotnet-cshtml-razor-webshell-include-module.md) | verified | high | 2026-12-16 |
| [ASPX 源文件语法混淆绕过 D盾查杀：Unicode 转义、零宽字符拆标识符、<% %> 分段与注释/花括号/分号填充](web-dotnet-aspx-source-syntax-obfuscation-dshield-evasion.md) | verified | medium | 2026-11-15 |
| [CSharpCodeProvider 内存编译 + BuildManager 缓存注入的 ASMX WebService 内存马](web-dotnet-csharpcodeprovider-asmx-memshell-cache-injection.md) | verified | high | 2026-11-05 |
| [JHSoft OA EditMain.aspx 后台 add/id 参数控制路径：StreamWriter 任意文件写入 GetShell](web-dotnet-jhsoft-editmain-arbitrary-file-write.md) | verified | medium | 2026-11-07 |
| [MiniBlog 博文 data URL 落盘时扩展名取自 MIME 子类型且无白名单：正文写 data:shell/aspx;base64,<ASPX> 即写出 /posts/files/*.aspx 并执行（CVE-2019-9842；Core 版 data-filename 同理 CVE-2019-9845）](web-dotnet-rce-miniblog-data-url-mime-subtype-aspx-file-write.md) | verified | high | 2026-12-17 |
| [REST 管线鉴权开关短路与请求头参数覆盖导致未授权 SQL 注入](web-dotnet-rest-auth-bypass-header-parameter-override.md) | verified | high | 2026-11-04 |
| [SharePoint 工作流 XOML /nocode 绕过：x:Code 藏进 Enabled=False 的 activity 躲过 HasCodeWithin 检查，经 webpartpages.asmx 编译即 RCE](web-dotnet-sharepoint-xoml-nocode-disabled-activity-rce.md) | verified | high | 2026-12-20 |
| [SiteServer 加密配置解密：Web.config ConnectionString 经硬编码 DES + 字符替换还原 sa 口令，xp_cmdshell 以 SYSTEM 执行](web-dotnet-siteserver-webconfig-connectionstring-des-decrypt-sa.md) | verified | high | 2026-11-17 |
| [SmarterMail ConnectToHub 匿名接入恶意 Hub：响应中的 CommandMount 经 sudo 执行任意命令（CVE-2026-24423）](web-dotnet-smartermail-connect-to-hub-mount-command-rce.md) | verified | high | 2026-11-05 |
| [SmarterStats gRPC ServiceOperations 未授权任意文件读写：硬编码日期密钥伪造 Auth 后写 aspx webshell 实现 RCE](web-dotnet-smarterstats-grpc-serviceoperations-arbitrary-file-read-write-webshell-rce.md) | verified | high | 2026-11-15 |
| [主机防护「禁止执行程序」白名单绕过：ASPX 马用白名单内程序/路径跳转/前缀命中的 .exee 文件执行任意程序](web-dotnet-aspnet-host-av-exec-whitelist-bypass.md) | verified | medium | 2026-12-22 |
| [畅捷通 T+ Global.asax 鉴权短路：preload=1 直接 return，URL 含 login/token/静态后缀关键字也放行](web-dotnet-tplus-global-asax-preload-url-whitelist-auth-bypass.md) | verified | high | 2026-11-11 |
| [畅捷通 T+ Upload.aspx 仅校验 Content-Type：路径穿越上传 + 预编译站点投 bin 程序集拿 RCE](web-dotnet-tplus-upload-aspx-precompiled-dll-bin-rce.md) | verified | high | 2026-11-11 |
| [给内存加载的 .NET DLL 传参：DLL 尾部 ~~~~~~ 标记后追加 JSON，Assembly.Load 忽略 COFF 尾随数据，Payload 用 Session key 二次解密请求体切出参数](web-dotnet-aspx-assembly-load-dll-tail-append-json-params.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
