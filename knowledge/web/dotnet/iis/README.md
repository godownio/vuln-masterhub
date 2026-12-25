# IIS

## 这层是什么

IIS 配置、短文件名、WebDAV 与历史漏洞。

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

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [ASP CMS 后台数据库备份 bkfolder 未过滤：FSO.CreateFolder 建 a.asp 目录 + CopyFile 把上传的图片马备份成 data.mdb，借 IIS6 目录解析执行 ASP Getshell](web-dotnet-iis-asp-cms-backup-bkfolder-create-asp-dir-iis6-parsing-webshell.md) | verified | high | 2026-12-21 |
| [ASP 一句话改用 VBScript 类事件执行：Class_Initialize / Class_Terminate 子过程内 eval 请求参数，绕过某 Webshell 查杀器的极限模式](web-dotnet-iis-asp-webshell-class-event-eval-bypass.md) | verified | medium | 2026-12-21 |
| [ASP 一句话木马插入 <!--"-->（HTML 注释夹双引号）绕过某 Webshell 查杀器：对 <% 与 execute 之间逐字节 fuzzing 找到的解析缺陷](web-dotnet-iis-asp-webshell-html-comment-quote-fuzz-bypass.md) | verified | medium | 2026-12-21 |
| [ASP 一句话用 '%> 注释截断 + 海量 <%%> 垃圾标签 + 指定位置 <??> + 约 0.97MB 体积绕过某 Webshell 查杀器：利用 ASP 引擎与查杀器同样“急着找第一个 %>”的解析缺陷](web-dotnet-iis-asp-webshell-quote-tag-truncation-garbage-fill-bypass.md) | verified | medium | 2026-12-21 |
| [ASP 一句话用 Chr 偏移编码（%167%184…）+ Function 逐段解码 + Execute，配合 <!--"--> 绕过查杀器通用模式并覆盖 8 款 Webshell 查杀工具/平台](web-dotnet-iis-asp-webshell-chr-offset-percent-decode-execute-bypass.md) | verified | medium | 2026-12-21 |
| [ASP 一句话用 ScriptControl COM 执行 VBScript：Server.CreateObject 拼接隐藏类名 + AddObject 注入 Request/Response 等 + ExecuteStatement，绕过 8 款 Webshell 查杀工具/平台](web-dotnet-iis-asp-scriptcontrol-createobject-addobject-webshell.md) | verified | medium | 2026-12-21 |
| [ASP 后台网站设置写入 inc/config.asp：闭合 Const 字符串注入 eval 实现配置插马](web-dotnet-iis-asp-config-const-quote-breakout-webshell.md) | verified | medium | 2026-11-15 |
| [CVE-2017-7269 IIS6 WebDAV 利用失败排查与 exp 适配：If 头 URL 需匹配站点端口/Host、填充长度=114-物理路径长度、重复错误 shellcode 与成功后锁定、x64 与 KB3197835 排除](web-dotnet-iis-cve-2017-7269-exploit-failure-modes-exp-adaptation.md) | verified | high | 2026-12-14 |
| [CVE-2017-7269 利用机理：PROPFIND If 头两个 <> URL 分两次溢出绕过 GS——第一次改写栈上 CStackBuffer 指针，第二次把超长 URL 写到固定地址覆写 IEcb 虚表，locktoken 触发虚调用→栈迁移 ROP→SharedUserData syscall 绕过 DEP→alpha shellcode](web-dotnet-iis-cve-2017-7269-two-stage-overflow-gs-bypass-vtable-hijack.md) | verified | high | 2026-12-22 |
| [CVE-2017-7269 回显 shellcode 收尾：末尾追加 ExitThread（0x010b syscall）让请求线程干净退出，避免 w3wp 重启、5 次后应用池关闭站点挂掉](web-dotnet-iis-cve-2017-7269-echo-shellcode-exitthread-avoid-w3wp-restart.md) | verified | medium | 2026-12-22 |
| [CVE-2017-7269 回显 shellcode：跳到 shellcode 后原栈已不在 ESP/EBP，用 TEB+4 取栈顶减 0x340 恢复栈上 IEcb 对象，经 vtable+0xA0 调虚函数让 IIS 容器直接返回自定义 HTTP 响应](web-dotnet-iis-cve-2017-7269-echo-shellcode-teb-iecb-vtable.md) | verified | medium | 2026-12-22 |
| [CVE-2017-7269 批量扫描指纹：OPTIONS / 返回 Allow 含 PROPFIND、PROPFIND / 返回 207 text/xml；结合 IIS6 短文件名 404/400 oracle 精确确认 2003](web-dotnet-iis-cve-2017-7269-batch-fingerprint-options-propfind-shortname.md) | verified | medium | 2026-12-22 |
| [IIS + NTFS ADS `::$DATA` 源码泄露（CVE-1999-0278）：追加数据流后缀绕过扩展名判断读取 ASP/PHP 源代码](web-dotnet-iis-ads-data-stream-source-disclosure.md) | verified | high | 2026-11-17 |
| [IIS 6.0 WebDAV CVE-2017-7269：ScStoragePathFromUrl 栈溢出远程 RCE（含物理路径长度适配与扫描爆破）](web-dotnet-iis-cve-2017-7269-webdav-scstoragepathfromurl-rce.md) | verified | high | 2026-11-18 |
| [IIS 6.0 WebDAV PUT 写入与另一端口 PHP 站点共用的目录：.php 不解析而 .php3 被 PHP 解析 getshell](web-dotnet-iis-put-shared-dir-cross-port-php3-getshell.md) | verified | low | 2026-12-22 |
| [IIS WebDAV 开启时 PUT 写文件 + MOVE 改后缀落地 ASP WebShell](web-dotnet-iis-webdav-put-move-webshell.md) | verified | high | 2026-11-04 |
| [IIS 上传 web.config 自解析执行：*.config 映射 asp.dll 或 PageBuildProvider，带参数执行任意 ASP/ASP.NET 代码](web-dotnet-iis-webconfig-handler-self-execution.md) | verified | high | 2026-11-12 |
| [IIS 托管模块后门：bin 目录投放 IISModule DLL + web.config 注册 modules，请求即执行命令](web-dotnet-iis-managed-module-backdoor-bin-webconfig.md) | verified | medium | 2026-11-08 |
| [IIS 预编译站点写 web.config 加载非 bin 目录程序集：probing privatePath 加自定义 IHttpHandler 后缀映射 RCE](web-dotnet-iis-webconfig-probing-custom-handler-nonbin-rce.md) | verified | medium | 2026-11-15 |
| [IIS+ASP.NET 模板写入点 HPP 绕 WAF：重复 code 参数被逗号拼接，用 // 与换行吃掉逗号写入可执行 ASPX](web-dotnet-iis-aspx-hpp-comma-join-waf-bypass.md) | verified | high | 2026-12-14 |
| [web.config compilerOptions 滥用：/resource + /out 把任意文件编译进 webshell.aspx 落到 Web 目录、接管同目录 ASPX 编译源码，或把 win.ini/bugreport 写到 SMB 共享窃取](web-dotnet-iis-webconfig-compileroptions-resource-out-webshell-filesteal.md) | verified | medium | 2026-12-15 |
| [web.config 上传后造存储型 XSS：mimeMap 把 .txt 当 text/html、StateApplication 处理器缓存 PUT 的 HTML、DiscoveryRequestHandler 把 .config 当 XML 输出 <script>](web-dotnet-iis-webconfig-stored-xss-mimemap-stateapplication-discovery.md) | verified | medium | 2026-12-15 |
| [web.config 启用 Legacy ClientServices JSON + membership serviceUri 指向攻击者：POST Authentication_JSON_AppService.axd/login 触发 ObjectDataProvider 反序列化 RCE](web-dotnet-iis-webconfig-client-services-json-appservice-deserialization.md) | verified | medium | 2026-12-15 |
| [web.config 的 AspNetCoreModule processPath 指向 cmd.exe/powershell：访问任意不存在的映射路径（backdoor.me）即执行系统命令](web-dotnet-iis-webconfig-aspnetcoremodule-processpath-command.md) | verified | medium | 2026-12-15 |
| [web.config 的 webServices Documentation + wsdlHelpGenerator 指向 SMB webshell.aspx：访问任意 .asmx 即执行，并可把 .ascx/.master/.aspx/.ashx/.svc/.soap 重映射为 ScriptHandlerFactory](web-dotnet-iis-webconfig-wsdlhelpgenerator-asmx-remap-takeover.md) | verified | medium | 2026-12-15 |
| [上传目录禁执行绕过：上传 web.config 把 handlers accessPolicy 改为 Read,Write,Execute,Script，让落地的 SOAP/ASPX 生效](web-dotnet-iis-upload-dir-accesspolicy-override.md) | verified | high | 2026-11-12 |
| [经典 ASP 木马免杀：请求参数变量中转 + 多脚本块拆分与注释包裹 Execute，绕过 D盾](web-dotnet-iis-asp-webshell-execute-obfuscation.md) | verified | medium | 2026-11-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
