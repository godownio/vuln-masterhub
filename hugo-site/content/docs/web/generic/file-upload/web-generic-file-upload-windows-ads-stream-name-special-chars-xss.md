---
id: web-generic-file-upload-windows-ads-stream-name-special-chars-xss
title: Windows NTFS ADS 流名可含双引号、星号、尖括号：用 base:<svg onload=alert("XSS")> 这类流名绕过上传文件名字符过滤，命中存储型 XSS 或命令注入
type: scenario
domain: web
path: web/generic/file-upload
technique: windows-ads-stream-name-special-chars-xss
tags:
- windows
- ntfs
- ads
- file-upload
- filename
- filter-bypass
- xss
- command-injection
- iis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:40:25+08:00'
  notes: 已对照原文及 35 张配图核对：ADS 流名可含双引号与星号（原文图 6 的 abc.txt:fo"o:$DATA、abc.txt:fo*o:$DATA，需原生 API 创建），上传场景构造 <svg onload=alert("XSS")> 流名落盘（原文图 7）与原文一致；未复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-windows-ads-stream-name-special-chars-xss/
draft: false
kb_aliases:
- NTFS ADS 特殊字符
- ADS 流名 XSS
- abc.txt:fo"o
- abc.txt:fo*o
- uploadedFileWithSuprise:<svg onload=alert("XSS")>
- 上传文件名字符过滤绕过
- ADS 文件名命令注入
---

## 一句话结论

普通 Windows 文件名的字符集受限，但 NTFS 备用数据流的“流名”可以包含 `"`、`*`（原文图 6 的 `abc.txt:fo"o:$DATA`、`abc.txt:fo*o:$DATA`，需用原生 Windows API 创建，cmd.exe 会过滤这些字符），上传场景中还能构造出 `uploadedFileWithSuprise:<svg onload=alert("XSS")>:$DATA` 这样的落盘名字（原文图 7）。当站点按普通文件名规则做字符黑名单（禁止 `<`、`>`、`"` 等）却把文件名原样回显或拼进命令时，攻击者可以用带 ADS 的文件名绕过校验，原文提出这可能导致存储型 XSS 或命令注入。

## 原理

- **文件名与流名是两套字符集**：NTFS 流名可含普通文件名字符黑名单覆盖不到（或 cmd 拒绝）的字符，如 `"` 和 `*`；原文图 6 用 `dir /r` 展示了同一个 `abc.txt` 上的 `fo"o` 与 `fo*o` 两条流。创建这类流需要直接调用原生 Windows API，经 cmd.exe 操作会被过滤。
- **上传校验为什么会被绕过**：原文假设 IIS 站点提供上传且存在 CSRF，上传成功后页面会显示包含文件名的提示。正常文件名不允许 `<`、`>`，所以无法直接注入脚本；但若允许 ADS 文件名，攻击者发送的文件名形如 `base:<svg onload=alert("XSS")>`，全部字符都保留在流名里并被系统接受、落盘为宿主文件 + 流，按普通文件名规则做的校验会放行，回显时又可能把整串（含尖括号）拼进 HTML。
- **命令注入/引号错位**：原文还提到若文件名以 `"` 开头且路径被 `"` 包裹结尾，可能出现引号错位（原文引用研究者对 Windows 引号解析的研究）。同样的流名字符可用于打乱命令行引号配对。
- **原文定位**：作者明确写的是“另一个有趣的攻击向量可以是 XSS（或命令注入）……可以尝试使用 ADS 文件名发送上传请求”，并给出构造好的 ADS 文件名截图（图 7），未给出对具体站点的端到端复现；因此本卡按“文件名过滤绕过原语 + 可命中 XSS/命令注入的前提”记录，置信度取 medium。

## 触发条件

- 目标为 Windows/NTFS 上的 Web 应用（原文假设 IIS），有上传功能；落盘/入库保留攻击者可控的文件名（含冒号部分）或回显文件名。
- 站点对文件名的特殊字符过滤按普通文件名规则设计（如禁止 `<`、`>`），未处理 `:` 之后的 ADS 流名，或未对回显做 HTML 编码。
- 回显处未转义 / 拼接进命令行的位置存在相应缺陷；无严格 CSP（XSS 情形）。

## 利用步骤

1. 确认上传点会对文件名做字符过滤（如拒绝 `<`、`>`），且上传成功后会把文件名显示在页面（或日志/后台列表）。
2. 构造带 ADS 流名的文件名（可用原生 API 或测试脚本先验证能否落盘为 `<宿主>:<流名>`），例如：
   `uploadedFileWithSuprise:<svg onload=alert("XSS")>`
3. 把该名字作为 multipart 上传的 `filename` 字段发送（原文提到该场景易有 CSRF，可跨站触发）。
4. 落盘后 `dir /r` 可见 `uploadedFileWithSuprise:<svg onload=alert("XSS")>:$DATA`（原文图 7）。
5. 若回显未编码则触发 XSS；若文件名被拼进命令行则按引号错位构造命令注入。

## PoC

```text
# 落盘效果（原文图 6、图 7 的 dir /r 输出）
C:\test20> dir /r
  abc.txt:fo"o:$DATA
  abc.txt:fo*o:$DATA
C:\test23> dir /r
  uploadedFileWithSuprise:<svg onload=alert("XSS")>:$DATA
```

```text
# 上传请求中的 filename 字段（示意；需客户端/原生 API 能原样发送这些字符）
filename="uploadedFileWithSuprise:<svg onload=alert(\"XSS\")>"
```

说明：原文未贴完整 HTTP 包与受害站点页面，流名含尖括号的落盘结果来自原文截图；能否触发 XSS 取决于目标页面是否原样回显。

## 变体与关联

- ADS 流名用于上传扩展名黑名单绕过（`shell.php::$data`）：[[web-generic-file-upload-windows-ntfs-data-stream-extension-bypass]]。
- 上传文件名未编码回显导致的存储型 XSS：[[web-generic-xss-upload-filename-stored]]（本卡补的是 Windows 下“文件名被过滤但有 ADS 流名字符集”这一绕过面）。
- 同文章其他 ADS 技巧：[[pentest-privilege-escalation-windows-folder-ads-path-confusion-whitelist-bypass]]、[[pentest-persistence-windows-hidden-ads-reserved-name-drive-stream-trailing-dot-space]]。
- 边界：仅 Windows/NTFS 且服务端保留原文件名时成立；对文件名做规范化、拒绝 `:`、用随机名落盘、回显编码任一到位都会让链失效。

## 检测与防御

- 上传端：拒绝文件名/路径中的 `:`（ADS 分隔符）与非法字符；上传后用随机名落盘，原始名仅存库并在输出时做 HTML 实体编码；对文件名展示统一转义。
- 检测：Web 访问日志/上传日志中出现 `::$DATA`、`:...<` 形式的名字；上传目录中 `dir /r` 可见的异常流名。
- 防御：IIS 请求过滤拒绝冒号与非常规字符；输出编码中间件；CSRF 防护；命令拼接一律避免（用参数数组 API）。
