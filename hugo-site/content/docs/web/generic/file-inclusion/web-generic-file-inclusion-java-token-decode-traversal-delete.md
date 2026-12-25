---
id: web-generic-file-inclusion-java-token-decode-traversal-delete
title: deleteSiteFile.do 同用 decodeFromWeb 占位编码还原 ..\：反斜杠穿越删除 Web 目录外任意文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: decodefromweb-token-backslash-traversal-delete
tags:
- web
- java
- file-inclusion
- path-traversal
- arbitrary-file-deletion
- encoding-bypass
- windows
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V888
  verified_at: '2026-11-17T03:46:45+08:00'
  notes: 已对照原文22张图片核对：img/21 显示 POST /resources/deleteSiteFile.do，body 为 downFileInfo=e0m.txt&entry=*template**!11****!4**... 占位链，响应 302，Location 为 /core/resources/ListFileRes.jsp?deleteFlag=true&parentFolder=*template%5C..%5C%5C..%5C...（解码后为反斜杠穿越链）；与下载接口共用 decodeFromWeb 与 ../ 校验（img/14/15/16）成立。已把 **$** 占位符写法修正为源码/抓包一致的 **!n**，并将 Location 换为实测值。未验证点：删除后 D:\e0m.txt 消失依赖作者自述（无删除后目录截图）；删除接口自身鉴权代码未展示，卡内已按实说明。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-java-token-decode-traversal-delete/
draft: false
kb_aliases:
- deleteSiteFile 任意文件删除
- decodeFromWeb 删除穿越
- 占位编码 ..\\ 删除
- Java CMS 任意文件删除
- 反斜杠穿越 unlink
---

## 一句话结论

同一个 Java CMS 的删除接口 `POST /resources/deleteSiteFile.do` 与下载接口共用 `entry`/`downFileInfo` 参数和 `SystemSafeCharUtil.decodeFromWeb()` 解码逻辑，路径校验仍只查 `../`/`..%2f`/`..%5c`/`WEB-INF`；用应用自身占位编码拼出 `..\` 反斜杠穿越即可删除 Web 目录之外的任意文件——案例删除 `D:\e0m.txt` 后接口返回 302，目标文件消失。

## 原理

- 删除接口接收与下载相同的两个参数：`entry`（路径）与 `downFileInfo`（文件名），同样在拼接前调用 `SystemSafeCharUtil.decodeFromWeb()` 把 `**!n**` 占位编号还原成真实字符（编号 4→`..`、11→`\`）。
- 路径校验与下载接口一致，只匹配 `../`、`..%2f`、`..%5c` 和 `WEB-INF`，不检查字面反斜杠 `..\`；Windows 上反斜杠即目录分隔符，穿越成立。
- 全局过滤器只拦字面量危险串，攻击者传的是占位符文本，危险字符在解码后才出现，避开前端/全局过滤。
- 危害：删除接口一旦可达，可删除站点文件、备份、配置文件乃至系统任意可写文件，导致业务不可用或破坏日志/证据；与下载组合可先备份/读取再删除。
- 前提：案例在后台 manager 会话下完成（与下载接口同一后台/同一套工具类）；原文未单独展示删除接口的鉴权代码，若接口对普通用户开放则危害进一步放大。

## 触发条件

- 删除接口使用客户端可控路径/文件名拼接，且经过可还原危险字符的私有编码解码。
- 路径校验只覆盖 `../` 等正斜杠形态，未处理 `..\`；运行在 Windows。
- 攻击者具备接口所需登录态（案例为后台 manager）。

## 利用步骤

1. 抓包或审计定位删除接口 `POST /resources/deleteSiteFile.do` 及参数 `entry`/`downFileInfo`。
2. 按目标 `decodeFromWeb` 编号表构造 `..\` 占位串：`entry` 用多组 `..\` 占位从 Web 根退到目标目录（如 `D:\`），`downFileInfo` 填待删文件名（如 `e0m.txt`）。
3. 发送请求，观察响应：案例返回 `HTTP/1.1 302`，`Location: /core/resources/ListFileRes.jsp?deleteFlag=true&parentFolder=*template...`。
4. 到目标主机/目录确认文件已被删除（案例中 `D:\e0m.txt` 消失）。
5. 仅在授权测试环境操作，删除前先记录证据并避免触碰关键系统文件。

## PoC

```http
POST /resources/deleteSiteFile.do HTTP/1.1
Host: target:8081
Content-Type: application/x-www-form-urlencoded
Cookie: JSESSIONID=<manager session>

downFileInfo=e0m.txt&entry=*template**!11****!4****!11****!11****!4****!11**<继续交替的 **!11****!4** 链>&_sys_jtop_token_key_=<token>
```

```http
HTTP/1.1 302
Location: /core/resources/ListFileRes.jsp?deleteFlag=true&parentFolder=*template%5C..%5C%5C..%5C%5C..%5C..%5C
Content-Length: 0
```

```text
解码语义（按源码编号表）：编号 4 → ".."，编号 11 → "\"
entry 解码后为  \template\..\..\..\...（逐级退出 Web 根至 D:\）
结果：D:\e0m.txt 被删除
```

> 占位符形态为 `**!n**`（源码 replaceString 表与 Burp 抓包一致，如 `**!11**`→`\`、`**!4**`→`..`）。

## 变体与关联

- 变体：同一 CMS 的上传/重命名/移动接口若共用该编码与拼接逻辑，同样可用占位符构造穿越路径。
- 变体：删除接口还可用于删除 `.htaccess`、备份 zip、日志等，配合其它漏洞扩大影响。
- 关联：[[web-generic-file-inclusion-java-token-decode-traversal-download]]——同一套占位编码与反斜杠校验缺陷导致的任意文件下载。
- 关联：[[web-generic-file-inclusion-whir-ezoffice-deletefile-traversal-delete]]——Java OA 删除接口路径穿越。
- 关联：[[web-php-luckmall-admin-file-delete-filepaths-traversal-unlink]]——后台删除参数直拼导致任意文件删除。
- 边界：服务端在解码后做 canonical 路径校验、限制根目录、或接口只按 ID 删除记录时失效。

## 检测与防御

- 删除操作只接受服务端记录 ID，不接受路径；必须按路径删除时先解码、再 canonical 化并校验目标位于允许目录内，同时覆盖 `..\`、URL 编码与私有占位编码。
- 高危删除接口加二次确认/回收站机制，操作留审计日志。
- 检测：参数含 `**!`/`**$**` 占位编号或 `..\`；删除接口返回 302 且父目录含穿越链；同一会话短时间内大量删除非业务文件。
