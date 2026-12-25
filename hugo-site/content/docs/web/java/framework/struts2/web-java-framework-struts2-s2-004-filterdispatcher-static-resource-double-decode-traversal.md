---
id: web-java-framework-struts2-s2-004-filterdispatcher-static-resource-double-decode-traversal
title: Struts2 S2-004：FilterDispatcher 静态资源 findStaticResource 二次 URL 解码 + 无过滤导致目录穿越任意文件读取
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-004-filterdispatcher-double-decode-path-traversal
tags:
- java
- struts2
- s2-004
- directory-traversal
- path-traversal
- filterdispatcher
- double-url-decode
- file-read
cve:
- CVE-2010-3863
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-22'
affected_versions: Struts 2.0.0 - 2.0.11.2、Struts 2.1.0 - 2.1.2（原文）
verification:
  verified_by: verifier-V1000
  verified_at: '2026-11-22T00:18:41+08:00'
  notes: 已对照原文与截图核对：FilterDispatcher.doFilter 对 /struts 前缀调 findStaticResource（截图 01）、findStaticResource 在 name 非 .class 时循环 pathPrefixes 调 findInputStream、findInputStream 拼接 resourcePath 后执行 URLDecoder.decode 且无过滤（截图 02，调试值 name=/..%2f -> template/../）、PoC /struts/..%252f 触发目录穿越（截图 03）、修复用 URL.getFile()+endsWith 对比 2.0.8/2.0.12（截图 04）均一致。affected_versions 按原文影响范围 Struts 2.0.0-2.0.11.2、2.1.0-2.1.2 保留；CVE-2010-3863 为 S2-004 公开映射（原文未写 CVE）。dedup 其余候选均为其它 Struts2 漏洞，无目录穿越重复卡。未复跑 PoC。
url: /docs/web/java/framework/struts2/web-java-framework-struts2-s2-004-filterdispatcher-static-resource-double-decode-traversal/
draft: false
kb_aliases:
- S2-004
- Struts2-004
- Struts2 目录遍历
- FilterDispatcher 目录穿越
- findStaticResource 路径穿越
- struts/..%252f
---

## 一句话结论

Struts 2.0.0–2.0.11.2 / 2.1.0–2.1.2 中，`FilterDispatcher` 把以 `/struts` 开头的请求当静态资源，交给 `findStaticResource` → `findInputStream` 读取文件；该方法对路径再做一次 `URLdecode` 且不校验文件路径，攻击者用双重编码的 `..%252f` 让容器先解码成 `..%2f`、应用再解码成 `../`，即可路径穿越读取服务器任意文件。

## 原理

- `FilterDispatcher` 判断请求资源路径以 `/struts` 开头时，交给 `findStaticResource` 在类路径/静态资源目录找文件。
- `findStaticResource` 对文件名做了后缀检查（如非 `.class` 才继续），随后调用 `findInputStream` 读取；`findInputStream` 内部对路径执行一次 `URLdecode`，但既没有规范化路径，也没有过滤 `..`。
- 双重解码：客户端请求 `/struts/..%252f..%252fWEB-INF/web.xml`，Servlet 容器先做一次 URL 解码得到 `..%2f..%2f...`，`findInputStream` 的 `URLdecode` 再解一次得到 `../../...`，从而跳出静态资源根目录。
- 因为读取逻辑按"资源相对路径"拼接到资源根，穿越后就变成对服务器文件系统的读取；`.class` 后缀过滤不构成阻碍（可通过路径拼接/后缀处理绕过或用目标文件本身后缀）。
- 修复：官方用 `URL.getFile()` 取文件的真实路径，再用 `endsWith` 判断后缀，避免解码后的路径与原始判断不一致。

## 触发条件

- 目标为 Struts 2.0.0–2.0.11.2 或 2.1.0–2.1.2（原文影响范围）。
- 应用部署了 Struts2 前端 FilterDispatcher，静态资源路径 `/struts/...` 可达。
- 服务器上存在敏感文件（配置文件、源码、/etc/passwd 等）且进程可读。
- 仅用于授权测试/CTF。

## 利用步骤

1. 确认 Struts2 版本与 `/struts/` 静态资源入口存在。
2. 构造双重编码穿越：`/struts/..%252f..%252f..%252fetc%252fpasswd`（Unix）或 `..%252f..%252fWEB-INF%252fweb.xml`（读应用配置）。
3. 若后缀/编码被拦，尝试单次编码 `..%2f`、大小写、多余斜杠、`.class` 绕过组合，观察回显/状态码差异。
4. 读取到敏感文件后评估进一步利用（配置中的数据库口令、密钥等）。
5. 验证后恢复并记录请求。

## PoC

```http
GET /struts2_004/struts/..%252f..%252f..%252fetc%252fpasswd HTTP/1.1
Host: target
```

原文示例：访问 `http://localhost:8081/struts2_004/struts/..%252f` 即触发路径穿越。

## 变体与关联

- 其它 Struts2 静态资源/结果类型目录穿越：S2-005 等 OGNL 类漏洞不是同一链；此处核心是"容器解码 + 应用二次解码"的路径解析差异。
- 通用手法：双重 URL 编码、`..%2f`、`%252e%252e%252f`、UTF-8 过长效编码、反斜杠（Windows）、分号参数（`..;/`）绕过路径规范化。
- 修复对比：struts-core-2.0.8 的裸路径拼接 vs 2.0.12 的 `URL.getFile()` + `endsWith`。

## 检测与防御

- 检测：请求路径含 `/struts/` 且出现 `%252f`、`%2f`、`..` 等穿越特征；静态资源 404/200 响应长度异常；应用日志中对 `/struts/..` 的访问。
- 防御：升级 Struts2 至 2.0.12+（或受支持版本）；对静态资源路径做规范化（canonical path）并校验必须位于资源根内；Web 容器层拒绝含编码分隔符的路径。
