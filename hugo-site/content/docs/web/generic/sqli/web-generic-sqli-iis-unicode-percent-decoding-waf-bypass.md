---
id: web-generic-sqli-iis-unicode-percent-decoding-waf-bypass
title: 旧版 IIS/ASP 解码特性绕过 SQLi 关键字 WAF：%uXXXX 转 Unicode、多宽字符折叠出同一字母、ASP 忽略关键字中的 %
type: scenario
domain: web
path: web/generic/sqli
technique: iis-unicode-percent-decoding-waf-bypass
tags:
- web
- sqli
- waf-bypass
- iis
- asp
- unicode
- parser-differential
- encoding
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:03:13+08:00'
  notes: 已对照原文核对：IIS %u 解码（%u0061nd 1=1）、多宽字符折叠出同一字母（e=%u0065/%u00f0）、ASP 忽略关键字中 %（sele%ct）均出自原文 0x1 web容器特性 IIS+ASP 节；卡内已注明原示例串排版笔误与无复现截图（confidence medium 合理）。无真实目标域名。
url: /docs/web/generic/sqli/web-generic-sqli-iis-unicode-percent-decoding-waf-bypass/
draft: false
kb_aliases:
- IIS Unicode 绕过
- '%u 编码注入'
- 宽字符折叠出同一字母
- sele%ct 绕过
- ASP 忽略百分号
- '%u0061nd 1=1'
---

## 一句话结论

当 WAF 按明文关键字（select/and/union 等）做黑名单，而前端是旧版 IIS + ASP/ASP.NET 时：IIS 会在交给应用前对 URL 做 `%uXXXX` Unicode 解码（`%u0065` → `e`），且 Unicode 转多字节时多个宽字符可折叠成同一个 ASCII 字母（如 `%u00f0` → `e`）；ASP+IIS 还会忽略 URL 中关键字内部的 `%` 字符（`sele%ct` → `select`、`fr%om` → `from`）。用这些编码形式书写 SQL 关键字，WAF 的明文规则失配而应用仍解析出原关键字，从而绕过。

## 原理

- **WAF 与 IIS 的解码层次不同**：WAF 通常只对 URL 做常规 %XX 解码后按关键字匹配；旧版 IIS 额外支持 `%uXXXX` 形式的 Unicode 转义并在交给 ASP 之前解码，`%u0061nd 1=1` 在 WAF 看来不是 `and`，到 ASP 侧已是 `and 1=1`。
- **多宽字符折叠（非单射解码）**：IIS 把 Unicode 转成多字节时，多个不同宽字符可能映射成同一个字符（原文例子：`e` 的 Unicode 是 `%u0065`，`%u00f0` 转换后也是 `e`）。同一个字母因此有多个编码形，黑名单无法穷举。
- **ASP 忽略 `%`**：原文称 asp+iis 环境下 URL 里的 `%` 会被忽略：`sele%ct` → `select`、`fr%om` → `from`，把 `%` 插进关键字中间即可打断字面匹配。
- **共同本质**：处理管线里有多个解码器（WAF 的 URL 解码 → IIS 的 %u/多字节转换 → ASP 解析），各层对同一串字节的理解不一致（parser differential）；编码就插在"WAF 已检查、后端才解释"的窗口里。
- **边界**：只对仍支持 `%u` 解码的旧版 IIS/ASP 栈有效；新版 IIS/ASP.NET 默认不解析 `%u`，做了多层解码归一化的现代 WAF 也会失效。原文为转述他人文章，未附复现截图，confidence 记为 medium。

## 触发条件

- 前端为旧版 IIS + ASP/ASP.NET（支持 `%uXXXX` 解码 / ASP 忽略 % 字符）；
- WAF 在 URL 解码后按明文关键字匹配，不做 %u 解码归一化、也不还原被 % 拆开的关键字；
- 注入点在 GET 查询串（或会被 IIS 同样解码的位置）。

## 利用步骤

1. 确认栈为 IIS + ASP/ASP.NET（响应头 Server: Microsoft-IIS/…，动态页扩展名 .asp/.aspx）。
2. 用 `%u` 编码关键字探测：`?id=1%20%u0061nd%201=1`（即 `and 1=1`），观察 WAF 是否放行且后端正常执行。
3. 关键字被黑名单覆盖时，换同字母的折叠编码（如 e 用 `%u00f0`）或其它 Unicode 映射。
4. 关键字被拆：`sele%ct`、`fr%om` 把 `%` 插进关键字内部，ASP 侧忽略 `%` 后还原。
5. 接入常规注入步骤（联合查询/盲注取数据）。

## PoC

```http
GET /news.asp?id=1%20%u0061nd%201=1 HTTP/1.1
Host: target

GET /news.asp?id=-1%20%u0075nion%20%u0073elect%201,user(),3 HTTP/1.1
Host: target

GET /news.asp?id=1%20sele%ct%20@@version HTTP/1.1
Host: target
```

（原文的 `%u` 示例串有排版问题（写成 `s%u006c%u0006ect`），按其上下文（`e` 对应 `%u0065`）此处写作 `s%u0065lect`；实际以目标栈实测为准。原文未附复现截图。）

## 变体与关联

- 变体：`%u` 同样可用于空白字符（`%u0020`）等其它字符的编码。
- 关联：[[web-generic-sqli-request-source-method-switch-waf-bypass]]（同篇另一族请求层绕过：换方法/换参数来源）。
- 关联：[[web-generic-sqli-db-fingerprint-oracle-mysql-mssql]]（先判库型再选注入语法）。
- 关联：[[web-generic-sqli-mysql-union-syntax-mutation-bypass]]（MySQL 侧关键字变形合集）。
- 边界：现代 IIS/ASP.NET 与做多重解码归一化的 WAF 上失效。

## 检测与防御

- WAF/网关：对 URL 做多次解码与 `%u` 解码归一化后再检测；直接拒绝含 `%u` 转义的请求；按归一化后的完整参数做规则匹配。
- 服务端：升级 IIS；ASP 侧统一规范化参数；使用参数化查询消除注入。
- 检测特征：请求 URL 中出现 `%u00` 序列，或关键字内部夹杂 `%`。
