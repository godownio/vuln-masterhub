---
id: web-java-framework-struts2-s2-046-multipart-filename-ognl-rce
title: Struts2 S2-046（CVE-2017-5638）：multipart 上传 filename 触发解析异常并被当作 OGNL 求值 RCE
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-046-multipart-filename-ognl
tags:
- java
- struts2
- ognl
- file-upload
- rce
- cve-2017-5638
cve:
- CVE-2017-5638
severity: critical
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V874
  verified_at: '2026-11-16T21:02:42+08:00'
  notes: 已对照原文与 img/01-11 核对：图05 为安恒Struts2漏洞检查工具2018版选 S2-046 执行 whoami 回显 nt authority\system；S2-046 与 S2-045 同属 CVE-2017-5638、multipart filename 解析异常回灌 LocalizedTextUtil→OGNL 的机制及 PoC（超长 Content-Length + addHeader）核对无误；原文未标注受影响版本，未设 affected_versions；未复跑 PoC
url: /docs/web/java/framework/struts2/web-java-framework-struts2-s2-046-multipart-filename-ognl-rce/
draft: false
kb_aliases:
- S2-046
- CVE-2017-5638
- Struts2 上传文件名 OGNL
- Jakarta Multipart 解析异常 OGNL
- filename OGNL 注入
---

## 一句话结论

S2-046 与 S2-045 是同一个漏洞（CVE-2017-5638）的两个入口：S2-045 把 OGNL 表达式放在请求头 `Content-Type` 里，S2-046 则放在 multipart 上传分片的 `Content-Disposition: filename`（或分片头）里，并故意让 Jakarta Multipart 解析器抛异常——解析器把包含攻击者输入的异常消息抛给 Struts2 的异常处理层，该层按本地化文本规则对消息里的 `%{...}` 做 OGNL 求值，从而执行任意代码。原文在内网 WEBVPN 后的业务系统上即用 S2-046 检测工具确认了 `whoami` 回显 `nt authority\system`。

## 原理

- **Jakarta Multipart 解析器会把输入拼进异常消息**：上传请求的分片头（`Content-Disposition` 的 `filename`、分片 `Content-Type` 等）由用户完全控制；当请求格式非法（例如声明的 `Content-Length` 远大于实际 body、边界不完整、文件名非法）时，解析器抛出的异常消息中会原样带上这些用户输入。
- **Struts2 异常处理把消息当本地化文本模板**：Struts2 的 `LocalizedTextUtil` 系列方法在渲染错误/消息文本时会解析 `%{...}` 占位符并交由 OGNL 求值。异常消息进入了这条渲染路径，于是 filename 中的 `%{...}` 不再是无害字符串，而是被 OGNL 执行。
- **为什么与 S2-045 同根因不同入口**：两者都是「用户可控字符串进 OGNL 求值」；S2-045 借助 `Content-Type` 头在 multipart 解析前被读取，S2-046 借助解析失败后的异常消息回灌。修复（升级 Struts2）同时覆盖两者；WAF 只拦 S2-045 的 Content-Type 载荷时，S2-046 仍可绕过。
- **无需登录**：只要目标暴露一个处理 multipart 上传的 `.action`（常见于附件/头像/导入功能），请求进入 Struts2 的 Multipart 解析即可能触发，不要求业务层鉴权通过。

## 触发条件

- 目标运行存在 CVE-2017-5638 的 Struts2 版本，且请求会交给 Jakarta Multipart 解析器处理（存在文件上传类 Action/拦截器）。
- 攻击者可向该 `.action` 端点发送任意 multipart 请求，无需有效会话。
- 目标未部署能识别 multipart 分片头内 `%{...}` 的 WAF/过滤；或 WAF 只针对 S2-045 的请求头 Content-Type 规则。

## 利用步骤

1. 指纹：`.action`/`.do` 后缀、上传点、报错页特征；xray 等被动扫描器会把 S2-046 与 S2-045 一起列入检测项。
2. 构造 multipart 请求：分片 `filename` 写入 OGNL 表达式，同时把 `Content-Length` 声明得远大于实际 body（或使用其他会触发解析异常的手法），让解析器抛异常把 filename 带入消息。
3. 先用响应头回显做无副作用验证（如 `addHeader('X-Struts','233*233')`），确认 OGNL 被执行。
4. 换成命令执行载荷（S2-045 的 OGNL 命令执行写法可复用，仅需注意表达式所在位置不同），或直接用公开 S2-046 检查/利用工具验证；原文用 Struts2 漏洞检查工具 2018 版选择 S2-046 后执行 `whoami`，回显 `nt authority\system`，随后 PowerShell 上线 C2。
5. 成功后按需落地内存马或继续内网渗透。

## PoC

最小验证请求（响应头应出现 `X-Struts: 54289`）：

```http
POST /doUpload.action HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryhA6RDfQ2Q2hA6RDf
Content-Length: 1000000000
Connection: close

------WebKitFormBoundaryhA6RDfQ2Q2hA6RDf
Content-Disposition: form-data; name="upload"; filename="%{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse'].addHeader('X-Struts','233*233')}.txt"
Content-Type: text/plain

x
------WebKitFormBoundaryhA6RDfQ2Q2hA6RDf--
```

说明：`Content-Length` 与实际 body 不一致用于制造解析异常；不同 Struts2/Jakarta 版本对异常消息的包装不同，必要时调整触发方式（如换用不完整边界、超长/非法 filename）。

## 变体与关联

- S2-045 为同一 CVE 的请求头 `Content-Type` 入口，检测工具通常同时覆盖；见 [[web-java-framework-struts2-ognl-waf-bypass-dollar-brace-plus-concat]]（其中记录了对 S2-045 载荷的 WAF 绕过手法，字符串拼接拆分等技巧对 S2-046 的 OGNL 部分同样适用）。
- S2-016 旧版本 OGNL RCE 见 [[web-java-framework-struts2-s2-016-legacy-version-ognl-rce]]。
- 上传点本身的其他利用（文件名参数覆盖、路径穿越）见 [[web-java-framework-struts2-s2-066-upload-filename-param-override]]、[[web-java-framework-struts2-s2-067-ognl-upload-filename-bypass]]，与本卡的 RCE 入口不同。

## 检测与防御

- 升级 Struts2 到不受 CVE-2017-5638 影响的版本，或移除/替换 Jakarta Multipart 解析器；无法升级时在 WAF 对 multipart 分片头中的 `%{`、OGNL 关键类名做检测。
- 日志中关注：`Content-Length` 与实际 body 严重不符的上传请求、`Content-Disposition`/`filename` 中出现 `%{`、`#context`、`OgnlContext`、`addHeader(` 等特征的请求。
- 限制上传端点仅对已认证用户开放，并对解析异常返回统一错误页，避免异常消息回灌渲染路径。
