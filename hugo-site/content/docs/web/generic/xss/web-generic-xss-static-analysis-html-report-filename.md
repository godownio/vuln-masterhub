---
id: web-generic-xss-static-analysis-html-report-filename
title: 静态分析 HTML 报告 XSS：把 <img src=x onerror=...> 写进源码文件名，RATS 生成 HTML 报告原样列出文件名即在审计方浏览器执行脚本
type: scenario
domain: web
path: web/generic/xss
technique: sast-html-report-filename-html-injection-xss
tags:
- xss
- static-analysis
- rats
- html-report
- filename
- non-http-input
- supply-chain
- security-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:44:32+08:00'
  notes: 已对照原文全文与截图核对：图05 touch '<img src=x onerror="javascript:alert(String.fromCharCode(88,83,83));">foo.cpp'、同目录文件名变体与 ./static_code_analysis/rats-2.4/rats --html '/home/nitr0us/A_src' > ~/rats_xss.html 与卡片一致；图06 Firefox file:///C:/Users/nitr0us/Downloads/rats_xss.html 显示 Entries in perl 33/ruby 46/python 62/c 334/php 55、Analyzing /home/nitr0us/A_src/6.cpp 等并弹窗 XSS，与卡片一致；原文未给出受影响版本（仅称 2013-12 停止更新），未设 affected_versions
url: /docs/web/generic/xss/web-generic-xss-static-analysis-html-report-filename/
draft: false
kb_aliases:
- RATS XSS
- 静态分析报告 XSS
- 源码文件名 XSS
- 文件名 HTML 注入
- 安全审计报告 XSS
- rats --html
- 代码审计 文件名 XSS
---

## 一句话结论

RATS（Rough Auditing Tool for Security，CERN 的静态代码分析工具）接收源码文件夹并生成 HTML 分析报告，报告里原样列出被分析文件的文件名；文件名是攻击者可控的非 HTTP 输入——在源码目录里放一个名为 `<img src=x onerror="javascript:alert(String.fromCharCode(88,83,83));">foo.cpp` 的文件，审计人员用 RATS 扫描并在浏览器打开 HTML 报告，文件名被当 HTML 解析即弹出 `XSS`。

## 原理

- **RATS 的工作方式**：接收一个包含源代码的文件夹，为每种语言（图: Entries in perl database: 33 / ruby 46 / python 62 / c 334 / php 55）扫描后输出分析结果 HTML 报告，其中逐行列出被分析文件的文件名/路径（截图为 `Analyzing /home/nitr0us/A_src/6.cpp ...`）。
- **文件名作为可控输入**：源码仓库/压缩包/文件系统的文件名由提交者决定；Linux 文件名除 `/` 与 NUL 外几乎任意字节都合法，`<img src=x onerror="...">foo.cpp` 可正常 `touch` 创建并随代码提交/被审计。
- **未转义渲染**：RATS 输出 HTML 报告时把文件名直接拼进 HTML、未做 HTML 编码。截图演示：`touch '<img src=x onerror="javascript:alert(String.fromCharCode(88,83,83));">foo.cpp'` 创建恶意文件名（目录里还可见 `javascript:alert` 等变体），执行 `./static_code_analysis/rats-2.4/rats --html '/home/nitr0us/A_src' > ~/rats_xss.html`，Firefox 打开 `file:///C:/Users/nitr0us/Downloads/rats_xss.html` 时弹出 `XSS`（`String.fromCharCode(88,83,83)` = "XSS"）。
- **攻击场景（针对审计人员/供应链）**：原文作者说"如果我是一名开发人员，并且知道自己 repos 中的代码会进行安全审查，我肯定会在文件名中加入相关代码来搞安全审计人员"——攻击者向待审仓库注入恶意文件名，审计/审查人员打开 HTML 报告即中招，脚本可窃取审计机上的会话 cookie，或以审计方身份进一步操作。
- **同类面**：凡是"扫描不可信源码树 → 生成 HTML 报告/页面且未转义文件名、路径、代码片段、规则命中行"的 SAST/代码审查/覆盖率工具都存在同型风险；文件名、路径、代码片段、注释、规则名都可能成为输入。

## 触发条件

- 审计/审查方使用 RATS 或同类生成 HTML 报告的静态分析工具扫描攻击者可影响文件名的源码目录。
- 报告以浏览器打开（原文为 Firefox 本地 `file://` 打开生成的 HTML）。
- 工具未对文件名（及路径/代码片段）做 HTML 转义；RATS 自 2013-12 停止更新（原文未给具体受影响版本）。
- 被审源码来自不受信来源（外部提交、开源仓库、供应商代码、PR 等）。

## 利用步骤

1. 在待审源码目录/仓库里创建带 HTML 的文件名：`touch '<img src=x onerror="javascript:alert(String.fromCharCode(88,83,83));">foo.cpp'`（可混在普通源码文件中一并提交）。
2. 审计方运行 RATS 生成 HTML 报告：`./static_code_analysis/rats-2.4/rats --html '/home/nitr0us/A_src' > ~/rats_xss.html`。
3. 审计方在浏览器打开 `rats_xss.html`：报告列表中输出该文件名，`<img src=x onerror=...>` 被解析、图片加载失败触发 onerror → 弹窗 `XSS`。
4. 实战把 `alert(...)` 换成窃取审计机 cookie/会话或以审计方身份发请求的脚本。
5. 文件名变体：`<img src="javascript:alert(\"XSS\");">foo.cpp`、`<img src=x onerror="javascript:alert("XSS");">foo.cpp` 等（截图中同目录可见）。

## PoC

```bash
# 1) 在待审源码目录中创建恶意文件名
touch '<img src=x onerror="javascript:alert(String.fromCharCode(88,83,83));">foo.cpp'

# 2) 审计方用 RATS 扫描并输出 HTML 报告
./static_code_analysis/rats-2.4/rats --html '/home/nitr0us/A_src' > ~/rats_xss.html

# 3) 浏览器打开 ~/rats_xss.html → Analyzing 列表中的文件名触发 onerror → 弹窗 XSS
```

## 变体与关联

- **同文章其它非 HTTP 输入 XSS**：PowerDNS Recursor QNAME（`web-generic-xss-powerdns-recursor-query-name-webui`）；X.509 证书字段 → SSL 检测服务（`web-generic-xss-x509-certificate-field-ssl-checker`）。
- **文件名 XSS 相关**：`web-generic-xss-upload-filename-stored`（上传附件文件名展示型存储 XSS）、`web-generic-xss-wordpress-upload-error-filename-reflected-text-html`。
- **同类报告**：其它 SAST/代码审查 UI/覆盖率报告把文件名、路径、代码行直接拼进 HTML 的场景；修复为符合上下文的输出编码。
- **防御**：文件名/路径/代码片段做 HTML 转义（如 `html.escape`）或用 textContent 写入；报告可先输出纯文本/JSON；CSP 禁内联脚本。

## 检测与防御

- **检测**：源码树/PR 中出现含 `<`、`>`、引号、`onerror`、`script` 等 HTML/JS 字符的文件名（Linux/Git 合法，提交时 CI 或预提交钩子可检测）；审计报告 DOM 中出现异常 `img`/`svg` 标签。
- **防御**：生成 HTML 报告前对所有不可信字段做 HTML 编码；浏览器侧对报告页加 CSP；不在带敏感会话的浏览器打开不可信报告（隔离环境/禁 JS）。
- **响应**：发现带 HTML 标签的文件名即按可疑供应链投毒/社工审计人员处置；RATS 早已停更（2013-12），应改用活跃维护并正确转义的 SAST 工具。
