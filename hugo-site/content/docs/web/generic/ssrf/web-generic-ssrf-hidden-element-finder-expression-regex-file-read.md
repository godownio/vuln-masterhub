---
id: web-generic-ssrf-hidden-element-finder-expression-regex-file-read
title: hidden 元素搜索工具 SSRF：expression 正则参数可控（默认匹配 hidden 标签），先用默认匹配发现隐藏的 flag 文件路径，再 file:// 读该文件并改 /前缀.*/ 正则直接回显
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-url-fetch-expression-regex-file-read
tags:
- ssrf
- file-read
- regex
- expression
- hidden-element
- file-scheme
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:11:40+08:00'
  notes: 已对照原文核对（图11/12/13/14）：首页混淆 JS 解出 expression 字段默认正则 /<[^<>]{1,}hidden[^<>]{1,}>/、index.php?target=...&expression=...、默认匹配抓首页输出 <a href="/var/www/html/flag.txt" hidden> 泄露路径、target=file:///var/www/html/flag.txt 无输出、expression 改 /flag.*/ 回显 flag 均与原文一致；原文前缀已脱敏为 flag；未实测。
url: /docs/web/generic/ssrf/web-generic-ssrf-hidden-element-finder-expression-regex-file-read/
draft: false
kb_aliases:
- Find hidden elements (URL) SSRF
- expression 正则 SSRF 回显
- hidden 元素搜索 正则可控
- URL 抓取工具正则回显 flag
- file:// flag.txt expression /flag.*/
---

## 一句话结论

一个「找网页 hidden 元素」的工具（`index.php?target=<URL>&expression=<正则>`，服务端抓取 target 内容后按 expression 正则匹配片段回显，默认 `/<[^<>]{1,}hidden[^<>]{1,}>/`）里 target 不限协议，可 SSRF：先用默认表达式抓首页，输出中藏着 `<a href="/var/www/html/flag.txt" hidden>` 泄露 flag 路径；再 `target=file:///var/www/html/flag.txt` 并把 expression 改成 `/flag.*/`（匹配已知 flag 前缀），flag 行被当「匹配到的元素」直接回显。

## 原理

- **功能与参数**：前端 `Find hidden elements (URL)`，页面用 `index.php?target=<url>` 请求服务端抓取；首页混淆 JS 解出来后可见 `expression` 输入框 placeholder 就是默认正则 `/<[^<>]{1,}hidden[^<>]{1,}>/`，即服务端用用户可控正则（expression）匹配抓取内容并输出匹配片段。
- **SSRF**：`target` 未做 scheme/内网校验，`target=http://127.0.0.1/` 的结果与直接访问一致，证明服务端在抓取。
- **一条 hidden 泄露路径**：首页 HTML 里有一个隐藏链接 `<a href="/var/www/html/flag.txt" hidden >`；默认 expression（找含 hidden 的标签）把它原样输出，等于免费给了本地文件路径。
- **正则可控 → 任意内容回显**：`target=file:///var/www/html/flag.txt` 直接读本地文件（file:// 包装器可用），默认表达式在 flag 文本里匹配不到「hidden 元素」所以无输出；把 expression 设为 `/flag.*/`（已知 flag 前缀），正则在文件内容里命中 flag 所在行并被输出。把「按 hidden 找标签」变成「按任意规则 grep 本地文件」。
- **为什么能成立**：正则参数由用户控制且未锚定到 HTML 语义；输出直接回显匹配结果；file:// 读到的纯文本也能被同一 preg 逻辑匹配。

## 触发条件

- 存在「服务器替你抓取 URL 并按用户参数匹配/筛选输出」的功能（爬虫、元素查找、预览等）；
- target 允许 `file://` 或至少允许内网地址（SSRF）；
- 匹配规则/正则用户可控，且结果回显；
- 知道目标文件路径（本例由默认 hidden 匹配泄露）与内容前缀（flag 格式）。

## 利用步骤

1. 读前端 JS（含 _0x 数组混淆，可手工还原）：找到 `target` 与 `expression` 两个参数及默认正则 `/<[^<>]{1,}hidden[^<>]{1,}>/`。
2. `index.php?target=http://127.0.0.1/` 验证 SSRF；查看输出确认工具返回的是匹配到的 HTML 片段。
3. 用默认 expression 抓目标首页，输出中出现隐藏元素（如 `<a href="/var/www/html/flag.txt" hidden >`）→ 得到 flag 文件路径。
4. `target=file:///var/www/html/flag.txt`（无输出，说明默认正则不匹配）。
5. 追加 `expression=/flag.*/`（或 `/(.*)/` 之类）→ 回显 flag。
6. 若输出被 HTML 转义，从响应源码里取。

## PoC

```text
GET /index.php?target=http%3A%2F%2F127.0.0.1%2F                       -> SSRF 成立，输出 hidden 元素
GET /index.php?target=file%3A%2F%2F%2Fvar%2Fwww%2Fhtml%2Fflag.txt
    &expression=/flag.*/
-> 响应中回显 flag（原文为具体 flag 格式，前缀已脱敏为 flag）
```

说明：仅用于授权测试/竞赛环境；`flag` 为示例前缀，按题目 flag 格式替换。

## 变体与关联

- 关联 [[web-generic-ssrf-taocms-spider-front-url-regex-output-file-read]]：同为「SSRF 抓取 + 用户可控正则决定回显」；那条是 TaoCMS 后台采集（titlepreg 设 `(.*)`、file:// 末尾 ?/# 截断拼接页码），本卡是「hidden 元素搜索」工具 + expression 正则 + 默认匹配泄露 flag 路径。
- 关联 [[ctf-web-x-client-ip-loopback-admin-url-file-scheme-ssrf]]：url=file:// 参数 SSRF 读本地源码/flag。
- 关联 [[web-generic-ssrf-taocms-spider-front-url-regex-output-file-read]] 之外，可参考 web/generic/ssrf 层的其它 file:// 读文件卡。
- 变体：expression 设 `/(.*)/` 或空/宽正则全量回显；file:// 不可用时退回 http://127.0.0.1 探测内网管理接口。
- 边界：抓取端封禁 file:///内网、正则被转义或固定、无回显时需换 oracle。

## 检测与防御

- 防御：URL 抓取只允许 http/https 并校验目标 IP（禁内网/回环/链路本地）；禁用 file:// 等包装器；正则/表达式参数不做用户可控或限制语法与长度；回显做 HTML 转义；敏感文件不放在 Web 可读路径，避免在页面留 hidden 链接泄露路径。
- 检测：target 参数出现 file://、gopher://、127.0.0.1、内网 IP；expression 参数出现宽泛正则。
- 分析侧：先解前端混淆拿默认参数名/默认正则，再验证 SSRF，最后用可控正则把「筛选」变成「grep」。
