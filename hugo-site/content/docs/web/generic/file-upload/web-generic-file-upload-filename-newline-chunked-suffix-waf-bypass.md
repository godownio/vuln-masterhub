---
id: web-generic-file-upload-filename-newline-chunked-suffix-waf-bypass
title: multipart filename 内嵌换行 + chunked 传输：WAF 后缀检测失效，后端归一化后落盘 .php
type: scenario
domain: web
path: web/generic/file-upload
technique: multipart-filename-parser-differential
tags:
- web
- file-upload
- waf-bypass
- multipart
- parser-differential
- filename-parsing
- chunked
- php
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V880
  verified_at: '2026-11-17T00:38:45+08:00'
  notes: '已对照原文与17张图核对；filename换行+chunked过云WAF后缀检测、直连源站仅换行即可，与截图一致（chunked 200返回php路径、换行请求461）；已修正后端环境为PHP 5.6.31/nginx（原写PHP/Apache与截图Server: nginx不符）；后端剥离换行还原2.php为原文观察；未复现'
url: /docs/web/generic/file-upload/web-generic-file-upload-filename-newline-chunked-suffix-waf-bypass/
draft: false
kb_aliases:
- filename 换行绕过后缀检测
- 文件名插换行 + chunked 上传
- multipart filename CRLF 解析差异
---

## 一句话结论

在 multipart 的 filename 值中直接插入换行（如 `filename="2.p\nh\np"`），并可按需配合 `Transfer-Encoding: chunked` 发送，WAF 按行/按明文解析时取不到完整的 .php 后缀而放行；后端解析器去掉换行后还原出 2.php 落盘。直连源站时仅保留换行（不用 chunk）也能过本地防火墙的后缀检测。

## 原理

- WAF 与后端各用一套 multipart 解析器。WAF 通常逐行读取头部、以行为边界解析 `Content-Disposition`，filename 值里出现裸换行后，其看到的文件名在第一处换行处截断（如只看到 `2.p`），后缀判定不是 .php，放行。
- 后端解析器（文章环境实测：PHP 5.6.31、响应 Server: nginx）会清理 filename 中的控制字符/换行，拼回完整文件名 `2.php` 落盘，于是"WAF 看到的文件名"与"实际落盘名"不一致。
- `Transfer-Encoding: chunked` 让部分云 WAF 无法重组出完整的 multipart 边界与文件 part，后缀检查进一步失效；但 chunk 不是必需项——直连源站时仅靠 filename 换行即可绕过源站侧本地防火墙的后缀检测。
- 文章还观察到该 WAF 的内容检测规则是「同时出现 `<?` 与 `(` 才拦截」，属于特定设备的行为特征，但当时未找到不含这两个符号的可用 WebShell，未形成完整绕过，故此处不作为独立手法。

## 触发条件

- 上传点使用标准 multipart/form-data，前置 WAF 自行解析 filename 后缀做判断。
- 后端解析器会把 filename 中的换行归一化/剥离并保留其后字符（文章环境 PHP 5.6.31 / nginx 实测成立）。
- 经云 WAF 时其不重组 chunked 请求体，或采用 chunked 后其 multipart 解析失败而放行。
- 上传目录允许 .php 解析（文章环境上传后可直接访问执行）。

## 利用步骤

1. 先正常上传 `2.php`，确认被 WAF 拦截（返回 461 Blocked by Cloud WAF）。
2. 在 Burp 中把 `filename="2.php"` 改为引号内直接换行：`filename="2.p<换行>h<换行>p"`。
3. 若请求经过云 WAF 仍被拦，打开 chunked 编码（`Transfer-Encoding: chunked`），让 body 分块发送，使 WAF 无法按完整 multipart 解析。
4. 发送上传请求，观察返回 200 与响应中的上传路径（形如 `/imgextra/20210910/<hash>.php`）。
5. 访问该路径，确认文件按 .php 解析执行（文章以 phpinfo 验证成功）。

## PoC

原始请求关键片段（Burp 中 filename 引号内是真实换行字节）：

```http
POST /admin/user/update.html HTTP/1.1
Host: <源站IP或域名>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryX
Transfer-Encoding: chunked

----WebKitFormBoundaryX
Content-Disposition: form-data; name="Filedata"; filename="2.p
h
p"
Content-Type: image/jpeg

<?=phpinfo();?>
----WebKitFormBoundaryX--
```

说明：直连源站（已绕过云 WAF）时代码中可去掉 `Transfer-Encoding: chunked`，仅保留 filename 换行；经云 WAF 时两者同时使用。

## 变体与关联

- 换行可换成多处插入、与其他 filename 变形（多余双引号、等号后空格、重复 file part 等）组合尝试，取决于 WAF 的解析实现。
- 与「雷池 WAF 畸形 filename/重复 file part」「filename 尾部斜杠」「重复 Content-Disposition」等卡片同属 filename 解析差异家族，本条变形是换行注入 + chunked 不解包，失败时可换其他变形。
- 与「非标准上传格式」卡片互补：那条让 WAF 完全看不到 multipart，本条让 WAF 看到被截断的文件名。
- 边界：WAF 若完整重组 chunked body 并把 filename 做控制字符清洗后再判后缀，则失效；后端若拒绝含控制字符的文件名也不成立。

## 检测与防御

- WAF/网关：完整重组 chunked 请求体后再解析 multipart；对 filename 先做规范化（剥离 CR/LF 与控制字符）再判后缀，避免按行截断。
- 后端：拒绝 filename 中含 CR/LF 等控制字符的上传请求；上传目录禁止脚本执行（独立域名/对象存储）。
- 检测：multipart 头部出现裸换行、filename 含控制字符、chunked 上传请求，应作为异常上传特征告警。
