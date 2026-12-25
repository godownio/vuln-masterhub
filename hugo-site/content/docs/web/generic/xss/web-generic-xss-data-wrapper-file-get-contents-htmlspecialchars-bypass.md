---
id: web-generic-xss-data-wrapper-file-get-contents-htmlspecialchars-bypass
title: file_get_contents(用户可控 url) 回显 + data:// 伪协议：绕过此前 htmlspecialchars 的转义，base64 载荷直接输出未转义 script 触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: data-wrapper-file-get-contents-xss-htmlspecialchars-bypass
tags:
- xss
- php
- data-wrapper
- file-get-contents
- htmlspecialchars
- base64
- bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:49:17+08:00'
  notes: 已对照原文及 9 张截图逐张核对：getnote.php 的 echo urldecode(file_get_contents($_GET['url']))、upnote.php 的 htmlspecialchars 存 url.txt、data://text/plain;base64 载荷 JTNDc2NyaXB0JTNFYWxlcnQlMjgxJTI5JTNDL3NjcmlwdCUzRQ==（base64 解码为 URL 编码的 <script>alert(1)</script>，urldecode 后还原）与 08/09 弹窗截图一致；卡片的『先 URL 编码再 base64』编码细节正确，并注明无 urldecode 时直接 base64 的变体。原文 CSP nonce 补全与 prefetch/dns-prefetch 段已被既有卡覆盖（作者 skipped 说明成立），data:// 段单独立卡。dedup 非自身候选均 new（filter-var javascript scheme、htmlspecialchars 单引号属性、SSRF data-wrapper 域名允许列表等），无同链；dup-scan 无涉及 pair。
url: /docs/web/generic/xss/web-generic-xss-data-wrapper-file-get-contents-htmlspecialchars-bypass/
draft: false
kb_aliases:
- data:// 触发 XSS
- data 伪协议 XSS
- data:/text/plain;base64 XSS
- htmlspecialchars 绕过 data://
- file_get_contents data wrapper 输出 XSS
---

## 一句话结论

当 PHP 页面把用户可控的 `url` 参数直接交给 `file_get_contents($url)` 并把返回内容原样 echo 进 HTML（典型：先把输入 `htmlspecialchars()` 转义存文件，再读文件回显）时，传入 `url=data://text/plain;base64,<base64(<script>...</script>)>` 即可让 `data://` 伪协议解码出未转义的原始 HTML/JS，绕过先前对输入的 `htmlspecialchars` 转义并触发 XSS。

## 原理

- **数据来源旁路**：应用以为“存文件时已 htmlspecialchars 转义 ⇒ 回显安全”，但 `getnote.php` 里实际是 `echo "<p>".urldecode(file_get_contents($_GET['url']))."</p>"`，读的是请求方给的任意 URL。
- **data:// 伪协议**：PHP 的 data 流封装器（PHP 5.2+，受 `allow_url_fopen` 管理）把 `data://text/plain;base64,<BASE64>` 中的 base64 解码后作为文件内容返回；这段内容没有经过任何 `htmlspecialchars`，可直接是 `<script>alert(1)</script>`（即把 `<script>alert(1)</script>` 的 base64 一并放进 URL）。
- **编码细节**：示例用 `JTNDc2NyaXB0JTNFYWxlcnQlMjgxJTI5JTNDL3NjcmlwdCUzRQ==`（这是对 `<script>alert(1)</script>` 再做一次 URL 编码后的字符串的 base64；配合代码里 `urldecode(file_get_contents($url))` 还原为原始 `<script>alert(1)</script>`），echo 进 `<p>` 后浏览器把它当 HTML 执行。
- **为什么成立**：转义发生在“入库存文件”这条数据流上，而 XSS 发生的数据流是 `url` 参数 → `file_get_contents` → echo；两条数据流互不相交，只要 `url` 可控且允许 data 协议，转义就被完全绕开。

## 触发条件

- 输出点：PHP 把 `file_get_contents($url)`（或类似读 URL 的函数）的返回值原样 echo 进 HTML；
- `url` 参数用户可控，未做协议白名单（未禁止 `data:`）；
- PHP 环境 `allow_url_fopen=On`（data 封装器可用）；
- 即便输入在保存时经过 `htmlspecialchars()` 也无济于事（转义作用于另一条数据流）。

## 利用步骤

1. 观察回显逻辑：如 `getnote.php?url=url.txt` 页面把文件内容放进 `<p>` 里；提交 `<script>alert(1)</script>` 后发现被 `htmlspecialchars` 转义（`&lt;script&gt;…`）不弹窗。
2. 注意到读文件参数是 `url=` 且用 `file_get_contents($url)`，尝试 `url=data://text/plain;base64,...`。
3. 将 `<script>alert(1)</script>` 先 URL 编码再 base64（或直接 base64 原始脚本，视有没有 urldecode）后放入 payload。
4. 访问 `getnote.php?url=data://text/plain;base64,<payload>`，页面弹窗即成功。

## PoC

```text
# 原始输入 <script>alert(1)</script> 被 htmlspecialchars 存成 &lt;script&gt;alert(1)&lt;/script&gt;（不触发）
# 改走 data:// 伪协议（对 <script>alert(1)</script> URL 编码后 base64）：
GET /getnote.php?url=data://text/plain;base64,JTNDc2NyaXB0JTNFYWxlcnQlMjgxJTI5JTNDL3NjcmlwdCUzRQ== HTTP/1.1
Host: target
```

```php
// 本例最小复现代码
// upnote.php: file_put_contents('url.txt', htmlspecialchars($_POST['note']));
// getnote.php: echo "<p>".urldecode(file_get_contents($_GET['url']))."</p>";
```

## 变体与关联

- 变体：没有 `urldecode` 时直接 `base64_encode('<script>alert(1)</script>')`（不经 URL 编码）即可；也可用 `data://text/plain,<直接 HTML>`。
- 关联：[[web-php-file-inclusion-data-base64-keyword-waf-bypass]]（data:// base64 用于 include 执行 PHP 的同类伪协议手法）；[[web-php-file-inclusion-data-wrapper-short-tag-rce]]（data:// + PHP 短标签 LFI RCE）。
- 关联：[[web-generic-xss-filter-var-validate-url-javascript-scheme]]（另一类“校验后仍可绕”的 URL 协议 XSS）。

## 检测与防御

- 检测：请求参数中出现 `data://`/`data:`、`php://`、`file://` 等伪协议；`file_get_contents` 调用带用户可控 URL 的代码审计特征。
- 防御：`file_get_contents` 等函数不要接受用户 URL；必须允许时用协议白名单（只放行 http/https 并防 SSRF）或改为固定路径+白名单文件；输出端仍按 HTML 上下文统一转义（不能把转义放在“另一条数据流”上）；必要时关闭 `allow_url_fopen`。
