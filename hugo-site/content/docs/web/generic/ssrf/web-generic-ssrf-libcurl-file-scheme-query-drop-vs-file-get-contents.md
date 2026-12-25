---
id: web-generic-ssrf-libcurl-file-scheme-query-drop-vs-file-get-contents
title: libcurl 重建 file:// URL 时丢弃 query/fragment：追加后缀的下载点用 file:///flag.php?.jpg 仍读 flag.php，而 file_get_contents 同 payload 失败
type: scenario
domain: web
path: web/generic/ssrf
technique: libcurl-file-scheme-query-drop-vs-php-stream-wrapper
tags:
- web
- ssrf
- php
- curl
- libcurl
- file-read
- file-scheme
- suffix-bypass
- parsing-differential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:25:03+08:00'
  notes: 已对照原文全文与全部18张图核对；libcurl urlapi.c重建file URL只拼path与fragment丢弃query、file_connect用state.up.path、file_get_contents把问号当文件名的解析差异与图02/03/04/12/17一致；与既有Windows pathinfo后缀卡同族但证据互补，保留
url: /docs/web/generic/ssrf/web-generic-ssrf-libcurl-file-scheme-query-drop-vs-file-get-contents/
draft: false
kb_aliases:
- curl 与 file_get_contents 解析差异
- file:// 后缀截断
- file:///flag.php?.jpg
- 追加 .jpg 后缀绕过
- libcurl 忽略 query
- PHP file 包装器不丢 query
---

## 一句话结论

下载/抓取功能在用户 URL 后强制追加后缀（如 `.jpg`）时，若用 curl 抓取且允许 `file://`，可把 URL 写成 `file:///flag.php?.jpg`：libcurl 重建 file:// URL 时只拼接 path 与 fragment、丢弃 query，实际读取的是 `flag.php`；而 PHP `file_get_contents` 的 file 包装器会把 `?` 之后的字符当作文件名的一部分，同样的 payload 直接打开失败——两者行为相反，可据此判断实现方式并选择绕过路径。

## 原理

- **PHP file_get_contents 走 Stream Wrapper**：`file_get_contents` 经 `php_stream_open_wrapper_ex` → `php_stream_locate_url_wrapper` 解析协议；`file://` 要求 `file:///` 绝对路径形式（源码判断 `path[n+3] != '/'`），随后交给 plain files wrapper 按路径打开。它不对路径中的 `?`/`#` 做 URL 语义处理，`file:///flag.php?#123` 会被当作名为 `flag.php?#123` 的文件，`failed to open stream`。
- **libcurl 重建 file:// URL 时丢掉 query**：`curl_easy_setopt(CURLOPT_URL)` 只做字符串保存；真正解析时 `lib/urlapi.c` 的 `curl_url_get(CURLUPART_URL)` 对 file scheme 用 `aprintf("file://%s%s%s", u->path, u->fragment ? "#" : "", u->fragment ?: "")` 重新拼接——只含 path 与 fragment，**query 不在拼接项里**；`file_connect` 最终使用 `data->state.up.path` 打开文件。因此 `file:///flag.php?.jpg` 中的 `?.jpg` 被解析为 query 并丢弃，实际打开 `/flag.php`。
- **与追加后缀逻辑的相互作用**：代码把用户输入拼上 `.jpg` 再交给 curl 时，用户只需让原始输入以 `?` 结尾，拼接结果即为 `file:///flag.php?.jpg`；白名单看到的后缀仍是 `jpg`，而 curl 读取的目标是 `flag.php`。
- **为什么 file_get_contents 不行**：它按字面路径打开，`?` 之后不是 URL 语义而是文件名字符，同一 payload 失败；这也是审计时区分两条实现路径的依据。
- **版本/平台差异**：该行为来自 libcurl 的 URL 解析实现，随版本变化。原文在 macOS 上重编译 PHP 7.2 + libcurl 7.68.0 实测读取成功；既有验证记录中 macOS libcurl 7.52.1 未复现同类绕过，说明依赖 libcurl 版本而非仅 Windows。

## 触发条件

- PHP 下载/抓取/SSRF 功能使用 curl 抓取用户 URL（不是 file_get_contents），并在用户输入后追加后缀（扩展名白名单、强制 `.jpg` 等）。
- curl 允许 `file://` 协议（未收窄 `CURLOPT_PROTOCOLS`）。
- 目标文件对运行用户可读，且应用有回显或落盘回读能力。
- 目标 libcurl 版本存在"file:// 丢弃 query/fragment"的解析行为（原文 7.68.0 可用；7.52.1 未复现，需实测）。

## 利用步骤

1. 判断抓取实现：构造 `file:///目标路径?.jpg` 观察是否读到内容；若失败再试 `#.jpg`，并对比是否像 file_get_contents 一样把 `?` 当文件名（报错信息含完整 `?` 串）。
2. 确认追加后缀的位置：若代码为 `$url . '.jpg'`，用户输入以 `?`（或 `#`）结尾即可让后缀落入 query/fragment。
3. 提交 `file:///flag.php?.jpg` 读取目标文件；路径按需替换为配置文件、SSH 私钥等。
4. 若 `?`/`#` 被过滤，可用 URL 编码 `%3f`/`%23`（服务端解码后再拼接）。
5. 有回显直接读取；无回显时配合落盘下载或错误信息外带。

## PoC

```php
// 抓取实现（curl）：$file = $url . '.jpg'
// 输入 url=file:///flag.php?
// 实际请求：file:///flag.php?.jpg → libcurl 丢弃 ?.jpg，读取 /flag.php
```

```text
file_get_contents('file:///flag.php?.jpg');
// Warning: file_get_contents(file:///flag.php?.jpg): failed to open stream:
// No such file or directory   （? 之后被当作文件名）
```

## 变体与关联

- Windows + pathinfo 扩展名白名单的同类利用，见 [[web-generic-ssrf-curl-pathinfo-extension-windows-fragment-query-bypass]]；本卡补充其跨平台/版本行为与 file_get_contents 对照。
- Java 侧同类"fragment 截断后缀白名单"，见 [[web-generic-ssrf-java-file-url-fragment-suffix-avatar-read]]。
- 302 换协议绕过后缀白名单，见 [[web-generic-ssrf-curl-redirect-protocol-surface-suffix-whitelist-bypass]]。

## 检测与防御

- 抓取前用 `parse_url` 拆出 scheme/host/path，仅对 path 做扩展名校验并规范化；拒绝 file/scp 等本地协议（`CURLOPT_PROTOCOLS` 只留 HTTP/HTTPS）。
- 追加后缀只应作用于 path 部分，不要直接拼接完整 URL 字符串。
- 不要用 file_get_contents 与 curl 混合作双重判断来"兜底"，二者解析差异本身就是绕过面。
- 检测参数中出现 `file://`、`%3f`、`%23`、`?.jpg`、`#.jpg` 等组合。
