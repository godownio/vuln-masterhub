---
id: web-generic-ssrf-php-compress-zlib-data-wrapper-userinfo-host-bypass
title: PHP URL 校验 SSRF 绕过：compress.zlib://data:@127.0.0.1/plain;base64 嵌套 wrapper，userinfo 满足 host 校验并返回任意内容
type: scenario
domain: web
path: web/generic/ssrf
technique: php-compress-zlib-data-wrapper-nested-userinfo-bypass
tags:
- php
- ssrf
- wrapper
- compress-zlib
- data-uri
- filter-var
- parse-url
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1207
  verified_at: '2026-12-14T02:40:47+08:00'
  notes: 已对照原文正文核对：filter_var/parse_url host校验与黑名单代码、compress.zlib://data:@127.0.0.1 嵌套wrapper payload与原文exp一致；原文图片为外链未随文提供，未能读图；已修正关联卡链接为实际存在的四字符命令卡
url: /docs/web/generic/ssrf/web-generic-ssrf-php-compress-zlib-data-wrapper-userinfo-host-bypass/
draft: false
kb_aliases:
- compress.zlib://data: null
- PHP wrapper 嵌套绕过
- filter_var SSRF 绕过
- parse_url host 校验绕过
- data:// 黑名单绕过
- userinfo 混淆 host
---

## 一句话结论

当 PHP 端点用 `filter_var($url, FILTER_VALIDATE_URL)` 与 `parse_url($url)['host']` 做校验、并黑名单 `data://`、`&`、`|`、`./` 后调用 `file_get_contents($url)` 时，可构造 `compress.zlib://data:@127.0.0.1/plain;base64,<base64>`：`@` 前是 userinfo `data:`、host 为 `127.0.0.1` 通过校验，而 `compress.zlib://` 嵌套 `data:` wrapper，使读取结果变成攻击者 base64 指定的任意内容（原文中为 ≤4 字符命令，随后交给 `exec`）。

## 原理

- **校验只看 URL 语法**：`FILTER_VALIDATE_URL` 只判断整体是否是合法 URL；`compress.zlib://data:@127.0.0.1/plain;base64,...` 语法合法，且 `compress.zlib` 不在黑名单（黑名单拦的是 `data://` 字面、`&`、`|`、`./`）。
- **userinfo 混淆 host**：`parse_url` 对 `compress.zlib://data:@127.0.0.1/plain;base64,...` 的解析是 scheme=`compress.zlib`、user=`data:`、host=`127.0.0.1`、path=`/plain;base64,...`。`data:` 被当作 userinfo（`@` 之前的用户信息），因此 host 以 `127.0.0.1` 结尾的正则通过，同时 `data://` 黑名单匹配不到。
- **嵌套 wrapper**：PHP 的 `compress.zlib://` 支持嵌套其他 wrapper——它去掉自身前缀后打开 `data:...`；zlib 读取对非 gzip 数据按原样返回（gzread 可透明读未压缩数据），所以 `file_get_contents` 返回 `data:` 里 base64 解码后的任意字节。
- **黑名单字符规避**：base64 字符集不含 `&`、`|`、`.`、`/`（标准 base64 含 `/` 与 `+`，需按目标正则核对；原文 payload 未触发拦截），整条 URL 不含被禁子串。
- **后续利用**：原文把读取结果限制为 ≤4 字符再 `exec`，与“4 字符命令拼接”手法配合即可执行任意命令；更一般地，该原语是“绕过 URL 校验让服务端读取攻击者指定内容”，可用于 SSRF/任意内容注入。

## 触发条件

- PHP 端点把用户输入当 URL，经 `filter_var` 与 `parse_url` host 校验后 `file_get_contents`/`fopen` 读取。
- 黑名单未拦截 `compress.zlib` 或嵌套 wrapper，且 host 校验是后缀/正则匹配而非精确解析。
- `allow_url_fopen=On`、zlib wrapper 可用（默认开启）。
- 若读取结果进入 `exec` 等 sink，可进一步命令执行；否则该原语为任意内容读取/SSRF 前置。

## 利用步骤

1. 确认校验链：`filter_var` 是否通过、`parse_url` 取 host 的方式、黑名单内容。
2. 构造 `compress.zlib://data:@<满足 host 校验的地址>/plain;base64,<base64内容>`；host 填正则要求的地址（如 `127.0.0.1`），userinfo 固定为 `data:`。
3. 把想让 `file_get_contents` 返回的字节做 base64 编码填入；示例为 4 字符 shell 命令。
4. 发送请求，观察返回/后续执行结果；需要不同内容时只改 base64 段与 mediatype。
5. 若目标对路径/字符有额外限制，调整 mediatype（如 `text/plain`）或改用其他可嵌套 wrapper。

## PoC

```text
POST /core/index.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

url=compress.zlib://data:@127.0.0.1/plain;base64,<base64(命令或内容)>
```

对应漏洞代码形态（原文简化）：

```php
$url = $_POST['url'];
if (filter_var($url, FILTER_VALIDATE_URL)) {
    if (preg_match('/(data:\/\/)|(&)|(\|)|(\.\/)/i', $url)) {
        echo "you are hacker";
    } else {
        $res = parse_url($url);
        if (preg_match('/127\.0\.0\.1$/', $res['host'])) {
            $code = file_get_contents($url);
            if (strlen($code) <= 4) {
                @exec($code);
            }
        }
    }
}
```

## 变体与关联

- 变体：其他可嵌套 wrapper（如 `compress.zlib://phar://`、`php://filter/...` 组合）与 userinfo 混淆 host 的技巧，原理相同：让“校验解析”与“实际打开”看到不同的 scheme/host。
- 变体：host 校验若是精确相等，可改用 `@` 前 userinfo 或反斜杠/编码等解析差异（视 PHP 版本）绕过。
- 关联：[[web-php-rce-four-char-command-length-bypass]]——原文用本原语投递 4 字符命令；phar 前缀/嵌套 wrapper 相关卡（`web-php-deserialization-phar-prefix-wrapper-bypass` 等）是同类 wrapper 链思路在反序列化方向的利用。
- 边界：黑名单包含 `compress.zlib`、禁用嵌套 wrapper（`stream_wrapper_unregister`）、关闭 `allow_url_fopen`/zlib、或 host 校验采用完整 URL 解析与精确匹配时不成立。

## 检测与防御

- 防御：不要对用户 URL 只做字符串黑名单；解析后对 scheme 与 host 做白名单（只允许 http/https 与固定域名/IP）。
- 加固：关闭 `allow_url_fopen`，注销不需要的 wrapper（`compress.zlib`、`data`、`phar` 等）；用 curl 并固定协议、禁止重定向。
- 检测：请求参数中出现 `compress.zlib://`、`data:`、`@`、长 base64 串或嵌套 wrapper 特征；服务端对外发起异常请求或读取非预期内容。
