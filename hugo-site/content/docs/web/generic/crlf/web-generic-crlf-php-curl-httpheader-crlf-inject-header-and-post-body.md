---
id: web-generic-crlf-php-curl-httpheader-crlf-inject-header-and-post-body
title: PHP cURL 选项 CRLF 注入：CURLOPT_HTTPHEADER 头值含 %0d%0a 注入任意头，双 CRLF 再注入 Content-Length 与恶意 POST 数据
type: scenario
domain: web
path: web/generic/crlf
technique: php-curl-option-httpheader-crlf-inject-header-and-post-body
tags:
- php
- crlf
- curl
- curlopt-httpheader
- header-injection
- content-length
- request-body
- api
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:38:25+08:00'
  notes: '已对照原文核对：getTrialGroups 读 $_COOKIE[''trialGroups''] 无白名单 → implode 拼入 CURLOPT_HTTPHEADER 的 X-Trial-Groups；cookie %0d%0a 经 PHP URL 解码，单 CRLF 注入 X-Injected: true，双 CRLF + Content-Length: 42 注入 getPrivateData JSON 覆盖原 POST body 的 httpbin 回显与 gencookie.php 输出均与原文一致；CURLOPT_HEADER/COOKIE/RANGE/REFERER/USERAGENT/PROXYHEADER 同类选项列表一致；无比赛名，domain 与 path 一致，原文未标注 PHP/curl 受影响版本。'
url: /docs/web/generic/crlf/web-generic-crlf-php-curl-httpheader-crlf-inject-header-and-post-body/
draft: false
kb_aliases:
- PHP curl CRLF 注入
- CURLOPT_HTTPHEADER 换行注入
- curl 选项 CRLF
- 注入 Content-Length 覆盖 POST 数据
- CRLF Injection Into PHP's cURL Options
---

## 一句话结论

当用户可控数据被拼进 PHP cURL 的 `CURLOPT_HTTPHEADER`（或其他会隐式设置请求头的 cURL 选项）时，PHP cURL 不校验换行、把 CRLF 原样写进请求头：单 CRLF 可注入任意请求头（如 `X-Injected: true`）；更关键的是用 `Content-Length` 头 + 双 CRLF 再注入一段恶意 POST 数据，让服务器只按注入的 Content-Length 读取，从而用恶意 JSON 覆盖程序原本的合法 POST 数据（如把内部 API 的 `getPublicData` 换成 `getPrivateData`）。

## 原理

- 示例代码把 user 可控的 cookie 值拼进 cURL 头：`getTrialGroups()` 读 `$_COOKIE['trialGroups']` 并按逗号分割（无白名单），`curl_setopt($ch, CURLOPT_HTTPHEADER, ["Content-Type: application/json", "X-Trial-Groups: " . implode(",", getTrialGroups())])`。
- PHP 会对 cookie 值做 URL 解码（`%0d%0a` → `\r\n`）；PHP cURL 在写入 `CURLOPT_HTTPHEADER` 的元素时不检查/过滤 CRLF，值被原样拼进请求头。
- 单 CRLF：cookie 里 `A1,B2%0d%0aX-Injected:%20true` 使发往内部 API 的请求多出 `X-Injected: true` 头（httpbin 回显证实）。
- 双 CRLF 注入 POST 数据：
  1. 构造要替换成的 JSON，如 `{"method": "getPrivateData", "params": []}`，记长度 N（字节）；
  2. 在头部值里注入单 CRLF + `Content-Length: N`，再注入 `\r\n\r\n` 后紧跟恶意 JSON；
  3. HTTP 服务器按 Content-Length 只读 N 字节 body（不多读），于是程序原本 POST 的合法 JSON 被丢弃/忽略，内部 API 实际处理攻击者的 JSON。
  - 文中生成 cookie 的脚本：`$payload = "ignore\r\nContent-Length: {$length}\r\n\r\n{$postData}"; echo "trialGroups=".urlencode($payload);`
- 性质：这属于"出站请求构造期"的头/体注入，黑盒很难发现（响应无差异），需白盒审计 `CURLOPT_HTTPHEADER` 是否拼了用户输入。
- 同类会隐式设置请求头、存在同样风险的 cURL 选项：`CURLOPT_HEADER`、`CURLOPT_COOKIE`、`CURLOPT_RANGE`、`CURLOPT_REFERER`、`CURLOPT_USERAGENT`、`CURLOPT_PROXYHEADER`。

## 触发条件

- 应用把用户可控值（如 cookie、参数）拼进 `CURLOPT_HTTPHEADER`（或上述隐式头选项）的值里，且未过滤 `\r`/`\n`（含 URL 解码后的 `%0d%0a`）。
- 攻击者能控制进入该值的原始字节（cookie 会被 PHP 自动 URL 解码，`%0d%0a` 直接可用）。
- 目标是内部/外部 HTTP API，头部值会被后端（按注入的 Content-Length/头部）解析。

## 利用步骤

1. 白盒/黑盒找到拼进 cURL 头的用户可控值（如 `X-Trial-Groups: <cookie>`）。
2. 用 `%0d%0a` 注入测试头（`trialGroups=A1,B2%0d%0aX-Injected:%20true`），观察回显/日志确认注入成功。
3. 构造覆盖 body：`ignore\r\nContent-Length: <N>\r\n\r\n<恶意 JSON>`，其中 N = 恶意 JSON 字节数。
4. `urlencode` 后放进 cookie 发送；服务器按注入 Content-Length 只读恶意 JSON，原合法 POST 数据被忽略 → 可调用内部 API 的其它方法（getPrivateData 等）。

## PoC

```php
<?php
$postData = '{"method": "getPrivateData", "params": []}';
$length = strlen($postData);
$payload = "ignore\r\nContent-Length: {$length}\r\n\r\n{$postData}";
echo "trialGroups=".urlencode($payload);
// trialGroups=ignore%0D%0AContent-Length%3A+42%0D%0A%0D%0A%7B%22method%22%3A+%22getPrivateData%22%2C+%22params%22%3A+%5B%5D%7D
```

```bash
curl -s localhost:1234 -b 'trialGroups=ignore%0d%0aContent-Length:%2042%0d%0a%0d%0a{"method":"getPrivateData","params":[]}'
# 后端回显 data/json 为注入的 getPrivateData 调用
```

## 变体与关联

- 其他隐式设头选项：`CURLOPT_HEADER`、`CURLOPT_COOKIE`、`CURLOPT_RANGE`、`CURLOPT_REFERER`、`CURLOPT_USERAGENT`、`CURLOPT_PROXYHEADER`。
- 同库 CRLF 注入类：`web-generic-crlf-php-fsockopen-host-header-injection`（fsockopen 拼 Host 头）等；本卡是 PHP cURL 选项值这条路径，且卖点是"注入 Content-Length 覆盖 POST body"。
- 变体思路：只注入头（伪造 X-Forwarded-For/Cookie/Content-Type）做 SSRF 头伪造或缓存投毒；也可注入 `Transfer-Encoding: chunked` 等其他头。

## 检测与防御

- 不要把用户输入直接拼进 `CURLOPT_HTTPHEADER` 等头的值；必要时对值做 CR/LF 过滤（`str_replace(["\r","\n"], '', $v)`）或严格白名单校验。
- 只允许固定合法的头值；用对象/数组封装而不是字符串拼接。
- 服务端对重复 Content-Length 等异常头部做拒绝（RFC 要求），前置代理归一化。
- 审计关键字：`curl_setopt.*CURLOPT_(HTTPHEADER|HEADER|COOKIE|RANGE|REFERER|USERAGENT|PROXYHEADER)` 且值来自 `$_COOKIE/$_GET/$_POST` 等。
