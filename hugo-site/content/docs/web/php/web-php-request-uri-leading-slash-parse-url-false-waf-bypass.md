---
id: web-php-request-uri-leading-slash-parse-url-false-waf-bypass
title: REQUEST_URI 路径前置多斜杠使 parse_url 返回 false：基于 query 的 WAF 检查被跳过，$_GET 仍解析恶意参数
type: scenario
domain: web
path: web/php
technique: request-uri-leading-slashes-parse-url-false-check-bypass
tags:
- php
- parse-url
- request-uri
- waf-bypass
- parser-differential
- input-validation
- fail-open
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V911
  verified_at: '2026-11-17T16:42:43+08:00'
  notes: 重点核对 parse_url 机制：本机 PHP 7.3.4 独立复跑 parse_url('///public/?payload=O:17')===false、parse_url('////public/...')===false、'/public/...' 返回带 query 数组、'//public/...' 返回 host=public；false['query'] 为 NULL（7.3.4 无提示不致命，7.4+ 才告警），parse_str(null) 得空数组，与卡内描述一致。原文核对：img29 为iamthinking 源码（parse_url($_SERVER['REQUEST_URI'])+parse_str 后 preg_match('/^O/i') 再 unserialize($_GET['payload'])），img30 地址栏确认请求为 ...buuoj.cn///public/?payload=... 且成功执行 ls /，img25/33 为 phpinfo、img34 为 phpggc thinkphp/rce2 读取 flag，均与卡文一致；原文'域名后加两个斜杠'已按 REQUEST_URI 以 /// 开头写清，无过度声称。核对中修正：1) 删除'仅告警'，改为 PHP 7.3.4 实测无提示、7.4+ 才告警；2) 删除变体中'反斜杠'（实测 parse_url 只当路径字符、不返回 false），改为空 host 的 http:///public/、http:// 等（已实测 false）；3) 纠正 nginx merge_slashes 表述——只影响 location 匹配与 $uri，标准 FastCGI 的 REQUEST_URI($request_uri) 保留原始多斜杠，原文 buuoj 目标即在多斜杠下打通；仅网关/WAF 归一化 REQUEST_URI 才失效（触发条件/边界/步骤同步修正）。原文无受影响版本，未设置。dedup 复核：最近候选 web-generic-ssrf-php-parse-url-null-host-curl-loopback-read 为 host=null 的 SSRF，非同链；ThinkPHP6 链跳过项由既有前后半链两卡完整覆盖（另库内有 6.0.12
    getJsonValue 专卡），Opis SerializableClosure 为同一 withAttr sink 的 payload 变体，merge 成立。未复跑完整 CTF。
url: /docs/web/php/web-php-request-uri-leading-slash-parse-url-false-waf-bypass/
draft: false
kb_aliases:
- parse_url 返回 false 绕过
- 路径多斜杠 WAF 绕过
- ///public/ 绕过校验
- REQUEST_URI 解析失败
- parse_str 未执行
- fail-open 校验绕过
---

## 一句话结论

当校验代码用 `parse_url($_SERVER['REQUEST_URI'])` 取出 query 再逐参数做黑名单检查（例如拦截序列化 payload 的 `O:` 前缀）时，把请求路径写成以 `///` 开头的 `///public/?payload=...` 会让 `parse_url` 对整个 REQUEST_URI 返回 **false**，`$url['query']` 取不到、`parse_str` 得到空数组、黑名单循环一次都不执行；而 `$_GET` 由 SAPI 从原始 query string 独立解析，恶意参数照常进入业务代码，形成 fail-open 绕过。

## 原理

- `$_SERVER['REQUEST_URI']` 是原始请求行中的 path+query。正常请求形如 `/public/?payload=O%3A17...`；把 URL 写成 `http://host///public/?payload=...` 时，客户端发出的请求路径就是 `///public/?payload=...`。
- PHP 的 `parse_url` 对以三个及以上前导斜杠开头、无法确定 authority/scheme 的畸形 URI 返回 `false`（本地 PHP 7.3.4 实测：`parse_url('///public/?payload=O:17') === false`；`'/public/?payload=O:17'` 返回带 `query` 的数组；`'//public/...'` 则把 `public` 当成 host）。
- 校验代码取 `$url['query']`：`$url` 为 false 时该值为 null（PHP 7.3.4 实测无提示、不致命，7.4+ 才产生非致命告警），`parse_str(null, $query)` 得到空数组，`foreach` 不执行，黑名单/正则检查被整体跳过。若代码没有"解析失败即拒绝"（fail-open），请求就被放行。
- 业务侧通过 `$_GET['payload']` 取参，SAPI 解析的是查询字符串本身，与路径前导斜杠无关，payload 完整到达 `unserialize()` 等 sink。
- 根因是**校验解析路径与业务取参路径不一致**：校验依赖 `parse_url` 对完整 URI 的解析结果，业务依赖 SAPI 的 query 解析；只要让前者失败而后者成功，就能绕开基于前者的全部检查。
- 原文在 iamthinking 中用该手法绕过对 `O:`（PHP 序列化对象前缀）的正则检查，把 ThinkPHP 6 POP 链 payload 送入 `unserialize` 并执行命令。

## 触发条件

- 校验/WAF 使用 `parse_url($_SERVER['REQUEST_URI'])`（或类似对完整 URI 的解析）来提取 query/参数做检查。
- 解析失败时校验代码没有默认拒绝（fail-open），而是继续往下执行。
- 业务参数通过 `$_GET`/query string 正常读取。
- 前置服务器/代理不对 `REQUEST_URI` 做归一化重写：Apache、php artisan serve 会保留原始路径；nginx 的 `merge_slashes on` 只影响 location 匹配与 `$uri`，标准 FastCGI 配置下 `REQUEST_URI`（`$request_uri`）仍是原始多斜杠（原文 buuoj 目标即在多斜杠下打通）；只有网关/WAF 重写或归一化 REQUEST_URI 时才失效。

## 利用步骤

1. 阅读/推断校验逻辑：确认它对 query 中各值做黑名单（如 `/^O/i`）且通过 `parse_url($_SERVER['REQUEST_URI'])` 取 query。
2. 构造以 `///` 开头的请求路径，payload 放在 query：`GET ///public/?payload=<urlencoded payload> HTTP/1.1`。
3. 校验侧 `parse_url` 返回 false，`parse_str` 结果为空，黑名单检查被跳过；业务侧 `$_GET['payload']` 仍取到值。
4. 恶意 payload 送达 `unserialize`/SQL/命令等 sink，完成后续利用。
5. 若目标服务器/代理把 `REQUEST_URI` 归一化（合并斜杠），尝试其它使 `parse_url` 失败的畸形形态或换用其它解析差异。

## PoC

```http
GET ///public/?payload=O%3A17%3A%22think%5Cmodel%5CPivot%22... HTTP/1.1
Host: target
```

```php
// 校验侧典型 fail-open 实现
$url = parse_url($_SERVER['REQUEST_URI']);   // '///public/?payload=...' => false
parse_str($url['query'], $query);             // false['query'] => null，$query 为空
foreach ($query as $value) {
    if (preg_match('/^O/i', $value)) { die('STOP HACKING'); }
}
unserialize($_GET['payload']);                // $_GET 仍正常解析，payload 进入 sink
```

本地验证（PHP 7.3.4）：`parse_url('///public/?payload=O:17')` 返回 false；`parse_url('/public/?payload=O:17')` 返回含 `query` 的数组；`parse_url('//public/?payload=O:17')` 返回 `host=public`。原文在 CTF 目标上以该路径成功执行命令并读取 flag。

## 变体与关联

- 变体：前导斜杠数量 ≥3（`////` 同样返回 false）；也可利用其它使 `parse_url` 失败的畸形 URI（如空 host 的 `http:///public/`、`http://` 等；`\` 反斜杠在 PHP 7.3.4 中只被当作路径字符、不会使 parse_url 返回 false）。
- 变体：针对 host/域名白名单的 `parse_url` 失败绕过（如单斜杠导致 host=null），见 SSRF 类卡。
- 关联：[[web-generic-ssrf-php-parse-url-null-host-curl-loopback-read]]（parse_url 解析结果异常导致校验失效的另一面）、[[web-php-param-name-leading-space-parser-differential]]、[[web-php-query-string-get-parser-differential-upload]]、[[web-php-variable-name-normalization-waf-bypass]]（同为校验与业务解析不一致）。
- 边界：校验对 parse_url 失败直接拒绝、服务器/代理重写归一化 REQUEST_URI（仅路由层归一化不破坏该手法）、WAF 在网关用独立 query 解析、或业务从 path 而非 `$_GET` 取参时，本手法不成立。

## 检测与防御

- 检测：访问日志中出现以 `///`、`////` 开头路径的请求；同一 payload 正常路径被拦、畸形路径返回 200 的差异；`parse_url` 告警/异常日志。
- 防御：**fail-closed**——`parse_url` 返回 false 或结构不符时直接拒绝；校验与业务使用同一份解析结果；对 `REQUEST_URI` 先归一化（合并重复斜杠）再检查。
- 加固：WAF 同时检查原始 query string 而非仅依赖 `parse_url` 结果；避免对用户输入 `unserialize`，使用 `allowed_classes` 白名单。
