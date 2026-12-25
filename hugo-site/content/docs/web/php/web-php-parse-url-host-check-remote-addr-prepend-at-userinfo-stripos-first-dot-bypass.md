---
id: web-php-parse-url-host-check-remote-addr-prepend-at-userinfo-stripos-first-dot-bypass
title: PHP 域名校验绕过：REQUEST_URI 首字符为点号使 stripos 返回 0 绕过点号过滤，parse_url 取不到 host 后拼接 http://<REMOTE_ADDR> 令 @ 前 IP 变 userinfo，host 解析为攻击者指定域名
type: scenario
domain: web
path: web/php
technique: parse-url-empty-host-remote-addr-prepend-at-userinfo-host-check-bypass
tags:
- php
- parse-url
- host-validation
- userinfo
- filter-bypass
- stripos
- weak-typing
- input-validation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:31:40+08:00'
  notes: 已对照原文与截图核对：stripos($uri,'.') 在点号首位返回 0、parse_url 取不到 host 后拼 http://REMOTE_ADDR.REQUEST_URI、@ 前 IP 变 userinfo 使 host 为白名单域名并 setcookie 均与源码/抓包截图一致；白名单域名已匿名化、flag 已打码；未实际复现
url: /docs/web/php/web-php-parse-url-host-check-remote-addr-prepend-at-userinfo-stripos-first-dot-bypass/
draft: false
kb_aliases:
- parse_url 域名验证绕过
- .@域名 userinfo 绕过
- stripos 点号首位返回 0
- REMOTE_ADDR 拼接 @ userinfo
- PHP 域名校验绕过
- 无 scheme URI parse_url host 为空
---

## 一句话结论

当 PHP 代码用 `parse_url($uri, PHP_URL_HOST)` 校验 host 是否等于指定域名、且 `parse_url` 取不到 host 时会把 `http://<REMOTE_ADDR>` 拼到 `REQUEST_URI` 前再解析时，可以发送**不带前导斜杠、以 `.@目标域名` 开头**的请求行：点号在第 0 位使 `stripos($uri, ".")` 返回整数 0 被当 false，绕过了点号过滤；无 scheme 输入让 `parse_url(..., PHP_URL_HOST)` 为空，进入拼接分支后 `http://<REMOTE_ADDR>.@目标域名/..//` 里的 IP 变成 userinfo，解析出的 host 恰为攻击者写下的白名单域名，校验通过并拿到 setcookie 中的凭据。

## 原理

- 校验代码形态（原文为 PHP 5.5）：
  ```php
  $uri = $_SERVER['REQUEST_URI'];
  if(stripos($uri,".")){ die("Unkonw URI."); }
  if(!parse_url($uri,PHP_URL_HOST)){
      $uri = "http://".$_SERVER['REMOTE_ADDR'].$_SERVER['REQUEST_URI'];
  }
  $host = parse_url($uri,PHP_URL_HOST);
  if($host === "target.example"){
      setcookie("AuthFlag","flag{******}");
  }
  ```
- **点号过滤绕过（0/false 二义性）**：`stripos($uri, ".")` 命中时返回首次出现的下标；当 `.` 在第 0 位时返回 `0`，`if (0)` 为假，不会 `die`。payload `.@target.example/..//` 里的点号全部因此放行。
- **进入拼接分支**：`.@target.example/..//` 没有 scheme、也不以 `//` 开头，`parse_url($uri, PHP_URL_HOST)` 取不到 host（falsy，原文本地 dump 显示为空），`!parse_url(...)` 为真，代码执行 `$uri = "http://" . $_SERVER['REMOTE_ADDR'] . $_SERVER['REQUEST_URI']`。
- **@ 前变 userinfo**：拼接结果为 `http://<REMOTE_ADDR>.@target.example/..//`。URL 的 userinfo 以 `@` 与 host 分隔，`@` 前的 `<REMOTE_ADDR>.` 被当作 userinfo，真正的 host 变成 `@` 之后的 `target.example`，与白名单严格相等 → `setcookie("AuthFlag", ...)`。
- **必须是原始 request-target**：原文请求行为 `GET .@target.example/..// HTTP/1.1`，没有前导 `/`。若以 `/` 开头，既会让 `stripos` 返回 1 触发 die，拼出来的也是 `http://<ip>/.@target.example/...`（host 变成 `<ip>`），校验不会通过。
- 末尾的 `/..//` 只是路径部分，不参与 host 判定。

## 触发条件

- PHP 应用把 `$_SERVER['REQUEST_URI']` 交给 `parse_url(..., PHP_URL_HOST)` 取 host，并与白名单域名做严格比较；
- 取不到 host（falsy）时不是拒绝，而是拼上 `http://` + `$_SERVER['REMOTE_ADDR']` 再解析（fail-open + 自拼接）；
- 之前还有类似 `if(stripos($uri, '.'))` 的真值判断过滤（点号置首即可绕过）；
- Web 服务器能收到不以 `/` 开头的非标准请求行（Burp Repeater 改请求行 / 原始 socket；部分服务器或代理会强制补 `/` 或拒绝）。

## 利用步骤

1. 读源码确认三段逻辑：`stripos` 点号过滤、`parse_url` 空 host 时拼接 `http://` + `REMOTE_ADDR` + `REQUEST_URI`、host 等于白名单即下发凭据 cookie。
2. 构造以 `.` 开头的 URI：`.@target.example/..//`（点号在第一位、`@` 后写白名单域名）。
3. 用 Burp Repeater 或原始 socket 把请求行改为 `GET .@target.example/..// HTTP/1.1`（不要加前导 `/`），Host 头仍填目标。
4. 服务器拼出 `http://<REMOTE_ADDR>.@target.example/..//`，`parse_url` 得 host=target.example，返回 200 并带 `Set-Cookie: AuthFlag=...`。
5. 可在本地把 `$uri` 设为 `.@target.example/..//` 模拟：`stripos($uri,'.')` 返回 int(0)，`parse_url($uri, PHP_URL_HOST)` 为空；在 `$uri` 前拼 `http://203.0.113.10` 后 `parse_url(..., PHP_URL_HOST)` 得 `target.example`。

## PoC

```http
GET .@target.example/..// HTTP/1.1
Host: target
Connection: close
```

响应（原文形态）：

```http
HTTP/1.1 200 OK
Set-Cookie: AuthFlag=flag{...}; path=/
```

本地行为对照（PHP）：

```php
$uri = '.@target.example/..//';
var_dump(stripos($uri, '.'));              // int(0) -> if(stripos(...)) 不成立
var_dump(parse_url($uri, PHP_URL_HOST));   // NULL/空 -> 进入拼接分支
$uri2 = 'http://203.0.113.10' . $uri;      // 模拟 REMOTE_ADDR 拼接
var_dump(parse_url($uri2, PHP_URL_HOST));  // string "target.example"
```

## 变体与关联

- 变体：没有点号过滤时直接发 `@target.example/..//` 或带 scheme 的 `http://x@target.example/`；校验与解析顺序不同时也可用 `user:pass@host`、多个 `@` 等 userinfo 形态。
- 变体：`stripos`/`strpos` 的 0/false 二义性同样可绕开以「包含即拦截」实现的字符黑名单，见 [[web-php-strpos-blacklist-first-byte-weak-compare-bypass]]、[[web-php-strpos-eq-zero-false-compare-waf-gate-bypass]]。
- 关联：[[web-php-request-uri-leading-slash-parse-url-false-waf-bypass]]（另一个让 `parse_url` 失败导致校验 fail-open 的形态）、[[web-generic-ssrf-file-scheme-at-userinfo-whitelist-host-local-read]]、[[web-generic-ssrf-hostname-subdomain-prefix-allowlist-bypass]]（userinfo/host 解析差异类的白名单绕过）。
- 边界：`parse_url` 失败时直接拒绝；拼接时加了分隔符（如 `http://<ip>/`）或拼接后对结果再做严格校验；服务器只接受以 `/` 开头的 request-target；host 比较使用宽松比较或子串匹配时还有别的绕过面。

## 检测与防御

- 防御：`parse_url` 取不到 host 时直接拒绝（fail-closed），不要拼接 `REMOTE_ADDR` 再解析；对 `REQUEST_URI` 做严格校验（必须以 `/` 开头、拒绝 `@` 与 userinfo）；`stripos(...) !== false` 严格比较；判断来源 IP 直接用 `REMOTE_ADDR`，不要把它拼进 URI。
- 检测：访问日志中出现不以 `/` 开头、含 `@` 的 request-target；`Set-Cookie` 下发凭据却没有正常页面访问链；`parse_url` 告警或异常日志。
