---
id: web-generic-crlf-php-fsockopen-host-header-injection
title: PHP fsockopen 把用户输入拼进出站请求的 Host 头：CRLF 向 SSRF 目标注入任意请求头
type: scenario
domain: web
path: web/generic/crlf
technique: php-fsockopen-host-header-crlf-injection
tags:
- php
- crlf
- ssrf
- header-injection
- fsockopen
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T13:56:03+08:00'
  notes: 已对照原文PHP fsockopen一节与图01-02核对：代码['url']同时用于fsockopen与Host拼接，%0d%0a后Set-Cookie成为独立出站头，PoC与抓包一致；已修正原卡'HTTPS不适用'的错误边界(改为ssl://需证书处理)；与fsockopen gopher/SoapClient卡非同一条链；未验证点：内网目标伪造头越权为推演，原文仅VPS抓包
url: /docs/web/generic/crlf/web-generic-crlf-php-fsockopen-host-header-injection/
draft: false
kb_aliases:
- fsockopen Host 头注入
- PHP 出站请求 CRLF
- SSRF 头注入
- fsockopen CRLF
---

## 一句话结论

服务端 PHP 代码用 `fsockopen($host,80)` 按用户提交的地址建立连接后，把同一个 `$host` 原样拼进 `Host: $host\r\n` 发给目标；在参数中注入 `%0d%0a` 就能在出站请求里插入任意请求头（如 `Set-Cookie`、`X-Forwarded-For`、`Cookie`），让一次 SSRF 对内网应用附带伪造头，绕过仅校验来源 IP/头的访问控制。

## 原理

- fsockopen 用原始 socket 建立 TCP 连接，随后的请求行和首部完全由代码手工拼接；示例代码 `$out .= "Host: $host\r\n";` 直接把 `$_GET['url']` 拼进 Host 头。
- HTTP 首部以 CRLF 分行，`%0d%0a` 被 PHP 解码为 `\r\n` 后写入 socket，解析方（VPS 或内网应用）会把它之后的内容当作新的首部行，于是 `Set-Cookie: PHPSESSID=whoami` 成为一个合法头。
- 与浏览器侧响应拆分不同，这里的注入点在**出站请求**：攻击者通过 SSRF 让服务端向目标发出的请求携带伪造头，可绕过基于 `X-Forwarded-For`/Cookie/自定义头的校验，或向内网接口注入认证/会话头。
- fsockopen 的第一个参数是 hostname，注入 CRLF 时请求仍能建立到目标（CRLF 位于 Host 头值而不是连接地址解析部分的情况）；实际利用要保证注入字符只出现在首部拼接处。
- 修复：对 host 做白名单/严格校验，禁止 CR/LF 与空格；使用 curl/HTTP 库并让库负责头部序列化，不手工拼接首部。

## 触发条件

- 应用接受用户输入并把它拼进 fsockopen/fsockopen 之后的 Host 或其他请求头值，未过滤 CR/LF。
- 应用可通过该 socket 访问攻击者可控服务或内网目标（SSRF 场景）。
- 目标对伪造头敏感（如信任 X-Forwarded-For、Cookie 或无鉴权内网接口）。

## 利用步骤

1. 找到把用户输入 URL/host 直接传给 fsockopen 并手工拼 Host 头的功能。
2. 正常提交 `?url=<vps>:4000`，在 VPS 上确认收到 `Host: <vps>:4000` 请求。
3. 提交 `?url=<vps>:4000%0d%0aSet-Cookie: PHPSESSID=whoami`，VPS 抓包确认 `Set-Cookie` 成为独立请求头。
4. 将注入目标换成内网地址，伪造内网接口需要的头（`X-Forwarded-For: 127.0.0.1`、Cookie、自定义鉴权头），完成 SSRF 越权访问。
5. 需要请求体时在头部注入后接两个 CRLF（`%0d%0a%0d%0a`）并自定义 `Content-Length`，但需处理原始代码追加的后续头/体。

## PoC

```php
<?php
$host = $_GET['url'];
$fp = fsockopen($host, 80, $errno, $errstr, 30);
if ($fp) {
    $out  = "GET / HTTP/1.1\r\n";
    $out .= "Host: $host\r\n";
    $out .= "Connection: Close\r\n\r\n";
    fwrite($fp, $out);
    fclose($fp);
}
```

```text
/?url=47.101.57.72:4000%0d%0aSet-Cookie: PHPSESSID=whoami
# 出站请求变为：
# GET / HTTP/1.1
# Host: 47.101.57.72:4000
# Set-Cookie: PHPSESSID=whoami
# Connection: Close
```

## 变体与关联

- 变体：注入 `X-Forwarded-For: 127.0.0.1` 绕过内网来源校验；注入 `Cookie`/自定义鉴权头；注入 `Content-Type` + 双 CRLF 构造 POST 体（需处理 Content-Length）。
- 关联：SoapClient user_agent 注入、Python urllib 请求行注入、Node latin1 截断同为“用户输入进入出站 HTTP 报文导致 CRLF”的凭据/身份伪造链，只是注入点不同。
- 边界：示例仅走明文 TCP；HTTPS 需用 `ssl://`/`tls://` 传输并处理证书校验，注入点仍取决于代码把头拼进报文的位置；host 中含 CRLF 时地址解析可能失败，需按代码拼接位置构造；目标不信任可伪造头时收益有限。

## 检测与防御

- 检测：应用出站请求出现异常头、同一功能来源 IP 与 XFF 不一致；代码审计中 `fsockopen` + 字符串拼头；WAF/网络侧出站请求含重复头或换行特征。
- 防御：host/端口白名单与 CR/LF 过滤；改用 curl/HTTP 客户端库并让其序列化请求；内网接口不信任客户端可伪造头，按真实连接信息鉴权；SSRF 出站策略限制目标网段。
