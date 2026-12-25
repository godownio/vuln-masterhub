---
id: web-generic-ssrf-discuz-dreferer-logout-referer-fragment-at-parse-url-curl-bypass
title: Discuz dreferer 退出跳转的 referer 主机校验绕过：http://HTTP_HOST#@target 被 parse_url 判为本站、被 curl 跟随 Location 时按 @ 连 target，把同站 301 变成任意地址跳转
type: scenario
domain: web
path: web/generic/ssrf
technique: discuz-dreferer-referer-host-check-fragment-at-parse-url-curl-differential
tags:
- web
- ssrf
- php
- discuz
- parse-url
- curl
- parser-differential
- open-redirect
- referer
cve: []
affected_versions: Discuz! X3.4
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:55:36+08:00'
  notes: '已对照原文及外链截图 r03/r04/r07 核对：dreferer() 用 parse_url 取 host 与 $_SERVER[''HTTP_HOST''] 比对、http://localhost#@www.baidu.com 在 parse_url 下 host=localhost 而 curl 跟随 301 Location 时按 @ 连 www.baidu.com（原文原话）；r03 PHPStorm 示 function_message.php dshowmessage() 的 header 301 与 dheader location、$url_forward=http://localhost#@www.baidu.com；r04 DevTools 301 location 与 r07 脚本 redirect url 样例一致。affected_versions Discuz! X3.4 与原文标题对应，保留。dedup：与本篇主卡（完整 SSRF 链）互补并列；与 parse-url 解析差异族既有卡为 related，畸形形态 #@ 不同，非重复。'
url: /docs/web/generic/ssrf/web-generic-ssrf-discuz-dreferer-logout-referer-fragment-at-parse-url-curl-bypass/
draft: false
kb_aliases:
- dreferer 绕过
- Discuz referer 校验绕过
- logout referer 跳转
- '#@ fragment 解析差异'
- curl Location 主机解析差异
- Discuz 退出跳转
---

## 一句话结论

Discuz 的 `dreferer()` 用 `parse_url()` 取 referer 的 host 并与 `$_SERVER['HTTP_HOST']` 比对，只允许本站（或 `www.` 形式 / 已配置 app 域名）；但把 referer 写成 `http://<HTTP_HOST>#@<target>/` 时，`parse_url` 在 `#` 处截断、host 判为本站而通过校验，`member.php?mod=logging&action=logout` 随即通过 `dshowmessage()` 发出的 `301 Location: http://<HTTP_HOST>#@<target>` 会被服务端 curl（`CURLOPT_FOLLOWLOCATION`）按 `@` 之后的主机解析并实际连接 `<target>`，把“仅本站跳转”变成任意地址跳转（SSRF 链的第二跳）。

## 原理

- `dreferer()`（`source/function/function_core.php:1498`）：
```php
$_G['referer'] = !empty($_GET['referer']) ? $_GET['referer'] : $_SERVER['HTTP_REFERER'];
...
$reurl = parse_url($_G['referer']);
if(!$reurl || (isset($reurl['scheme']) && !in_array(strtolower($reurl['scheme']), array('http', 'https')))) {
    $_G['referer'] = '';
}
if(!empty($reurl['host']) && !in_array($reurl['host'], array($_SERVER['HTTP_HOST'], 'www.'.$_SERVER['HTTP_HOST'])) && !in_array($_SERVER['HTTP_HOST'], array($reurl['host'], 'www.'.$reurl['host']))) {
    // 不在 app 域名列表 -> $_G['referer'] = 默认页 / index.php
}
$_G['referer'] = durlencode($_G['referer']);
```
- 校验只信 `parse_url($referer)['host']`。对 `http://localhost#@www.baidu.com/`，PHP `parse_url` 把 `#` 之后当 fragment，host=`localhost`；若当前 `HTTP_HOST` 为 `localhost` 即放行（scheme 为 http 也满足白名单）。
- 登出流程（`member.php?mod=logging&action=logout`）最终在 `function_message.php` 的 `dshowmessage()` 中输出 `header("HTTP/1.1 301 Moved Permanently"); dheader("location: ".str_replace('&amp;', '&', $url_forward));`，其中 `$url_forward` 就是 `$_G['referer']`（原文 PHPStorm 截图：`$url_forward = "http://localhost#@www.baidu.com"`）。
- 关键是“校验方”与“跟随方”是两套解析器：curl/libcurl 跟随该 Location 时把 `localhost#` 当 userinfo、`@` 之后的 `www.baidu.com` 当 host（原文实测；原话“parse_url 解析出来为 localhost，但是进入 curl 后便是 www.baidu.com”）。校验看到的 host 与实际连接的主机不同。
- 为什么放在 SSRF 链里：第一跳（misc imgcropper → dfsockopen）只能把请求打到 127.0.0.1:80 的本机 Discuz，必须借这个“仅本站”的 301 再跳一次才能到攻击者主机；攻击者主机再 302 → gopher 等即可跨协议打任意地址。

## 触发条件

- Discuz 实例带 `dreferer()` 与登出 301 逻辑（原文针对 Discuz! X3.4；该函数为 Discuz 通用逻辑）。
- 请求能到达一个 `HTTP_HOST` 已知且可控的 Discuz 实例（原利用中为 127.0.0.1:80 上的本机实例，HTTP_HOST 值如 `localhost`、`a`）。
- 跟随 301 的客户端为旧版 libcurl/curl 行为（把 `#` 当 userinfo 一部分）；新版 libcurl 行为可能不同，浏览器按 WHATWG 会把 `#@...` 当 fragment 不会外跳，因此该差异主要对 curl 类服务端请求方成立。
- 在完整利用中，前面需有能把请求送到本机的 SSRF 原语（见 `[[web-generic-ssrf-discuz-x34-imgcropper-cutimg-dfsockopen-loopback-referer-ssrf]]`）。

## 利用步骤

1. 确认本机 Discuz 的 HTTP_HOST（原文 DevTools 示例用 `localhost`，脚本实测输出用 `a`）。
2. 请求 `member.php?mod=logging&action=logout`，带上 `referer=http://<HTTP_HOST>%23%40<target>`（`%23`=#、`%40`=@）与 `quickforward=1`（GET/POST 均可，原文截图为 POST）。
3. Discuz 解码一次后 `$_GET['referer']` = `http://<HTTP_HOST>#@<target>`；`parse_url` 得 host=`<HTTP_HOST>`，`dreferer()` 校验通过。
4. 响应 `HTTP/1.1 301 Moved Permanently`，`location: http://<HTTP_HOST>#@<target>`。
5. 跟随该 Location 的 curl 把 host 解析成 `<target>` 并连接，实现任意地址跳转；SSRF 链里 `<target>` 填攻击者主机，再由其 302 到 `gopher://` 等。

## PoC

```text
POST /<discuz_path>/member.php?mod=logging&action=logout&referer=http://localhost%23%40www.baidu.com&quickforward=1 HTTP/1.1
Host: localhost
Content-Length: 2

→ HTTP/1.1 301 Moved Permanently
  Server: Apache/2.4.23 (Win32) OpenSSL/1.0.2j PHP/5.4.45
  location: http://localhost#@www.baidu.com
```
（原文 DevTools 截图内容；原文另给最终跳转链接样例：`http://localhost/<path>/member.php?mod=logging&action=logout&referer=http://localhost%23%40www.baidu.com&quickforward=1`。）

## 变体与关联

- 主卡：`[[web-generic-ssrf-discuz-x34-imgcropper-cutimg-dfsockopen-loopback-referer-ssrf]]`（本卡是其第二跳的校验绕过）。
- 解析器差异族：`[[web-generic-ssrf-php-parse-url-libcurl-multi-at-differential]]`、`[[web-generic-ssrf-php-parse-url-null-host-curl-loopback-read]]`；本卡畸形形态是 `#` 截断 host + `@` 后接 target（`http://host#@target`）。
- 变体：HTTP_HOST 换成本站其它名字（如 `a`）；target 可为外部域名或内网 IP，也可指向攻击者主机后再 302 转 gopher/其它协议。

## 检测与防御

- referer/host 校验前拒绝含 `#`、`@`、userinfo、反斜杠的 URL，或基于规范化 URL 的 authority 比对。
- 输出 `Location` 前重新做白名单校验，拒绝带 fragment/userinfo 的跳转地址。
- 服务端 curl 关闭 `CURLOPT_FOLLOWLOCATION`，或对每跳 Location 重新校验 scheme+host。
- 检测：审计 referer 跳转响应中出现 `#@` 的请求；监控 301 的 Location 带 userinfo 特征（`#@`、`@`）。
