---
id: web-generic-ssrf-slack-ipv6-unspecified-address-redirect-bypass
title: Slack SSRF 双入口：[::]（IPv6 未指定地址）主机名绕过内网 IP 黑名单；Slash Commands 禁用 IPv6 地址后改用自己服务器的 302 Location 重定向到 http://[::]:port/ 再绕过，Event Subscriptions 的 url_verification 响应体回显同样泄露 SSH/SMTP banner
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-ipv6-unspecified-address-redirect-bypass
tags:
- web
- ssrf
- slack
- ipv6
- ip-blacklist-bypass
- redirect
- 302
- url-verification
- port-scan
- banner
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1358
  verified_at: '2026-12-17T11:11:58+08:00'
  notes: '已对照原文全文与全部 6 张图片核对：img01 Triaged 回复（正禁用 IPv6 支持）、img02/03 Slash Command 回显 SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.4 Protocol mismatch 与 220 squid-iad-xu5o.tinyspeck.com ESMTP Postfix / 221 2.7.0 Error、img04 500/challenge 报错界面、img05/06 Event Subscriptions Your Response 回显（f0lds.cf/x.php u=http://[::]:22/ 与 :25/，challenge_failed，squid-iad-8guf.tinyspeck.com）均与卡片一致；header(''location: http://[::]:22/'') 与 x.php 开放重定向 PoC 与原文一致；原文为 SaaS 漏洞复盘未写受影响版本，未设 affected_versions 正确；dedup 其余候选（DNS 重绑定、FTP PASV 等）为其它 SSRF 绕过面，非重复；未实测复现。'
url: /docs/web/generic/ssrf/web-generic-ssrf-slack-ipv6-unspecified-address-redirect-bypass/
draft: false
kb_aliases:
- Slack SSRF
- '[::] 绕过 SSRF 黑名单'
- IPv6 未指定地址 SSRF
- Slash Commands SSRF
- Event Subscriptions SSRF
- 302 重定向绕过 SSRF 黑名单
- url_verification challenge 回显
- '[::] 端口探测'
---

## 一句话结论

Slack 的 Slash Commands 与 Event Subscriptions 会让后端服务器请求用户提交的 URL，内网 IP 黑名单（loopback、10.0.0.0/8、192.168.0.0/24 等）拦不住 `[::]` 这个 IPv6 未指定地址主机名——`http://[::]:22/` 能命中 Slack 后端绑在所有接口、支持 IPv6 的服务；Slack 随后禁用 Slash Commands 的 IPv6 地址注册，攻击者就在自己的服务器上放 `header("location: http://[::]:22/")` 的 302 重定向，提交 `http://攻击者域名/` 让 Slack 跟随后仍打到 `[::]:22`、`[::]:25`，并在 Slack 消息 / Event Subscriptions 的校验响应里读到 OpenSSH、Postfix 的 banner。

## 原理

- **入口一 Slash Commands**：Slack 集成允许用户提交一个由后端访问的 URL，黑名单试图禁止 loopback、`10.0.0.0/8`、`192.168.0.0/24` 等内网地址；`[::]`（IPv6 未指定地址，URL 里写作 `[::]`）不在黑名单中，连接 `[::]` 会落到本机，可达「绑定所有接口且支持 IPv6」的服务（原文注明这是 `[::]` 向量的可达范围）。
- **修复与再绕过**：Slack 修复方式是「禁用在 Slash 命令中注册 IPv6 地址」。但校验只针对提交的 URL 主机；Slack 的 HTTP 客户端跟随 302 时不会再校验跳转目标。攻击者在自己的域上放 `index.php`：`header("location: http://[::]:22/");`，把 `http://攻击者域名/` 提交给 `/youslash`，Slack 后端取回 302 并跟到 `http://[::]:22/`，把响应（SSH banner）发回 Slack 消息；换 `/25/` 同理拿到 SMTP banner。
- **入口二 Event Subscriptions 的 Request URL**：配置 Event Subscriptions 时 Slack 会 POST `url_verification`（`type`/`token`/`challenge`），要求端点回显 challenge；URL 不合规就提示 500 → `Your URL didn't respond with the value of the challenge parameter.`。攻击者用 `x.php` 做开放重定向：`header("location: ".$_GET['u']);`，提交 `http://f0lds.cf/x.php?u=http://[::]:22/`，Slack POST 到 x.php 后 302 跳到 `http://[::]:22/`；虽然 challenge 校验失败（`"error": "challenge_failed"`），页面「Your Response」仍把响应体完整展示出来（`SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.4 Protocol mismatch.`）；换 `u=http://[::]:25/` 得到 `220 squid-iad-8guf.tinyspeck.com ESMTP Postfix` / `221 2.7.0 Error: I can break rules, too. Goodbye.`——响应内容泄露，盲 SSRF 变带外回显。
- **为什么 `[::]` 有效**：IPv6 未指定/通配地址在 URL 里写作 `[::]`，与 IPv4 黑名单检查（字符串匹配/解析后的 IPv4）不冲突；后端若按「不是内网 IPv4」放行就漏过了它。前提是目标服务绑定通配地址且启用 IPv6。
- **challenge 失败仍有回显**：Event Subscriptions 校验失败时界面把「Our Request / Your Response」都列出来，响应 body 里的 banner 内容被原样展示，等于给了 SSRF 的读回通道。

## 触发条件

- 攻击者在 Slack workspace 有 app/integration 配置权限（能创建 Slash Command 或填 Event Subscriptions 的 Request URL）。
- Slack 后端能访问攻击者服务器，且跟随 302。
- 目标内部服务监听在通配地址/IPv6 上（`[::]` 可达）；只绑 127.0.0.1 或纯 IPv4 的服务不行。
- 黑名单未覆盖 `[::]`（修复前），或只校验输入 URL 不校验重定向目标（禁用 IPv6 地址注册后的再绕过）。

## 利用步骤

1. 注册 Slack app，添加 Slash Command（如 `/youslash`）或打开 Event Subscriptions。
2. 先试直接 `[::]`：URL 写 `http://[::]:22/` 试探（旧手法）。
3. Slack 禁 IPv6 地址注册后：在攻击者服务器放 `index.php`（`<?php header("location: http://[::]:22/"); ?>`），在 slash 命令里提交 `http://攻击者域名/`。
4. Slack 请求后被 302 到 `[::]:22`，slash 命令响应里出现 SSH banner；改端口（25 等）逐个探测，可拿到 SMTP banner 等。
5. Event Subscriptions：放 `x.php`（`<?php header("location: ".$_GET['u']); ?>`），提交 `http://f0lds.cf/x.php?u=http://[::]:22/`，看界面「Your Response」的 body；换 `:25` 得 Postfix banner。
6. 根据 banner 判断内网端口上的服务，继续找可被 SSRF 打的内部服务。

## PoC

```php
// 攻击者服务器 index.php：固定跳到 Slack 后端视角的 [::]:22
<?php header("location: http://[::]:22/"); ?>
```

```php
// Event Subscriptions：x.php 开放重定向
<?php header("location: ".$_GET['u']); ?>
```

```text
# Slash Command 提交 http://hackerserver[.]com/ → 302 → http://[::]:22/
SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.4 Protocol mismatch.
220 squid-iad-xu5o.tinyspeck.com ESMTP Postfix
221 2.7.0 Error: I can break rules, too. Goodbye.

# Event Subscriptions Request URL：
http://f0lds.cf/x.php?u=http://[::]:22/
http://f0lds.cf/x.php?u=http://[::]:25/
# 界面 "Your Response" body（challenge_failed 但 body 原样展示）：
SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.4 Protocol mismatch.
220 squid-iad-8guf.tinyspeck.com ESMTP Postfix
221 2.7.0 Error: I can break rules, too. Goodbye.
```

## 变体与关联

- 同一「IP 表示法 / 重定向绕过黑名单」家族：[[web-generic-ssrf-private-ip-check-302-redirect-localhost-trust]]（只校验初始 host，302 跳 127.0.0.1）、[[web-generic-ssrf-short-form-ip-302-post-to-get]]（短写 IP + 302）、[[web-generic-ssrf-outer-url-waf-inner-url-bypass]]（0.0.0.0 通过公网判定）；本卡多出的是 `[::]` 这个 IPv6 未指定地址向量与 Slack 的两个入口。
- IPv6 映射变体：`[::ffff:127.0.0.1]` 等（见 [[web-generic-ssrf-gitlab-git-url-crlf-redis-resque-rce]]）；`[::]` 能通的前提是服务绑通配地址且启用 IPv6。
- Event Subscriptions 的 challenge 回显本质是「校验失败但响应体被展示」的 SSRF oracle。
- 边界：Slack 在报告处理后已禁用 IPv6 支持；只绑 127.0.0.1 或纯 IPv4 服务不可达。

## 检测与防御

- 防御：SSRF 校验要对 URL 解析后的 IP 做白/黑名单，且每次重定向前重新校验（禁止跳到内网）；把 `[::]`、`::`、`0:0:0:0:0:0:0:0` 等价写法纳入黑名单或直接禁用 IPv6；出站代理默认拒绝内网地址。
- 检测：URL 抓取日志出现 `[::]` 或 302 跳到内网；challenge 回显 body 出现服务 banner；对内部 22/25 等端口的连接。
