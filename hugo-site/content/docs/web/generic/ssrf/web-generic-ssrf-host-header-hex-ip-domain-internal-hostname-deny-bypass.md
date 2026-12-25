---
id: web-generic-ssrf-host-header-hex-ip-domain-internal-hostname-deny-bypass
title: 代理 Host 黑名单绕过：内网主机名被按字面拒绝，改用 <hex-ip>.ip.<domain> 编码 Host 指向内网 IP 访问内部服务
type: scenario
domain: web
path: web/generic/ssrf
technique: host-header-hex-ip-domain-internal-hostname-deny-bypass
tags:
- web
- ssrf
- host-header
- reverse-proxy
- load-balancer
- internal-network
- host-encoding
- hex-ip
- privilege-escalation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:35:08+08:00'
  notes: 已对照原文全文核对：lb.php 暴露代理与内网主机、Host 为内网主机名时返回 Denied 拒绝文案、以 X-Served-By 泄露的十六进制 IP 编码规则把内网 IP 编进子域作 Host 绕过并读到内网 Support 页、ping.php dest 反引号命令替换读 flag 均与原文一致（卡内域名/IP 已通用化为 target.example 等占位）；无来源 URL/文章 ID/比赛名/题目名/靶机名/作者名泄漏；domain=web 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup 复查 duplicate 仅自身，related 的 Host 路由 SSRF、Host 判本机、keep-alive 复用、Host 解析歧义等非同链；ping 命令注入属通用手法仅在步骤收尾提及，不另建卡符合规则。
url: /docs/web/generic/ssrf/web-generic-ssrf-host-header-hex-ip-domain-internal-hostname-deny-bypass/
draft: false
kb_aliases:
- Host 头 内网主机名 黑名单 绕过
- 十六进制 IP 编码 Host 绕过
- 代理内网域名拒绝 绕过
- hex ip host header bypass
- 负载均衡 Host 路由 内网访问
- 内网主机名 deny 绕过 .ip. 编码域
---

## 一句话结论

负载均衡/反代按 `Host` 头路由到内网、并对“内网主机名字面量”做黑名单拒绝（`Host: support.<domain>` 返回 `Denied attempt to proxy to a ... internal hostname`）时，拒绝的是字符串而不是解析后的目标；若该基础设施存在 `<hex-ip>.ip.<domain>` 的 IP 编码子域（把 8 位十六进制 IP 当作子域第一段即可指向该 IP），把 `Host` 换成 `<hex(内网IP)>.ip.<domain>`（例 `0a000005.ip.<domain>` 指向 `10.0.0.5`）就会被代理当作普通域名解析到内网 IP 并原样转发，直接读到内网 support 页面；其上的 `ping.php?dest=127.0.0.1`cat flag.txt`` 命令注入再拿 flag。

## 原理

- **背景获取**：管理员后台（`admin.<domain>`）的 `lb.php` “Load Balancer” 页列出在线主机（一个公网代理 IP + 若干 10.x 内网主机）；推断公网那台是负载均衡/代理入口（直接访问返回 404 nginx）。
- **Host 路由的内网拒绝机制**：把请求发到代理并带 `Host: support.<domain>`（`support.<domain>` 的 DNS 解析是内网地址），响应是拒绝文案 `Hacking detected! Denied attempt to proxy to a ... internal hostname. Your IP has been logged.`；直接 `Host: <代理IP>` 则 404。说明代理会按 Host 决定后端，并对“内网主机名”做字面黑名单。
- **`<hex-ip>.ip.<domain>` 编码约定**：主站响应头 `X-Served-By: <8位hex>.ip.<domain>` 泄露了这套方案——子域第一段是 8 位十六进制 IPv4（`0x0a.0x00.0x00.0x01` → `10.0.0.1`），`<hex>.ip.<domain>` 直接指向该 IP（攻击者用自己服务器 IP 的十六进制试访问，会得到自己的主页）。它不仅是 DNS 映射，代理同样认这种 Host：把内网 `10.0.0.5` 编码成 `0a000005`。
- **绕过**：`Host: 0a000005.ip.<domain>` 这个字符串不匹配“内网主机名”黑名单（`support.<domain>` 等），但代理/解析层把它解成 `10.0.0.5`，于是把请求转发给内网主机，返回内网 Support 页面（含 ping 表单）。注意：直接访问 `http://0a000005.<domain>/`（不带 `.ip.`）不行，必须走代理 + `Host: 0a000005.ip.<domain>`。
- **后续命令注入**：内网 support 页的 `ping.php` 把 `dest` 直接拼进 shell ping 命令（无过滤），`dest=127.0.0.1`cat flag.txt`` 用反引号命令替换执行 `cat flag.txt`，输出回显在 ping 结果里（属于常见 ping 命令注入，非本卡核心）。

## 触发条件

- 前端负载均衡/反向代理按 `Host` 转发到后端，且对 `Host` 做了“内网主机名/内网域名”黑名单（只匹配字面字符串或简单后缀，没有把 Host 解析成 IP 后判 RFC1918）；
- 该域名体系下存在把 IP 编码进子域的写法（`<hex-ip>.ip.<domain>`、`<ip>.nip.io` 类通配 DNS、WebVPN 目标编码等），且代理/解析层接受这种 Host；
- 代理所在网络能到达内网目标主机；内网存在可访问的 Web 服务（本例内网 support 页 + 命令注入）；
- 通常需要先拿到管理员/内部访问入口的会话（如通过存储型 XSS 拿 `PHPSESSID`）或已处于内网。

## 利用步骤

1. 从管理员后台页面（如 `lb.php`）看到负载均衡/在线主机列表，找出代理入口 IP；用 Burp Repeater 把请求目标固定为代理 IP:80。
2. 测拒绝逻辑：`Host: support.<domain>` → 出现 `Denied attempt to proxy to a ... internal hostname`；`Host: <代理IP>` → 404。记录被拒的是主机名而非 IP。
3. 找 IP 编码规则：主站响应头 `X-Served-By: <hex>.ip.<domain>`，把 hex 逐字节转点分十进制；用自控服务器 IP 验证 `<hex-of-my-ip>.ip.<domain>` 指向自己主机。
4. 把内网目标 IP 转 8 位十六进制（例 `10.0.0.5` → `0a000005`），发 `GET /` + `Host: 0a000005.ip.<domain>`（经代理）→ 返回内网 Support 页面。
5. 内网页有 `ping.php` 表单；发 `GET /ping.php?dest=127.0.0.1`cat%20flag.txt``（反引号命令替换），从回显读出 flag。
6. 也可按内网网段继续用 `<hex>.ip.<domain>` 形式扫其它内网 IP 的 vhost。

## PoC

```http
# 1) 被拒绝：Host 为内网主机名
GET / HTTP/1.1
Host: support.<domain>
→ Hacking detected! Denied attempt to proxy to a ... internal hostname. Your IP has been logged.

# 2) 绕过：把内网 IP 编码进 <hex>.ip.<domain> 当 Host（发送到代理 <LB_IP>:80）
GET / HTTP/1.1
Host: 0a000005.ip.<domain>
→ 200  Internal Support ... <form action="ping.php" method="get"><input name="dest" ...>

# 3) 内网 ping.php 命令注入
GET /ping.php?dest=127.0.0.1`cat%20flag.txt` HTTP/1.1
Host: 0a000005.ip.<domain>
→ ... flag{...} ...
```

```python
# IP -> 8 位十六进制子域标签（10.0.0.5 -> 0a000005）
ip = "10.0.0.5"
print("".join(f"{int(o):02x}" for o in ip.split(".")))   # 0a000005
```

## 变体与关联

- 关联：[[web-generic-ssrf-host-header-routing-ssrf]]（同族“按可控 Host 路由到内网”的 SSRF；本卡多了“代理按字面拒绝内网主机名 + 用 IP 编码子域作 Host 绕过”，且入口是管理员后台暴露的 LB 地址而非应用 URL 参数）、[[web-generic-ssrf-nip-io-static-dns-prefix-allowlist-bypass]]（域名中编码 IP 解析到任意地址的同一语义差；nip.io 等公共通配 DNS 可作为 `<hex>.ip.<domain>` 不存在的替代）、[[web-generic-ssrf-ip-notation-blacklist-bypass]]（十进制/八进制/十六进制 IP 表示绕过黑名单）、[[web-generic-ssrf-short-form-ip-302-post-to-get]]、[[web-generic-ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass]]。
- 关联：[[web-generic-auth-host-header-localhost-auth-bypass]]（应用信任 Host 的场景）、[[pentest-initial-access-webvpn-subdomain-host-encoding-intranet-scan]]（把内网目标编码在子域名里的 WebVPN 代理，同为“子域编码目标”）、[[web-generic-xss-profile-review-blind-cookie-replay-admin]]（拿管理员会话进入后台的前置步骤）。
- 关联：[[web-php-rce-icpas-ping-ip-exec-command-injection]]、[[web-php-rce-ping-ip-regex-no-end-anchor-newline-short-command]]（同类 ping 命令注入；本卡末步为无反过滤的 `dest` 反引号替换）。
- 变体：`Host` 被拒时还可试 `X-Forwarded-Host`/`X-Forwarded-For`/`X-Real-IP` 覆盖路由、绝对 URL 行与 Host 不一致、Host 里 IP 的十进制/八进制/IPv6 写法、带尾点的 FQDN；若黑名单只查后缀，还可试 `support.<domain>.attacker.example`。
- 边界：代理对 Host 做严格 allowlist（只允许注册域名）并按解析后 IP 做 ACL 时此绕过失效；`<hex>.ip.<domain>` 仅解析到公网 IP 的部署也无法到达内网目标。

## 检测与防御

- 防御：代理/负载均衡不要按客户端 `Host` 直接路由到任意后端；必须用固定映射表（域名 → 后端）并对目标做解析后的 IP 检查，拒绝指向 RFC1918/回环/链路本地/元数据地址的请求（先解析再判定，域名黑名单不足以防护）；禁止把任意 IP 编码进子域即可路由的机制。
- 防御：管理后台与负载均衡/内网服务不与公网入口共用代理；内网服务加认证，不在内网页面放无过滤的命令执行功能（`ping` 用参数校验 + 白名单 + `escapeshellarg`）。
- 检测：代理日志中 Host 形如 `<8位hex>.ip.<domain>` 且解析到内网 IP 的请求；`Denied attempt to proxy to a ... internal hostname` 之后紧跟同一来源的其它 Host 变体（扫描/绕过尝试）；对 `lb.php` 等后台统计页的未授权访问；ping 参数中含反引号/`$(`/`;` 等字符。
- 检测：出站监控发现代理主机向 RFC1918 地址建立连接；内网 Web 服务收到来自代理的非业务 Host。
