---
id: web-generic-ssrf-tls-session-id-poisoning-rebinding
title: TLS1.2 会话复用 session_id 投毒 SSRF：DNS 重绑定或 AAAA 回退把攻击者字节送进本地服务
type: scenario
domain: web
path: web/generic/ssrf
technique: tls-session-id-poisoning-ssrf
tags:
- ssrf
- tls
- session-resumption
- session-id
- dns-rebinding
- curl
- memcached
- protocol-injection
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V944
  verified_at: '2026-11-18T02:52:53+08:00'
  notes: 已对照 content.md 与 12 张图逐张核对：TLS1.2 会话复用流程、ServerHello session_id=32 字节 payload、curl 7.64.1 会话缓存键只比较域名/conn_to_host/端口/scheme 不含 IP(图05 源码)、301 循环 5 次后 IP 从 42.192.96.35 切换到 118.24.169.134、SSL re-using session ID、unexpected_message/SSL_ERROR_SYSCALL、本地 nc 收到 set 10.20.124.208 0 0 5、受影响客户端与可打协议表均与原文一致。已修正一处原理错误：原文卡片称 payload 后跟 TLS 随机数，实际 Client Random 在 session_id 之前，payload 前后都是二进制垃圾；按图02/09 抓包补充 session_id 以 \x0a 开头截断前导垃圾行、目标需容忍前后垃圾。dedup_review 理由成立：与 web-generic-ssrf-dns-rebinding-double-resolution-bypass(HTTP 层两次解析 TOCTOU) 机制不同，top 相似度仅 trigram 0.114/containment 0.149；dup-scan 无涉及本卡 pair。原文无受影响版本区间，curl 7.64.1 仅为复现环境，未设 versions。未本机复跑恶意 TLS 服务器。
url: /docs/web/generic/ssrf/web-generic-ssrf-tls-session-id-poisoning-rebinding/
draft: false
kb_aliases:
- TLS 会话复用 SSRF
- session_id 投毒
- TLS session resumption SSRF
- ClientHello session id 注入
- 会话缓存键缺 IP
- curl TLS 会话复用 SSRF
---

## 一句话结论

当 SSRF 校验只允许攻击者可控的域名、而受害客户端（curl/libcurl、Java HttpsURLConnection、Chrome/WebKit、node-fetch/axios 等）按“域名+端口+协议”缓存 TLS 1.2 会话却不校验实际 IP 时，攻击者可以让恶意 TLS 服务器把会话 `session_id` 设为任意明文 payload；再用 DNS 重绑定或 AAAA/A 回退把下一次连接解析到 `127.0.0.1`，客户端复用会话时会把这段 payload 随 ClientHello 明文发给本地服务，形成绕过 IP 黑白名单的内网 SSRF/协议注入（memcached、Hazelcast、SMTP、FTP、syslog 等可进一步到 RCE）。

## 原理

- **TLS 1.2 会话复用**：完整握手后客户端按 host/port/scheme 缓存会话；再次连接时，ClientHello 携带上次 ServerHello 下发的 `session_id`（1 字节长度 + 最多 32 字节），服务器查到就直接用主密钥恢复会话，跳过证书校验和密钥交换。`session_id` 由服务器选择，因此恶意服务器可以把它填成攻击者想要的任意字节。
- **客户端会话缓存键不含 IP**：以复现环境 curl 7.64.1 为例，libcurl 选择可复用会话时只比较 `name`（域名）、`conn_to_host`、`port`、`scheme` 和 SSL 配置，不比较本次 DNS 解析出的 IP。域名相同、端口和协议相同，即使连接到的 IP 完全不同，也会复用旧会话并发送旧的 `session_id`。
- **IP 切换方式一：DNS 重绑定**：域名 TTL 设为 0/极短，第一次解析到攻击者 TLS 服务器；服务器返回 301 并在响应前 sleep，客户端跟随重定向并反复请求，一轮轮 301 耗尽客户端 DNS 缓存，重新解析得到 `127.0.0.1`。
- **IP 切换方式二：AAAA/A 回退**：域名 AAAA 记录指向攻击者 IPv6（运行恶意 TLS 服务器），A 记录指向 `127.0.0.1`。首次连接走 IPv6 拿到恶意 `session_id`，随后让 IPv6 服务下线；下一次请求优先连 AAAA 失败后回退到 A，连到 `127.0.0.1`，仍命中同一 TLS 会话缓存。
- **payload 如何起作用**：目标服务收到的是 ClientHello 明文流——先是 TLS 记录头/握手头/版本/32 字节 Client Random 等二进制垃圾，随后才是 `session_id` 长度字节 + 攻击者 payload 明文，后面还跟着 cipher suites 等二进制。原文抓包中 `session_id` 以 `\x0a`（换行）开头，用于结束前面那行二进制垃圾，让 memcached 等按行解析的文本协议把下一行 `set ...`/`append ...` 当作合法命令执行；Redis/Zabbix 因连接中出现 NUL 字节会断开，不能打。
- **为什么能绕 SSRF 防护**：防护校验的是 URL/域名或首次解析的 IP，攻击者始终使用同一个合法域名；IP 变化发生在 DNS 层，注入发生在 TLS 握手层，不依赖 HTTP 请求体或重定向到内网 URL。

## 触发条件

- 存在可由攻击者指定 URL 的出站请求（服务端 SSRF、爬虫/预览、WebHook，或浏览器 fetch），且客户端跟随重定向。
- 受害客户端复用 TLS 1.2 会话，且会话缓存键不含 IP；需要用 TLS 1.2（会话 ID 复用）；TLS 1.3 的 PSK/ticket 机制不同，不能照搬。
- 攻击者能控制域名解析（自建权威 DNS 或使用短 TTL 重绑定服务），并能让恶意 TLS 服务器返回 301/停止服务。
- 内网目标服务接受明文文本协议且容忍 payload 前后的二进制垃圾，并可从受害主机访问（典型 `127.0.0.1:11211` memcached）。

## 利用步骤

1. 准备恶意 TLS 1.2 服务器：把 ServerHello 的 `session_id` 设为目标协议 payload（如 memcached 的 `\nset <key> 0 0 <len>`，以换行开头截断前导垃圾行，整体控制在 32 字节内），对请求返回 301 指向自身，并在响应前 sleep。
2. 配置域名：`dns.example.com A <DNS_IP>`，`tls.example.com NS dns.example.com`；权威 DNS 逻辑第一次回答攻击者 TLS 服务器地址，之后回答 `127.0.0.1`（按查询次数或耗尽 TTL 切换）。
3. 让受害客户端请求 `https://tls.example.com:<目标端口>/` 并允许重定向；首次握手拿到恶意 `session_id`，多次 301 后 DNS 重新解析到 `127.0.0.1`，客户端复用会话并把 `session_id` 发往本地服务。
4. 在本地目标端口观察/验证：收到 `set ...` 等协议命令并产生效果（memcached 写入、SMTP 发信等）。
5. AAAA/A 方案替代第 2-3 步：AAAA 指向攻击者 IPv6、A 指向 `127.0.0.1`，首次连通后关停 IPv6 服务，迫使客户端回退 IPv4。

## PoC

以下为最小化复现骨架（域名、证书、payload 均用占位值；原文复现需改写 tlslite-ng，因为原版在 301 后会报 unexpected_message）：

```bash
# 1) 恶意 DNS：tls.example.com 首次解析到攻击者 TLS 服务器，之后解析到 127.0.0.1
dns.example.com.   A    <DNS_IP>
tls.example.com.   NS   dns.example.com.

# 2) 恶意 TLS1.2 服务器：ServerHello.session_id = 目标协议 payload
#    （例如 memcached 命令前缀 set 10.20.124.208 0 0 5），301 前 sleep
python3 tls.py server --max-ver tls1.2 -k server.key -c server.crt 0.0.0.0:11212

# 3) 受害端跟随重定向请求同一合法域名
curl -4 -kvL https://tls.example.com:11212/

# 4) 本地 memcached 监听 11212 时，ClientHello 中会带着明文命令：
#    set 10.20.124.208 0 0 5
```

说明：`session_id` 上限 32 字节，只能容纳命令前缀/短命令；实测多次 301 后才切换 IP（原文 5 次），且首次 301 后未修补的 tlslite-ng 会报 TLS 错误，需要修改其会话复用/告警处理才能继续循环。本卡未在本机复跑。

## 变体与关联

- **受影响的客户端**（公开测试结论，版本会变化，复现前需实测）：Java HttpsURLConnection、WebKit、Chrome、curl/libcurl、iOS/Android SSDP、node-fetch/axios 为 Yes；Firefox 按 IP 缓存会话、Python requests 不复用会话，为 No；Go http client 当时尚未缓存会话。
- **可打的内网目标**：memcached（常见到 RCE 的路径）、Hazelcast（Java 应用常见）、SMTP、FTP、syslog（危害较低）为 Yes；Redis、Zabbix 因 NUL 字节断开为 No；MySQL/Postgres/FastCGI 视实现可能是 Maybe。
- 与常规 DNS 重绑定 SSRF 的区别：常规重绑定在 HTTP 层访问内网 HTTP 服务；本卡在 TLS 会话层注入，能打非 HTTP 的文本协议。
- 关联：`web-generic-ssrf-dns-rebinding-double-resolution-bypass`（重绑定基础）、gopher 协议 SSRF 卡（同为“把字节灌进内网协议”）、memcached 未授权/RCE 相关卡。
- 若目标只允许 HTTPS 且固定解析 IP（curl --resolve），本手法失效。

## 检测与防御

- SSRF 防护应“解析一次、固定 IP 连接”（如 curl `--resolve`、自建 transport 固定 dial 地址），不要只校验 URL 或首次 DNS 结果；限制/禁止重定向，禁止跨 IP 的 TLS 会话复用。
- 客户端库应把解析后的 IP 纳入 TLS 会话缓存键，或在 IP 变化时清空会话缓存；及时升级已修复的 curl/运行时。
- 出站防火墙禁止访问 `127.0.0.0/8`、内网与云元数据；内网服务（memcached、Hazelcast、SMTP、FTP）不要无认证暴露，至少绑定内网并加访问控制。
- 检测信号：同一域名在极短时间多次解析到不同 IP（TTL 0）、同一 URL 反复 301、TLS ClientHello 的 `session_id` 出现可打印 ASCII/协议关键字、内网服务端口收到 TLS 握手字节、curl 日志出现 `SSL_ERROR_SYSCALL`/`unexpected_message` 后仍连接新 IP。
