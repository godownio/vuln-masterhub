---
id: web-generic-ssrf-java-dns-rebinding-ttl-zero-double-resolution
title: Java SSRF 校验的 DNS 重绑定绕过：InetAddress 校验与 HttpURLConnection 连接两次解析，TTL=0 域名首答公网 IP 再答 127.0.0.1（需先使 Java DNS 地址缓存 TTL 为 0）
type: scenario
domain: web
path: web/generic/ssrf
technique: java-ssrf-dns-rebinding-double-resolution-ttl-zero
tags:
- web
- ssrf
- java
- dns-rebinding
- toctou
- dns-ttl
- ip-blacklist
- loopback
- httpurlconnection
- inetaddress
- internal-service
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:42:23+08:00'
  notes: 已对照原文核对：InetAddress.getByName 校验与 HttpURLConnection.connect 两次解析、自建 TTL=0 DNS 首答公网再答 127.0.0.1、Java 地址缓存 TTL 归零三入口（含负缓存属性辨析）、逐跳重定向校验下仍成立；PoC 与步骤一致。未验证点：未实际复现。
url: /docs/web/generic/ssrf/web-generic-ssrf-java-dns-rebinding-ttl-zero-double-resolution/
draft: false
kb_aliases:
- Java DNS 重绑定 SSRF
- Java SSRF DNS Rebinding
- InetAddress.getByName 重绑定
- HttpURLConnection DNS rebinding
- Java DNS 缓存 TTL 归零绕过
- sun.net.inetaddr.ttl=0
- 自建 DNS 服务器首答公网再答回环
- 校验与连接两次 DNS 解析
---

## 一句话结论

Java Web 应用的 SSRF 防护若先用 `InetAddress.getByName(host)` 把 URL 主机名解析成 IP 并判断是否内网、随后又用 `HttpURLConnection` 发起连接，校验解析与连接解析是两次独立的 DNS 查询（TOCTOU）；攻击者自建 TTL=0 的权威 DNS，让同一域名第一次解析返回能通过校验的公网 IP、之后全部返回 `127.0.0.1`，即可让看似通过校验的 SSRF 打到只监听在本机的内部服务。该绕过的前提是目标 JVM 的 DNS 地址缓存 TTL 已为 0（如 `-Dsun.net.inetaddr.ttl=0`）且解析链路没有额外缓存；Java 默认地址缓存（约 10s）下默认不成立。

## 原理

- **校验与使用分离（TOCTOU）**：示例 `checkSSRF(url)` 的流程是：取 URL 的 Host → `InetAddress.getByName(host)` 解析出 IP（第 1 次 DNS 查询）→ `isInnerIp` 判断是否属于 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、127.0.0.0/8 内网段 → 通过后 `new URL(url).openConnection()` 并 `connect()`（第 2 次 DNS 查询）→ 对 3xx 响应手动取 `Location`，对跳转 URL 重新走校验（`setInstanceFollowRedirects(false)`、`setUseCaches(false)`）→ 校验通过后业务层再真正请求 URL（第 3 次 DNS 查询）。`InetAddress.getByName` 得到的 IP 只用于判断，并没有被固定到随后 `HttpURLConnection` 建立连接所使用的地址上。
- **DNS 重绑定**：攻击者控制某个域名的权威 DNS（把该域名的 NS 指向自己的 DNS 服务器）。服务器对同一主机名的连续 A 查询按查询次数作答：第 1 次返回一个公网 IP（能通过"非内网"校验，示例是攻击者自己的公网服务器地址），之后全部返回 `127.0.0.1`。于是校验阶段解析到公网 IP → 放行；`HttpURLConnection.connect()` 或业务请求解析到 `127.0.0.1` → 请求实际打到目标主机回环地址上的内部服务。
- **TTL 必须为 0**：DNS 记录带 TTL（缓存时间）。TTL>0 时，两次解析之间本机或解析器会命中第一次的缓存、再次返回公网 IP，重绑定失败。因此自建 DNS 对 A 记录返回 `ttl=0`，并且整条解析路径上都不能有额外缓存（见下一条）。
- **解析路径上的缓存层级**：查询先到本地 DNS（`/etc/resolv.conf`），有缓存直接返回；无缓存才问远程 DNS。Linux 默认不做 DNS 缓存（除非跑 nscd 等），macOS 与 Windows 系统默认会缓存；公共解析器 8.8.8.8 也不缓存该记录。示例中同一套配置在 macOS 上不成功、换 Linux 后成功；`dig @8.8.8.8` 连查两次可看到先返回公网 IP、再返回 `127.0.0.1`。
- **Java 特有的门槛——DNS 地址缓存 TTL**：Java 的 `InetAddress` 会缓存解析结果，缓存期内对同一主机名的再次解析不再发出 DNS 查询（示例应用默认 TTL 约 10s）。因此**默认配置的 Java 应用不会被 DNS 重绑定绕过**，这是 Java 与 PHP（默认每次重新解析）的关键差异。示例给出把缓存 TTL 归零的三种入口：
  1. JVM 启动参数 `-Dsun.net.inetaddr.ttl=0`；
  2. 代码中 `java.security.Security.setProperty("networkaddress.cache.negative.ttl", "0")`；
  3. 修改 JRE `lib/security/java.security` 中对应属性为 0。
  （示例第 2、3 种写的是负缓存属性 `networkaddress.cache.negative.ttl`；JDK 中控制正向解析缓存 TTL 的安全属性名为 `networkaddress.cache.ttl`，旧系统属性名为 `sun.net.inetaddr.ttl`，复现时以目标 JDK 实际生效的属性为准。）
- **为什么"逐跳校验重定向"也挡不住**：该绕过不依赖重定向，而是同一 URL 的主机名在"校验解析"和"连接解析"两个时刻得到不同答案；即便每个跳转 URL 都重新校验，第一次连接本身就已经被导向内网。
- **结果**：目标机把 80 端口限制为仅本机可访问；提交 `/checkssrf?url=http://<重绑定域名>` 后，接口返回了该 80 端口页面的内容（`It works.`），证明请求确实落到 `127.0.0.1:80`，内网访问限制被绕过。

## 触发条件

- SSRF 校验对主机名做 DNS 解析并按 IP 判断是否内网，但真正建立连接时 Java HTTP 客户端再次独立解析，且没有把校验得到的 IP 固定到连接上。
- 目标 JVM 的 DNS 地址缓存 TTL 为 0（或足够短，使校验解析与连接解析之间缓存失效），例如启动参数 `-Dsun.net.inetaddr.ttl=0`、或把 `networkaddress.cache.ttl`（旧系统属性 `sun.net.inetaddr.ttl`）设为 0；默认地址缓存 TTL 下不成立。
- 服务器操作系统与本地解析链路不额外缓存：Linux 默认无 DNS 缓存（未跑 nscd 等）；macOS 与 Windows 本机默认缓存。
- 攻击者能控制被查询域名的权威 DNS：按查询次序先回公网 IP，之后回 `127.0.0.1`，A 记录 TTL=0。
- 目标主机上有只监听或只允许 127.0.0.1 访问的 HTTP 服务，其端口和路径可知或可探测。
- 目标允许出站 DNS 查询与 HTTP 请求；校验函数本身只做内网段判断（示例只查 10/8、172.16/12、192.168/16、127/8 四段）。

## 利用步骤

1. 审计校验函数：确认是否先解析主机名判断内网、随后请求时客户端再次解析（如 `InetAddress.getByName` + `HttpURLConnection.connect()`）；同时看是否逐跳校验重定向（逐跳校验不影响重绑定）。
2. 搭建权威 DNS：把攻击域名的 NS 指向自建 DNS 服务器；服务器统计对目标主机名的查询次数，第 1 次答公网 IP（如自己的公网服务器地址），第 2 次起答 `127.0.0.1`，A 记录 TTL 设为 0（示例用 Twisted `twisted.names` 的 `DynamicResolver` 实现，Python 2 环境）。
3. 确认无缓存干扰：目标 JVM 关闭 DNS 地址缓存（`-Dsun.net.inetaddr.ttl=0` 或安全属性设 0）；目标系统为默认不缓存的 Linux（未启用 nscd）；公共解析器如 8.8.8.8 不缓存。用 `dig @8.8.8.8 <攻击域名>` 连查两次，确认返回值由公网 IP 变为 `127.0.0.1`。
4. 触发：把 `http://<攻击域名>[:端口]` 作为 SSRF 的 url 参数提交给校验接口（示例 `GET /checkssrf?url=http://<攻击域名>`）。
5. 校验阶段第 1 次解析得到公网 IP 通过；随后 `connect()` 或业务请求的再次解析得到 `127.0.0.1`，请求发往本机内部服务；观察接口响应是否回显内网内容（示例回显出仅本机 80 端口页面的 `It works.`）。
6. 若 80 端口不是目标服务，改试其它常见内部端口；若被缓存挡住，先排除 JVM 地址缓存或本地 DNS 缓存残留。

## PoC

自建动态 DNS 服务器（按查询次数切换回答，TTL=0；结构取自示例的 Twisted 实现）：

```python
from twisted.internet import reactor, defer
from twisted.names import client, dns, server

count = {}
class DynamicResolver(object):
    def _doDynamicResponse(self, query):
        name = query.name.name
        ip = "203.0.113.10" if count.get(name, 0) < 1 else "127.0.0.1"  # 首次公网 IP，之后回环
        count[name] = count.get(name, 0) + 1
        answer = dns.RRHeader(
            name=name, type=dns.A, cls=dns.IN, ttl=0,
            payload=dns.Record_A(address=ip.encode(), ttl=0),
        )
        return [answer], [], []
    def query(self, query, timeout=None):
        return defer.succeed(self._doDynamicResponse(query))

factory = server.DNSServerFactory(
    clients=[DynamicResolver(), client.Resolver(resolv='/etc/resolv.conf')]
)
reactor.listenUDP(53, dns.DNSDatagramProtocol(controller=factory))
reactor.run()
```

```text
# 连续两次 dig：第一次公网 IP，第二次 127.0.0.1，TTL 0
dig @8.8.8.8 rebind.example.com
dig @8.8.8.8 rebind.example.com

# 目标 JVM 先关闭 DNS 地址缓存（三选一）：
#   -Dsun.net.inetaddr.ttl=0 / Security.setProperty(...) / 修改 java.security

# 触发 SSRF 校验 + 请求
curl 'http://target-app.example:8080/checkssrf?url=http://rebind.example.com'
# 绕过成功时返回仅本机 80 端口才可见的页面内容（示例为 It works.）
```

## 变体与关联

- **与其他语言的差异**：PHP 默认不缓存 DNS 结果，同一套"首答公网、再答 127.0.0.1、TTL=0"的域名可直接绕过只解析一次的 SSRF 校验；Java 则需先让地址缓存 TTL 归零。通用双解析 TOCTOU 见 [[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]（Python `gethostbyname` 校验 + 请求库再解析）；PHP 组件多次解析示例见 [[web-generic-ssrf-ueditor-php-1433-catchimage-dns-rebinding-triple-resolution]]。
- **重定向校验是另一条链**：不逐跳校验重定向的实现可被 302 直接带到内网，不需要重绑定，见 [[web-generic-ssrf-private-ip-check-302-redirect-localhost-trust]]；本卡场景的代码已做逐跳校验，仍被重绑定绕过。
- **Java 客户端变体**：`InetAddress.getAllByName`、`URL.openConnection()`、OkHttp、Apache HttpClient 等在连接阶段都会再次解析；任何"校验时解析 IP、连接时不固定该 IP"的实现都适用。若客户端有连接池/keep-alive 复用已有连接，则不会重新解析，需等新建连接。
- **黑名单不完整可直打**：示例 `isInnerIp` 只覆盖 10/8、172.16/12、192.168/16、127/8，`169.254.0.0/16`（云元数据）、`0.0.0.0` 等未拦截，可不依赖重绑定直接访问；打云元数据见 [[web-generic-ssrf-cloud-metadata]]。
- **DNS 服务端变体**：也可用公开的重绑定域名服务（返回两条 A 记录或轮流返回），但 Java 地址缓存与本地缓存仍决定能否成功；按查询次数状态切换的自建 DNS 可控性最好。

## 检测与防御

- **彻底修复（钉住 IP）**：校验阶段解析得到的 IP 必须用于后续连接（自定义 DNS resolver/连接工厂，或直接对该 IP 建连并设置 Host 头），禁止连接时再次解析；每一跳重定向都按同一方式校验并钉住 IP。
- **连接层兜底**：连接建立后检查对端地址（`Socket.getInetAddress()` / `getpeername`），拒绝环回、私网、链路本地与保留地址；出站请求统一经出站代理做域名解析与 IP 校验。
- **加固**：用目标域名/端口白名单而非仅 IP 黑名单；内部服务加认证，不把"仅本机可访问"当安全边界；出站 DNS 限定到受控解析器，并对解析结果变化告警。
- **检测**：同一域名短时间多次解析且结果在公网与环回/私网之间变化；应用日志中校验阶段解析结果与实际连接对端不一致；JVM 被配置为 `sun.net.inetaddr.ttl=0`、`networkaddress.cache.ttl=0` 或缓存 TTL 明显偏短；外部可控域名 TTL 为 0 的解析查询；出站连接目标从公网地址变为 127.0.0.1/内网的异常。
- **关于默认 TTL**：Java 默认地址缓存使该手法在默认配置下不成立，但这是运行时默认值而非防护设计——只要部署、代码或框架把 TTL 调成 0（示例中的做法），或解析链路发生变化，绕过即恢复；根本修复仍是把校验解析结果钉到连接上。
