---
id: web-generic-ssrf-gopher-grpc-cleartext-checkhealth-command-injection
title: gopher SSRF 直连内网 gRPC（明文 HTTP/2）：伪造 CheckHealth 一元调用，ip/port 拼入 sh -c 的 nc 命令注入
type: scenario
domain: web
path: web/generic/ssrf
technique: gopher-grpc-cleartext-checkhealth-command-injection
tags:
- ssrf
- gopher
- grpc
- http2
- command-injection
- go
- ruby
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1033
  verified_at: '2026-12-10T07:33:27+08:00'
  notes: 已对照原文核对；图17/18显示Eldoria Advanced页与connect-realm触发状态，与卡一致；gRPC帧为原文整段blob，卡内为HTTP/2 prior-knowledge骨架概括，标medium合理；Ruby类污染JSON与Go CheckHealth拼接注入代码与原文一致
url: /docs/web/generic/ssrf/web-generic-ssrf-gopher-grpc-cleartext-checkhealth-command-injection/
draft: false
kb_aliases:
- gopher 打 gRPC
- HTTP/2 prior knowledge gRPC
- CheckHealth 命令注入
- nc -zv 拼接注入
- Eldoria Realms
---

## 一句话结论

内网 gRPC 服务只监听 127.0.0.1 时，可用 SSRF 的 gopher 能力发送任意 TCP 字节：按 HTTP/2 prior-knowledge 格式拼出 `PRI * HTTP/2.0` 前言、SETTINGS 与 HEADERS/DATA 帧，携带 `application/grpc` 调用 `CheckHealth`；Go 服务端把请求里的 `ip`、`port` 直接拼进 `sh -c "nc -zv "+ip+" "+port`，把 `port` 填成 `1337; cp /flag* <webdir>/flag.txt` 即可命令执行并把 flag 搬到可访问路径。

## 原理

- **gopher 提供任意 TCP 写入**：SSRF 若支持 gopher（curl 7.x 编译带协议支持），URL 的 `gopher://host:port/_<payload>` 会把 payload（URL 解码后）原样写入 TCP 连接，无需目标说 HTTP。
- **gRPC 明文协议可手工构造**：gRPC over HTTP/2（h2c，prior knowledge）由固定前言 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`、SETTINGS 帧、HEADERS 帧（`:method POST`、`:path /<service>/CheckHealth`、`content-type: application/grpc`）和 DATA 帧组成；DATA 里的 gRPC 消息为 1 字节压缩标志 + 4 字节大端长度 + protobuf 负载（本例如 `ip="127.0.0.1"`、`port="1337; cp /flag* ..."`）。服务端按帧解析后正常派发一元调用，不需要 TLS。
- **命令拼接**：`func healthCheck(ip, port string)` 中 `cmd := exec.Command("sh", "-c", "nc -zv "+ip+" "+port)` 未做转义，port 里的 `;` 把后续命令作为独立语句执行；`nc -zv` 失败不影响 `;` 后命令。
- **前置污染**：应用（Ruby）的 `recursive_merge` 允许按 key 反射写实例变量，攻击者用 `{"class":{"superclass":{"realm_url":"gopher://..."}}}` 改写类属性 `realm_url`；随后 `connect-realm` 路由用 `Open3.capture3("curl", "-o", "/dev/null", "-w", "%{http_code}", uri)` 请求该 URL，形成 SSRF。类污染原语见 [[code-analysis-vuln-discovery-ruby-recursive-merge-class-pollution]]。

## 触发条件

- 应用存在可改写 URL/目标地址的 SSRF，且底层客户端（本例 curl 7.70.0）支持 gopher。
- 内网存在明文 gRPC（h2c）服务，且某个方法把请求字段拼进 shell 命令。
- 前置需要能污染 SSRF 目标（本例 Ruby 递归合并类污染；其它改写 URL 配置的漏洞同样可作入口）。
- 目标 gRPC 服务端口可从 SSRF 发起端访问（本例 127.0.0.1:50051）。

## 利用步骤

1. 先污染 SSRF 目标为 `gopher://127.0.0.1:50051/_<URL 编码的 HTTP/2 字节流>`（污染 JSON 见 PoC）。
2. 触发 SSRF 路由（本例 `GET /connect-realm`），curl 把字节流写入 gRPC 端口。
3. 字节流按 HTTP/2 prior knowledge 构造：前言 + SETTINGS + HEADERS（`:path` 指向 CheckHealth 方法）+ DATA（protobuf 里的 port 带注入命令）。
4. gRPC 服务执行 `sh -c "nc -zv <ip> <port>"`，port 中的 `; cp /flag* /app/eldoria_api/public/flag.txt` 执行，把 flag 复制到 Web 静态目录。
5. 访问 `/flag.txt` 读取。

## PoC

Ruby 类污染（前置）：

```json
{"class": {"superclass": {"realm_url": "gopher://127.0.0.1:50051/_<HTTP2_FRAMES_URLENCODED>"}}}
```

gRPC 消息中的注入字段（DATA 帧内 protobuf 的 port 值）：

```text
1337; cp /flag* /app/eldoria_api/public/flag.txt
```

HTTP/2 字节流骨架：

```text
PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n
<SETTINGS 帧>
<HEADERS 帧: :method POST, :path /<pkg>.HealthService/CheckHealth, content-type application/grpc>
<DATA 帧: gRPC 消息头 00 <len:4B BE> + protobuf{ ip:"127.0.0.1", port:"1337; cp /flag* ..." }>
```

原文使用预先构造好的整段 URL 编码 gRPC 帧作为 `realm_url`，污染后请求 `connect-realm` 即完成调用；未展开逐帧构造细节，可用 grpcurl/自写 h2 客户端对同一 proto 生成等价字节。

## 变体与关联

- gopher 打内网协议的其他变体：[[web-generic-ssrf-gopher-postgresql-startup-query-termination]]、[[web-generic-ssrf-gopher-fastcgi-fpm-auto-prepend]]、[[web-generic-ssrf-curl-gopher-mysql-tcpdump-replay]]；本卡新增 h2c gRPC 这一类。
- 前置污染原语：[[code-analysis-vuln-discovery-ruby-recursive-merge-class-pollution]]（Ruby 递归合并类污染）。
- 同类参数拼接命令注入：[[iot-glinet-s2s-enable-echo-server-port-cmd-injection-cve-2024-39226]]（数值字段原始字符串拼 shell）。

## 检测与防御

- 检测：SSRF 代理请求出现 `gopher://`、二进制 HTTP/2 前言 `PRI * HTTP/2.0`；内网 gRPC 端口出现非常规客户端（无 TLS、帧序列异常）；gRPC 服务日志里 CheckHealth 的 ip/port 含 `;`、`|`、`$()` 等字符；Web 目录出现从 /flag 复制来的文件。
- 防御：SSRF 出站限制协议（禁用 gopher/dict/file）与目标网段；内网 gRPC 服务加认证（mTLS/token），不要只依赖监听 127.0.0.1；命令执行用参数数组/`exec.Command("nc", "-zv", ip, port)` 并校验 ip/port 格式（IP 用解析器、端口限数字范围）；Ruby 递归合并禁止写反射属性（见关联卡）；Web 目录与系统敏感文件隔离。
