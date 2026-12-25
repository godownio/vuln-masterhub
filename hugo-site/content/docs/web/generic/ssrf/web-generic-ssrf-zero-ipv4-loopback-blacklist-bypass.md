---
id: web-generic-ssrf-zero-ipv4-loopback-blacklist-bypass
title: SSRF 黑名单屏蔽 127/::1/local 时用 0.0.0.0 访问本机：Linux 上连接 0.0.0.0 落到回环
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-zero-ipv4-loopback-bypass
tags:
- web
- ssrf
- ip-bypass
- loopback
- blacklist
- ssrf-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1409
  verified_at: '2026-12-20T06:16:49+08:00'
  notes: 已对照原文核对 127/::1/local 关键词黑名单与 0.0.0.0 绕过；0.0.0.0 连接落到回环为 Linux 行为，未实测
url: /docs/web/generic/ssrf/web-generic-ssrf-zero-ipv4-loopback-blacklist-bypass/
draft: false
kb_aliases:
- SSRF 0.0.0.0 绕过
- 0.0.0.0 访问 localhost
- 零地址回环 SSRF
- 127关键词黑名单绕过
- 0.0.0.0 loopback
---

## 一句话结论

当 SSRF 的 URL 过滤只做字符串黑名单（拦 `127`、`::1`、`local` 等关键词）而未解析并规范化 IP 时，把 host 换成 `0.0.0.0` 即可绕过：Linux 上 `connect()` 到 `0.0.0.0` 会落到本机回环，等价访问 localhost 上的服务。

## 原理

- **字符串黑名单的盲区**：过滤看到 URL 里不含 `127`/`::1`/`local` 就放行，但没把主机名解析为 IP 再判回环/内网；`0.0.0.0` 字面量不含任何被拦关键词。
- **0.0.0.0 的语义**：它是 IPv4 未指定地址；Linux 内核把对 `0.0.0.0` 的连接路由到本机回环（实际到达 `127.0.0.1`），因此服务端请求 `http://0.0.0.0:<port>/...` 等价请求本机上的服务。（在不同系统/内核上行为可能不同，需以目标环境实测为准。）
- **可攻击面**：仅监听回环或只对本机开放的管理/调试路径、按来源 IP 判断“本地”的可信路由、截图/预览类同源接口等；若过滤还拦了全部私网/回环网段（如 `0.0.0.0/8`）或解析后校验 IP，则本绕过失效。
- **为什么常与 blacklist 共存**：开发常见 `if ("127" in url or "::1" in url or "local" in url): reject` 这类写法，漏了短写、小数/整数、十六进制、`0.0.0.0`、`[::]` 等 IPv4/IPv6 等价表示。

## 触发条件

- 存在服务端抓取用户 URL 的功能（截图、Webhook、图片抓取、URL 预览等）。
- 过滤只对 URL 字符串匹配关键词（`127`、`::1`、`local` 等），未解析/规范化 IP 后做回环和私网判断。
- 目标运行在 Linux（或对 `0.0.0.0` 连接落到回环的环境），且目标服务监听在本机。
- 需要访问的本机路由与攻击者可达的请求路径存在 trust 关系（如按来源 IP 判定本地可信、仅本机可访问等）。

## 利用步骤

1. 确认 SSRF 入口并探测其过滤规则：提交 `http://127.0.0.1:<port>/`、`http://localhost:<port>/` 看是否被拦/报错。
2. 换 `http://0.0.0.0:<port>/` 访问同一路径，观察响应/截图/错误差异是否变化，判断是否到达本机服务。
3. 枚举本机端口/路由（结合已知框架默认端口、报错信息），寻找仅回环可达的管理接口、按“本地登录”授予能力的功能或凭据接口。
4. 若回环打到的接口需要登录态，先经该 SSRF 以本机身份完成登录/访问流程（如 `http://0.0.0.0/?action=login`），再用同一入口触发后续操作。
5. 若 `0.0.0.0` 也被拦，依次尝试其他等价写法：`127.1`、整数 `2130706433`、八进制 `0177.0.0.1`、十六进制 `0x7f000001`、`[::]`、`[::ffff:127.0.0.1]`、DNS 重绑定等。

## PoC

```text
# 黑名单关键词：127 ::1 local
GET /?action=shot&url=http://127.0.0.1:8000/admin        -> 被拦截
GET /?action=shot&url=http://localhost:8000/admin        -> 被拦截
GET /?action=shot&url=http://0.0.0.0:8000/admin           -> 通过，请求落到本机 127.0.0.1:8000
```

```python
# 探测示例（截图/抓取型 SSRF 只能看回显或差异）
import requests
for host in ["127.0.0.1", "localhost", "0.0.0.0", "127.1", "[::]"]:
    r = requests.post(TARGET, data={"url": f"http://{host}:8000/admin"}, timeout=10)
    print(host, r.status_code, len(r.content))
```

## 变体与关联

- 相关同类绕过：[[web-generic-ssrf-short-form-ip-302-post-to-get]]（`127.1` 短写 + 302 POST→GET）、[[web-generic-ssrf-slack-ipv6-unspecified-address-redirect-bypass]]（`[::]` 绕过）、[[web-generic-ssrf-golang-idna-ascii-punycode-blacklist-bypass]]（IDNA 构造绕过）、[[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]（DNS 重绑定）。
- 产品案例：[[web-generic-ssrf-directus-cve-2026-61835-zero-ip-bypass]]（Directus 默认黑名单对 `0.0.0.0` 的处理缺陷）。
- 关联链：[[web-generic-auth-ssrf-localhost-login-css-csrf-session-cookie]]（用 `0.0.0.0` 让服务端以 localhost 登录并由 CSS 外带本地会话）。
- 边界：过滤做 DNS/IP 规范化并拦截 `0.0.0.0/8`、私网、回环、链路本地等；非 Linux 内核行为差异；请求客户端禁用不寻常地址时失效。

## 检测与防御

- **目标解析后再校验**：把 host 解析/规范化成 IP，拒绝回环、私网、链路本地、未指定地址（含 `0.0.0.0`、`::`、短写/整数/十六进制形式）；仅允许白名单域名与协议/端口。
- **网络隔离**：出站代理/独立网段，默认拒绝访问本机与内网；禁用自动重定向；服务端不做基于来源 IP 的信任判断。
- **检测**：审计 SSRF 入口的 URL 参数，出现 `0.0.0.0`、`127.1`、整数/十六进制/八进制 IP、`[::]` 等异常主机写法时告警；监控服务端对回环/未指定地址的异常出站连接。
