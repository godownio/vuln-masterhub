---
id: web-generic-ssrf-php-regex-blacklist-ipv4-numeric-notation-bypass
title: PHP curl SSRF 正则黑名单绕过：把 IPv4 写成整数/十六进制/八进制（167772163、0x0A000003、01200000003）或点分混合形式，curl 仍解析为真实内网地址
type: scenario
domain: web
path: web/generic/ssrf
technique: ipv4-numeric-notation-regex-blacklist-bypass-php-curl
tags:
- ssrf
- blacklist
- ip-encoding
- php
- curl
- regex-bypass
- url-parsing
- webhook
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1453
  verified_at: '2026-12-21T04:17:02+08:00'
  notes: 已对照译文原文与 11 张截图核对：Part2 的 PHP preg_match 正则黑名单代码、10.0.0.3 的整数/十六进制/八进制及点分混合写法、curl 解析实测（内网 Flask 服务回显）一致；原文正文 167722163 为 167772163 笔误（原文数值换算块给出整数 167772163），卡内按正确值写；265.0.0.3 的 Node 字节溢出是原文作者自述未能复现的变体，卡内已注明待验证。无 CVE、无版本信息，未填 affected_versions 正确。dedup 仅自身 duplicate，等价 IP 表示的 Node/WHATWG 卡等 16 条 related 均非同环境同链。未复跑环境。
url: /docs/web/generic/ssrf/web-generic-ssrf-php-regex-blacklist-ipv4-numeric-notation-bypass/
draft: false
kb_aliases:
- IPv4 整数形式 SSRF
- 167772163 绕过黑名单
- '0x0A000003'
- '01200000003'
- ip2long 等价 IP
- 点分十六进制 IP
- 八进制 IP 绕过正则
- 等价 IP 表示绕过
---

## 一句话结论

SSRF 防护若用正则/字符串匹配去拦内网 IP（如 `preg_match('#^https?://10.0.0.3#i')`），把同一 IPv4 换写成 32 位整数 `http://167772163`、十六进制 `http://0x0A000003`、八进制 `http://01200000003`（或点分混合 `0x0A.0x00.0x00.0x03`、`012.00.00.03`）即可绕过字面匹配，而 PHP curl 会把它解析成真实的 10.0.0.3 并发出请求。

## 原理

- **IPv4 的等价数值表示**：IPv4 地址本质是 32 位整数，点分十进制只是书写习惯。`10.0.0.3` = 十六进制 `0A.00.00.03` = 32 位整数 167772163 = 十六进制 `0x0A000003` = 八进制 `01200000003`（PHP 里可用 `ip2long` 互转）。
- **校验端的字面匹配失效**：黑名单用 `preg_match('#^https?://10.0.0.3#i', $handler)` 之类的正则匹配地址字符串，`http://0x0A000003/` 与字面量不相等，被放行。
- **执行端按数值重新解析**：`curl` 收到 `http://0x0A000003/` 时按 inet_aton 风格把纯数字/`0x`/前导零分段解析为同一个 32 位地址 10.0.0.3，连接发往真实内网主机——校验与执行之间的语义鸿沟导致绕过（原文 Php curl 环境实测成功，返回内网 10.0.0.0/8 专属服务的内容）。
- **点分混合也有效**：`http://0x0A.0x00.0x00.0x03`、`http://012.00.00.03` 同样被 curl 接受（原文实测）。
- **同源问题**：原文提到某些 NodeJS 应用服务器可能对超 255 的段做 8 位溢出（如 `http://265.0.0.3` 回绕成 10.0.0.3），但作者未能复现，属待验证变体。

## 触发条件

- 应用提供"输入 URL 服务器代发请求并回显响应"的功能（如 WebHook 回调调试/测试接口，原文即 OUTGOING WEBHOOK 测试页）。
- SSRF 防护是正则/字符串黑名单（对私有网段地址做字面拦截），且允许 `http(s)://` 后接非常规主机表示。
- 底层 HTTP 客户端（如 PHP curl）接受整数/十六进制/八进制/前导零的 IPv4 写法并解析为真实地址（不同语言/库接受程度不同，需实测）。

## 利用步骤

1. 对照验证：提交 `http://10.0.0.3/` 被过滤器拦（返回受限提示），确认黑名单是字面匹配。
2. 用等价表示逐一尝试：`http://167772163/`、`http://0x0A000003/`、`http://01200000003/`、`http://0x0A.0x00.0x00.0x03/`、`http://012.00.00.03/`。
3. 回显到内网服务的响应即证明绕过；同法可访问 localhost（`http://2130706433/`、`http://0x7f000001/` 等）与云元数据地址。

## PoC

```php
// 漏洞形态（原文 Part2 示例，PHP + curl 的 WebHook 测试接口）
if (preg_match('#^https?://#i', $handler) !== 1) {
  echo "Wrong scheme! You can only use http or https!"; die();
} else if (preg_match('#^https?://10.0.0.3#i', $handler) === 1) {
  echo "Restricted area!"; die();          // 字面黑名单
}
// 之后用 curl 请求 $handler 并回显响应
```

```text
# 目标 10.0.0.3 的等价写法（curl 均能解析并发起连接）
http://167772163/             # 32 位整数
http://0x0A000003/            # 全十六进制
http://01200000003/           # 全八进制
http://0x0A.0x00.0x00.0x03/   # 点分十六进制（每段 0x 前缀）
http://012.00.00.03/          # 点分八进制（前导零）

# 其他目标参考
127.0.0.1 -> http://2130706433/  http://0x7f000001/  http://0177.0.0.1/
```

## 变体与关联

- **变体**：点分各段任意混用进制、省略中间段（`http://167772163` 等价于 `http://10.0.0.3`）；超 255 段溢出（`265.0.0.3`）在部分 Node 应用成立但原文未复现。
- **关联**：等价 IP 表示绕过字符串黑名单的 Node/WHATWG 版本见 `web-generic-ssrf-ip-notation-blacklist-bypass`；校验端与执行端解析器分歧见 `web-generic-ssrf-url-parser-differential-allowlist-bypass`；黑名单语义鸿沟的其它形态（userinfo、反斜杠、DNS 重绑定）见 `web-generic-ssrf-url-userinfo-prefix-allowlist-bypass`、`web-generic-ssrf-python-urlparse-urllib3-backslash-bypass`。
- **背景**：这是“WebHook 测试接口 SSRF”教学环境（`ssrf-lab`）里的 Part2 手法；同一系列里还有 file:// 读本地文件（`file:///etc/passwd` 回显）与云元数据读取（`http://169.254.169.254/...`）的基础利用。

## 检测与防御

- **不要做字符串黑名单**：正则过滤 IP 字面量不可靠，原文结论是“正则网络过滤不是可行方法”。
- **正确做法**：解析 URL 取 hostname → DNS 解析成 IP → 按网段（回环、RFC1918 私网、链路本地 169.254.0.0/16、云元数据地址等）拦截，并让“校验的 IP”=“实际连接的 IP”（自定义 lookup/连接钩子防 DNS 重绑定）。
- **协议白名单**：只允许 http/https（scheme 白名单），并用网络层出口过滤（egress firewall）作为最终防线。
- **检测**：出站请求 URL 的主机部分出现纯数字、`0x` 前缀、前导零分段等异常写法时告警。
