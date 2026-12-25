---
id: web-generic-ssrf-authoritative-dns-encoded-subdomain-internal-ip-fuzz
title: 自建权威 DNS 解码编码子域返回内网 IP：IPv4 写成 hex（点分串十六进制）/int（十进制整数）/字母映射放进子域标签，SSRF 目标主机名不含内网地址字面量，可批量生成子域做内网地址 fuzz
type: scenario
domain: web
path: web/generic/ssrf
technique: authoritative-dns-encoded-subdomain-internal-ip-fuzz
tags:
- ssrf
- dns
- authoritative-dns
- ip-encoding
- waf-bypass
- internal-network
- fuzz
- hex-encoding
- decimal-ip
- subdomain
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1515
  verified_at: '2026-12-22T08:11:51+08:00'
  notes: 已对照原文全文与本地图 01.png 核对：自建权威 DNS（A ns→服务器 IP、NS test→ns.example.com、maindomain=test.example.com.）解码编码子域返回 A 记录；hex 31302e302e302e31→10.0.0.1、int 3232235777→192.168.1.1、en bjckbgikbkb→192.168.1.1 及直写 IP、-t TTL 默认 0、-y A/AAAA/CNAME/MX 编码表、Build IP List 批量生成 /24 hex 子域列表均与原文一致；工具 README 但 dig 输出与批量生成演示构成可复用的 SSRF 内网地址 fuzz 场景→手法；无版本号未设 affected_versions；dedup 仅自身与 related（nip.io、ip-notation、host-header 编码域等），非重复，--force 理由成立。
url: /docs/web/generic/ssrf/web-generic-ssrf-authoritative-dns-encoded-subdomain-internal-ip-fuzz/
draft: false
kb_aliases:
- DNS 子域编码内网 IP
- 自建 DNS 内网地址 fuzz
- hex 编码子域 A 记录
- int 编码 IP 子域
- 字母映射 IP 编码 子域
- 编码子域 SSRF 绕过 WAF
- 自建权威 DNS 解码
- 内网地址 fuzz 子域
---

## 一句话结论

在 SSRF 场景下，WAF/校验常按字符串识别内网地址（`10.x`、`192.168.x` 甚至进制写法）；攻击者可用自己的域名（NS 指向自建权威 DNS），把目标内网 IPv4 编码成子域标签——hex（点分串的十六进制，如 `10.0.0.1` → `31302e302e302e31`）、int（十进制整数，如 `192.168.1.1` → `3232235777`）或自定义字母映射（如 `bjckbgikbkb`）——由自建 DNS 解码回 IP 并返回 A 记录；这样 URL 主机名是普通域名、不含内网地址字面量，DNS 解析却落到内网 IP。工具还提供按网段批量生成「编码子域」列表做内网地址 fuzz。

## 原理

- **为什么要编码进子域**：原文动机是「因为 waf 会识别出内网地址才用的上本项目，那么 waf 大可识别进制转换这种，所以要自己写个地址转换方法」——WAF 可能既识别 `192.168.1.1` 这类字面量，也识别十进制/十六进制等常见 IP 写法；把 IP 藏进自有域名的子域标签里，URL 只有「正常看起来」的域名，只有权威 DNS 才知道它代表哪个 IP。
- **基础设施**：攻击者需要能控制一个域名的 NS 委派（原文配置示例：`A ns → 服务器IP`、`NS test → ns.example.com`，程序配置 `maindomain = test.example.com.`，注意末尾根点）。自建 DNS 解析 `<label>.test.example.com` 的查询，把 label 解码成 IPv4 并回 `A <ip>`（TTL 默认 0，可由 `-t` 指定）；也支持 AAAA/CNAME/MX 记录类型与对应编码（`MX = ipv4/ipv6/hex`、`AAAA = ipv6/int/hex`、`CNAME = ipv4/ipv6/hex`）。
- **三种编码（原文示例）**：
  - 直接 A（`-y A`，无 `-e`）：子域直接就是 IP 字符串，`dig 192.168.1.1.test.example.com` → `A 192.168.1.1`；
  - hex（`-e hex`）：`10.0.0.1` 的 ASCII 十六进制 → `dig 31302e302e302e31.test.example.com` → `A 10.0.0.1`；
  - int（`-e int`）：IPv4 的 32 位整数 → `dig 3232235777.test.example.com` → `A 192.168.1.1`；
  - en（`-e en`）：用 `lib/common.py` 把 IP 转成字母串（如 `192.168.1.1` → `bjckbgikbkb`），`dig bjckbgikbkb.test.example.com` → `A 192.168.1.1`（自定义映射，WAF 的进制正则覆盖不到）。
- **批量 fuzz**：`lib/common.py` 的 `Build IP List` 按网段（默认 /24）批量生成编码后的子域并写成文本（示例：`..._hex.txt` 每行如 `3139322e3136382e312e31.test.example.com`），可直接作为 SSRF 参数 fuzz 字典逐个提交，扫描内网存活主机/端口。
- **为什么成立**：SSRF 侧的过滤/校验看的是 URL 中的主机名字符串，而连接目标由 DNS 解析结果决定；攻击者域名解析到内网地址是合法 DNS 行为，校验层除非解析后按 IP 判断（且阻断）否则看不见目标为私网。
- **边界**：目标需能向攻击者权威 DNS 发查询（出站 DNS 可用）；SSRF 校验若在解析后拒私网 IP 则不成立（除非再叠加 DNS rebinding，见关联）；IPv6 需对应 AAAA 编码。

## 触发条件

- 存在 SSRF 点（或任何可由服务端代为解析/访问用户给定主机名的功能），目标解析器会正常查询攻击者域名的 DNS。
- 防护/校验只做 URL 字符串层面的内网地址黑名单或 WAF 规则（识别 `10./172./192.168.` 及常见进制写法等）；未在 DNS 解析后按实际 IP 拦截私网。
- 攻击者拥有可配置 NS 委派的域名（或用现成把 IP 编进域名的通配解析服务），能向目标提供 DNS 响应。
- 需要 fuzz 时，目标网段已知（私网常见 /24 等）。

## 利用步骤

1. 准备域名与权威 DNS：按原文示例配置 `A ns → 自建DNS服务器IP`、`NS test → ns.example.com`，在工具的 config 里设 `maindomain = test.example.com.`（带末尾点）；`pip install ipaddr`。
2. 启动 DNS 服务：`sudo python main.py -e hex -y A`（或 `-e int` / `-e en`；TTL 用 `-t` 指定，默认 0）。
3. 自测编码解析：`dig 31302e302e302e31.test.example.com` 应返回 `A 10.0.0.1`；`dig 3232235777.test.example.com` 应返回 `A 192.168.1.1`；en 编码用 `./lib/common.py 192.168.1.1` 生成字母串（如 `bjckbgikbkb`），`dig bjckbgikbkb.test.example.com` 返回 `A 192.168.1.1`。
4. 把 SSRF 目标 URL 的主机名换成 `<编码子域>.<你的域名>`（如 `http://31302e302e302e31.test.example.com:8080/`），让 URL 不含内网地址字面量而 DNS 落到内网 IP。
5. 批量 fuzz：`python lib/common.py 192.168.1.1` 选 `2. Build IP List`，输入网段长度（默认 24）、编码（如 hex）、根域名 → 生成编码子域列表文本，作为 SSRF 参数/端口的 fuzz 字典。
6. 从响应差异（长度/状态/报错）判断内网主机与端口存活，再换端口/路径进一步利用。

## PoC

```text
# 三种编码方式的 dig 结果（原文）
dig 192.168.1.1.test.example.com
192.168.1.1.test.example.com. 0 IN A 192.168.1.1

sudo ./main.py -e hex
dig 31302e302e302e31.test.example.com
31302e302e302e31.test.example.com. 0 IN A 10.0.0.1

sudo ./main.py -e int
dig 3232235777.test.example.com
3232235777.test.example.com. 0 IN A 192.168.1.1

./lib/common.py 192.168.1.1   # 输出字母编码 bjckbgikbkb
sudo ./main.py -e en
dig bjckbgikbkb.test.example.com
bjckbgikbkb.test.example.com. 0 IN A 192.168.1.1
```

```text
# ipListBuild 批量生成（/24，hex）
python lib/common.py 192.168.1.1
2. Build IP List → Segment Length [24] → Encoding [hex] → Server Root [test.example.com]
→ 输出文件 20170625223912_test_example_com_hex.txt：
3139322e3136382e312e31.test.example.com
3139322e3136382e312e32.test.example.com
3139322e3136382e312e33.test.example.com
...
```

```text
# 配置（原文）
A   ns     <server ip>
NS  test   ns.example.com
config: maindomain = test.example.com.
```

## 变体与关联

- **同工具的 DNS 二次 rebinding（`-r`）**：首次查询返回「安全/可信 IP」（可指定，如 8.8.8.8，默认取发起请求方地址），第二次返回目标内网 IP——该机制已有卡覆盖，见 [[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]、[[web-generic-ssrf-java-dns-rebinding-ttl-zero-double-resolution]]，本卡不重复。
- **客户端自解析的 IP 等价写法**：[[web-generic-ssrf-ip-notation-blacklist-bypass]]、[[web-generic-ssrf-php-regex-blacklist-ipv4-numeric-notation-bypass]]（十六进制/十进制/八进制直接写在 URL host，由 HTTP 客户端自己解析成 IP）；本卡是编码写在自有域名的子域标签，由攻击者权威 DNS 解码返回 A 记录，两者承载解码的一方不同。
- **公网通配 DNS 服务**：[[web-generic-ssrf-nip-io-static-dns-prefix-allowlist-bypass]]（`<trusted>.<IP>.nip.io` 前缀白名单绕过，同样支持十进制/十六进制 IP 段）；本卡是自建 DNS + 自定义字母编码 + 批量 fuzz 列表。
- **Host 头编码域**：[[web-generic-ssrf-host-header-hex-ip-domain-internal-hostname-deny-bypass]]（`<hex-ip>.ip.<domain>` 绕过反代 Host 黑名单）。
- **DNS 记录值 XSS（同文章的另一个功能）**：[[web-generic-xss-dns-record-value-unescaped-lookup-site]]。
- 边界：目标 DNS 解析结果若被侧按私网拒绝（校验与连接分离之外的强校验）、无出站 DNS、域名无法 NS 委派、或防护按解析 IP 拦截时不成立；fuzz 字典量大时需控制速率避免被 WAF 封源。

## 检测与防御

- SSRF 防护必须在 DNS 解析后按**实际目的 IP** 判断（拒私网/回环/链路本地/保留段），并在连接层固定使用已校验的 IP（防止 rebinding）；不要只在 URL 字符串上匹配内网地址字面量。
- 限制服务端 DNS/出站访问策略（允许的域名/权威解析白名单），监控异常域名解析。
- 检测：URL/请求参数中出现长十六进制串、超长十进制数、非常规字母串作为子域标签；DNS 查询中出现 `<长hex/长数字/异常字母>.<外部域名>` 形态；解析结果指向私网。
- 响应：发现 SSRF 探测（同一来源对大量编码子域/端口发起请求）时封禁并排查内网暴露。
