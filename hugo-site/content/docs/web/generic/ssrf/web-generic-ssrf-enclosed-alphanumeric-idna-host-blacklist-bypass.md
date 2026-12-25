---
id: web-generic-ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass
title: SSRF 域名黑名单绕过：把域名字母换成带圈/封闭式字母数字（ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ），客户端经 UTS46/IDNA 映射回 ASCII 域名
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass
tags:
- ssrf
- blacklist
- unicode
- idna
- uts46
- hostname
- filter-bypass
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1368
  verified_at: '2026-12-18T17:08:18+08:00'
  notes: 已对照原文全文核对：原文“使用封闭式数字字母”一节给出 http://ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ = example.com 及带圈字符列表，卡片内容与原文一致；UTS46/IDNA 兼容映射原理、与 NFKC 拆 host 的区别、严格 IDNA2008 客户端可能不生效等属合理补充且正文已注明原文未给具体产品；PoC 未执行；原文无版本信息，未设 affected_versions。
url: /docs/web/generic/ssrf/web-generic-ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass/
draft: false
kb_aliases:
- 带圈字母 域名 绕过
- 封闭式字母数字 SSRF 绕过
- enclosed alphanumerics SSRF
- ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ
- UTS46 兼容映射 黑名单绕过
---

## 一句话结论

当 SSRF 黑名单是对 URL 原文做字符串匹配（如拦截包含 `example.com` 的 host）时，而真正发起请求的 HTTP 客户端/浏览器会按 UTS46/IDNA 对主机名做兼容映射，把域名字母逐个换成带圈字母（enclosed alphanumerics，`ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ`）即可让黑名单失配；客户端随后把它映射回 `example.com` 并正常解析连接。

## 原理

- **UTS46 兼容映射**：Unicode 的 enclosed alphanumerics 字符（`ⓐ`–`ⓩ` U+24D0–U+24E9、`Ⓐ`–`Ⓩ` U+24B6–U+24CF、带圈数字 `①` 等）在 IDNA 兼容处理（UTS #46 的 Mapping Table）里被映射成等价的 ASCII 字母/数字，例如 `ⓔ→e`、`ⓧ→x`、`ⓐ→a`、`ⓜ→m`、`ⓟ→p`、`ⓛ→l`、`ⓒ→c`、`ⓞ→o`。于是 `ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ` 归一化后就是 `example.com`。
- **校验与执行看到不同字符串**：黑名单代码对原始 URL 字符串做 `includes`/`startswith`/正则匹配，原文里根本没有 ASCII 的 `example.com` 字样，所以放行；而浏览器 WHATWG URL 解析器、带 libidn2/libidn 的 curl 等会在解析 host 时执行 UTS46 映射，把请求发到真实的 `example.com`。这本质上是“字符串黑名单 vs 真实网络地址”的又一个语义鸿沟。
- **与相近技巧的区别**：不含 `xn--` 前缀（不是 punycode 形式）也没有注入 `/`、`@` 等分隔符；整个域名就是 Unicode 字符逐个映射成 ASCII。与 `℆`（U+2106）这类“一个字符展开成多字符（含分隔符）”的 NFKC 主机名拆分不同，这里不会改变主机结构，只改变字形。
- **环境差异**：是否生效取决于客户端实现。Chrome/Firefox 等浏览器与 libidn2 系 curl 做 UTS46 映射；Python `idna` 包（requests/urllib3 使用）是严格 IDNA2008，对这类码点可能直接抛 `InvalidCodepoint`/`UnicodeError`；不启用 IDN 的 libcurl 构建也不会映射。实战需按目标客户端实测。原文只给出等价关系 `http://ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ = example.com`，未给出具体产品。
- **用途**：SSRF 黑名单以域名字符串封禁（如禁止内网 Web 服务域名、禁止某云服务域名），或任何以“URL 原文包含某域名”做拦截、校验后被浏览器/客户端归一化再执行的地方。

## 触发条件

- 防护采用对 URL 原文的字符串黑名单/白名单匹配（在 IDNA/UTS46 归一化之前做判断）。
- 实际发起请求的客户端会执行 UTS46/IDNA 兼容映射（浏览器、libidn2 系 curl 等）。
- 被禁止的目标是域名（IP 不适用此技巧）；任意 ASCII 域名都能写出等价的带圈形式。
- 服务端可出网/可达目标（内网或外网）。

## 利用步骤

1. 确认黑名单是字符串匹配而非解析后比较：提交 `http://example.com` 一类被禁域名看是否被拦截，再看错误信息/行为判断校验发生在解析前。
2. 把目标域名的每个字母换成对应的带圈字母：`example.com` → `ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ`。
3. 提交 `http://ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ/path`，观察请求是否实际落到目标（回显、canary 回连、状态差异）。
4. 若客户端不做映射（报错/不解析），换其他兼容字符或改用同目录的其他旁路：十六进制/十进制 IP、userinfo、重定向、DNS 重绑定等。

## PoC

```text
# 带圈字母域名（原文等价关系）
http://ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ  =  http://example.com

# 可用的字符集（节选）：①-⑳ ⑴-⒇ ⒈-⒛ ⒜-⒵ Ⓐ-Ⓩ ⓐ-ⓩ ⓪ ⓫-⓿
# 例：把黑名单里被禁的域名逐字母替换为 ⓐ-ⓩ
```

## 变体与关联

- 关联：[[web-generic-ssrf-unicode-nfkc-idna-host-split-whitelist-bypass]] 讲 NFKC 把单个兼容字符展开成多字符（`℆`→`c/u`）注入 `/` 拆 host，本卡是整域名字母逐个映射成等价 ASCII。
- 关联：[[web-generic-ssrf-ip-notation-blacklist-bypass]]（IP 的等价数值写法）同属“字符串黑名单 vs 真实地址”类旁路。
- 关联：浏览器端用兼容字符把域名缩短的 XSS 用法见 [[web-generic-xss-shortest-payload-script-src-idn-domain]]（`⑭.₨` → `14.rs`），同一 UTS46 映射机制的另一个用途。
- 边界：严格 IDNA2008 客户端（Python `idna` 包）报错、纯 ASCII 校验、先 `encode('ascii')` 失败等情况不生效；黑名单若在归一化后比较也被堵。

## 检测与防御

- 防御：校验前先对 host 做 UTS46/IDNA 归一化（或直接要求 host 全部为 ASCII/合法域名），再与黑名单/白名单比较；最根本的是解析出 IP 后按网段判断，不依赖域名黑名单。
- 检测：URL 主机名出现非 ASCII/带圈字符、`xn--` 之外的 IDN 形式在日志里被访问；HTTP 客户端日志中归一化后的 host 与原始 host 不同。
