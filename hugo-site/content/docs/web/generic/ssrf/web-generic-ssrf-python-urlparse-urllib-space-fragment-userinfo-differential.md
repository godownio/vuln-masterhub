---
id: web-generic-ssrf-python-urlparse-urllib-space-fragment-userinfo-differential
title: Python urlparse 与 urllib 的主机解析分歧：带空格的 `http://google.com# @内网主机` 让过滤端看到 google.com，urllib 实际请求被禁的内网主机
type: scenario
domain: web
path: web/generic/ssrf
technique: urlparse-urllib-space-fragment-userinfo-host-differential
tags:
- ssrf
- url-parser
- urlparse
- urllib
- python
- differential
- allowlist-bypass
- whitelist
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1453
  verified_at: '2026-12-21T04:17:08+08:00'
  notes: 已对照译文原文与 11 张截图核对：Part3 的 Flask Python 2.7 urlparse.urlparse(url).hostname 过滤代码、绕过 http://google.com# @secret.corp（对照被拦 Restricted Area!、绕过返回 secretserver1 回显）、解析器分歧幻灯片三方样本（urllib2/httplib=1.1.1.1、requests=2.2.2.2、urllib=3.3.3.3）均一致；原文『RFC3968』为笔误，卡内写 RFC 3986；原文演讲者/会议名已匿名化为『公开演讲幻灯片』。无 CVE/版本信息，未填 affected_versions 正确。dedup 仅自身 duplicate，唯 1 条 related（urlparse 与 urllib3 反斜杠分歧）为不同库对/不同字符，非同链。原文 Part3 末尾 CRLF 主机名协议注入自述尚无可用 PoC，跳过合理。未复跑环境。
url: /docs/web/generic/ssrf/web-generic-ssrf-python-urlparse-urllib-space-fragment-userinfo-differential/
draft: false
kb_aliases:
- urlparse urllib 解析差异
- URL 空格解析差异
- google.com# @secret.corp
- fragment userinfo 混淆
- Python URL 解析器分歧
- 校验与请求解析不一致 SSRF
---

## 一句话结论

Flask/WebHook 用 `urlparse.urlparse(url).hostname` 做主机过滤（禁 `secret.corp`）、再用 `urllib.urlopen(url)` 发请求时，提交 `http://google.com# @secret.corp`（`#` 后跟空格、`@` 和内网主机名）：`urlparse` 把 `#…` 当 fragment、hostname 解析为 `google.com` 从而放行，`urllib` 却按自己的规则把目标解析为 `secret.corp`，实际请求打到只对 10.0.0.0/8 开放的内网服务并回显其响应。

## 原理

- **两个库对同一个 URL 字符串的 authority 理解不同**：RFC 3986 规定 authority 从 `//` 起、到下一个 `/`、`?`、`#` 为止；`http://google.com# @secret.corp` 里 `# @secret.corp` 是 fragment，`urlparse(url).hostname` 得 `google.com`。请求端换成另一套解析实现（原文为 Python 2.7 的 `urllib`），它对空格、`#`、`@` 的容错/截断规则与 urlparse 不一致，最终把主机解析为 `secret.corp`。
- **校验放行 + 请求落点不同**：过滤逻辑 `if host == 'secret.corp': return 'Restricted Area!'` 不成立，随后 `urllib.urlopen(url)` 连到了本应被禁的内网主机，返回 “This is secretserver1! Only accessible from 10.0.0.0/8!”（原文实测截图）。
- **为什么成立**：RFC 没有统一规定库如何“修好”含非法字符（空格等）的 URL，各库的错误恢复策略不同；只要校验端与执行端不是同一份解析代码，同一字符串就能被解析出两个不同的 host。
- **解析器分歧对照样本**（原文引用的公开演讲幻灯片）：`http://1.1.1.1 &@2.2.2.2# @3.3.3.3/` —— urllib2/httplib 取 `1.1.1.1`，`requests` 取 `2.2.2.2`，`urllib` 取 `3.3.3.3`。校验与请求用不同库时，把内网 host 放到“执行端会取、校验端不取”的位置即可绕过。
- **结论**：不要自己解析 URL 做安全判断（“不要试图自己解析网址，而是使用制作精良的库/真实 TCP/IP 层判断”）。

## 触发条件

- 服务端按用户输入 URL 发起请求（WebHook 测试/回调调试、URL 预览、代理抓取等），有回显更佳。
- 过滤（校验 host）与执行（发请求）用的是不同的 URL 解析库/实现（同语言不同库也算），或只比较解析出来的 hostname 字符串。
- 目标内网可达；URL 中间的空格等字符能被请求库接受（原文为 Python 2.7 的 urllib）。

## 利用步骤

1. 对照组：`http://secret.corp` → 返回 “Restricted Area!”（被禁）。
2. 构造 `http://google.com# @secret.corp`（`#`、空格、`@` 后接内网主机）作为 handler 参数提交。
3. 过滤端 urlparse 得 google.com 放行，urllib 实际请求 secret.corp，返回内网服务响应。
4. 泛化：确认两端各是什么解析库，借解析分歧对照样本构造“校验端看到公网、执行端看到内网”的 URL；可再试反斜杠、userinfo、`?`/`#` 变体。

## PoC

```python
# 漏洞形态（原文 Flask WebHook 示例，Python 2.7）
url  = request.form['handler']
host = urlparse.urlparse(url).hostname
if host == 'secret.corp':
    return 'Restricted Area!'
else:
    return urllib.urlopen(url).read()

# 对照组（被拦）：      handler=http://secret.corp
#   -> Restricted Area!
# 绕过（注意 # 后有一个空格）：
#   handler=http://google.com# @secret.corp
#   -> This is secretserver1! Only accessible from 10.0.0.0/8!
```

```text
# 公开演讲给出的三方解析器分歧样本（同一 URL 三个库各取一个 host）
http://1.1.1.1 &@2.2.2.2# @3.3.3.3/
  urllib2 / httplib -> 1.1.1.1
  requests          -> 2.2.2.2
  urllib            -> 3.3.3.3
```

## 变体与关联

- 同类解析器分歧：urlparse 与 urllib3 反斜杠分歧见 `web-generic-ssrf-python-urlparse-urllib3-backslash-bypass`；urlparse 与 aiohttp/WHATWG 分歧见 `web-generic-ssrf-vllm-media-connector-urlparse-aiohttp-differential`；fast-uri 与 WHATWG 分歧见 `web-generic-ssrf-url-parser-differential-allowlist-bypass`；userinfo 前缀混淆见 `web-generic-ssrf-url-userinfo-prefix-allowlist-bypass`。
- 变体：任何“校验库 ≠ 请求库”的组合都可能被空格/`#`/`@`/反斜杠等字符触发分歧；把 URL 解析后重组（urlunsplit）再校验也可能引入二次差异。
- 关联：哈希/编码后的 URL 校验同样属于“字符串信任”问题，参见 `web-generic-ssrf-unicode-nfkc-idna-host-split-whitelist-bypass`。

## 检测与防御

- 校验与请求使用同一解析器；不要只做“hostname 字符串白名单/黑名单”；拒绝含空格、控制字符、非 ASCII 的 URL。
- 解析后做 DNS 解析并按 IP 网段（回环/私网/链路本地/元数据）拦截，连接时固定该校验过的 IP（防 DNS 重绑定）；配合网络层出口过滤（原文认为这是唯一可靠的防线之一）与 scheme 白名单。
- 检测：出站 URL 在 `#`/`?` 之后出现 `@`、空格片段，或主机区域含非标准字符时告警。
