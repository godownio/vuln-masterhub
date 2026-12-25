---
id: web-generic-ssrf-python-urlunsplit-path-to-netloc-promotion-file-read
title: Python urlsplit/urlunsplit 重组把 //path 提升为 netloc：绕过 host 校验并以 file:// 读取本地文件
type: scenario
domain: web
path: web/generic/ssrf
technique: urlunsplit-path-to-netloc-promotion
tags:
- ssrf
- python
- urllib
- url-parser
- file-read
- allowlist
- idna
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1271
  verified_at: '2026-12-14T20:23:17+08:00'
  notes: 已对照原文核对；urlsplit 拆分态 netloc 为空、urlunsplit 重组把 //path 提升为 authority 的语义已本地复现通过；原文 PoC 未在真实环境执行，file:// 仅本机 host 限制为补充分析
url: /docs/web/generic/ssrf/web-generic-ssrf-python-urlunsplit-path-to-netloc-promotion-file-read/
draft: false
kb_aliases:
- urlunsplit 重组绕过
- path 提升为 netloc
- URL 组件重组差异
- urlsplit netloc 为空绕过
- Python file 协议任意文件读取
---

## 一句话结论

当服务端用 `urlsplit` 拆分 URL 做 host 校验、再对 components 加工后 `urlunsplit` 重组并重新解析/请求时，`scheme:////target/...` 在拆分态 netloc 为空、path 以 `//target` 开头，重组会把 path 前缀折叠回 authority，使重组后的 host 变成 target——前置"host 为空才放行"的校验全部落空，最终 `urlopen` 可用 file:// 加 `../` 穿越读取本地任意文件（host 需为本机可解析名）。

## 原理

- `urlsplit("file:////target/path")` 返回 `scheme='file', netloc='', path='//target/path'`：scheme 后以 `//` 开头即进入 authority 解析，netloc 取到下一个 `/` 为止，紧跟的就是 `/`，因此 netloc 为空，剩余 `//target/path` 整段进入 path。
- `urlunsplit` 的补斜杠逻辑：只有 netloc 非空，或 scheme 在 `uses_netloc` 中且 path 不以 `//` 开头时，才会显式拼 `'//' + netloc`。netloc 为空且 path 已以 `//` 开头时，直接执行 `url = scheme + ':' + path`，于是 `file:` 接上 `//target/path` 得到 `file://target/path`——两个斜杠的来源从 authority 分隔符变成了 path 的前两个字符。
- 对重组结果再 `urlparse(...).hostname` 时，`//target` 被当作 authority，host 从空变成 target。同一输入在"拆分校验"与"重组后执行"两个阶段看到两个不同的 host，针对拆分态的 host 黑名单/空值校验被整体绕过。
- scheme 为 file 时，`urllib.request` 的 FileHandler 打开文件只用 path：`url2pathname('/../../../../etc/passwd')` 在根目录处把 `..` 归一到根，等价于 `/etc/passwd`；host 只参与"是否本机名"检查。

## 触发条件

- 应用把用户 URL 交给 `urlsplit`，对 `netloc`/`hostname` 做黑名单或"必须为空/不等于某值"的校验；
- 随后对 components 做加工（如逐段 IDNA 编码、拼接、清洗）并 `urlunsplit` 重组，再用 `urlparse(...).hostname` 校验或直接 `urlopen`/HTTP 客户端请求；
- 重组后的 host 提升恰好满足最后一道校验（如要求 host 等于某内部域名才放行），或后续不再校验 host；
- file:// 任意读要求 host 能解析为本机名（目标域名指向 127.0.0.1、出现在本机 hosts 或 hostname 列表中）；Python 3 的 FileHandler 会对非本机 host 抛 `file:// scheme is supported only on localhost` / `file not on local host`。若只允许 http(s)，同一技巧用于满足/绕过 host 白名单后请求内网主机。

## 利用步骤

1. 找到接受 URL 且做"拆分校验 → 加工 → 重组 → 再解析/请求"的功能，确认校验读取的是 `netloc`/`hostname`。
2. 用 `http:////target/` 探测：前置校验是否看到空 host 而放行、重组后是否变成 `http://target/`。
3. 若执行端支持 file://：构造 `file:////target/../../../../etc/passwd`，重组后为 `file://target/../../../../etc/passwd`，host 命中最后一道校验，FileHandler 按 path 读取本地文件。
4. 若只允许 http(s)：把 target 设为白名单内的内部域名或指向内网的域名，配合路径/端口访问内网服务，形成 SSRF。

## PoC

语义最小复现（不访问任何目标）：

```python
from urllib.parse import urlsplit, urlunsplit, urlparse

u = "file:////target.example/../../../../etc/passwd"
p = urlsplit(u)
assert p.netloc == ""                 # 前置校验看到空 host，放行
parts = list(p)
parts[1] = ""                         # 逐段加工（如 IDNA 编码）不改变空 host
final = urlunsplit(parts)             # 'file://target.example/../../../../etc/passwd'
assert urlparse(final).hostname == "target.example"  # 重组后 host 变为目标
# urlopen(final)：FileHandler 只取 path '/../../../../etc/passwd' 打开本地文件
```

## 变体与关联

- 变体：任何"拆分—加工—重组—再解析"的流水线都可能出现组件语义漂移；`urlunparse`、`urljoin` 等也有相近行为，是否触发取决于 path 是否以 `//` 开头、scheme 是否在 `uses_netloc`。
- 变体：同一类加工环节里的 IDNA/nameprep 归一化会把部分 Unicode 兼容字符折叠为 ASCII；若校验在归一化前、执行在归一化后，可构造"校验看到 A、执行看到 B"的 host，属同类归一化差异。
- 变体：重组后常跟 `split(' ')[0]` 之类截断清洗，截断点前后的字符串会被不同解析器重新解释，可叠加空格/控制字符制造二次差异。
- 关联：[[web-generic-ssrf-url-parser-differential-allowlist-bypass]]（跨解析器分歧）、[[web-generic-ssrf-python-urlparse-urllib3-backslash-bypass]]（urlparse 与 urllib3 分歧）、[[web-generic-ssrf-php-parse-url-null-host-curl-loopback-read]]（parse_url host 为 null 的同类绕过）、[[cloud-metadata]]。
- 关联：Python 3 FileHandler 的"仅本机 host"限制解释了该技巧多见于目标域名指向 127.0.0.1 的容器化部署；Python 2 无此检查时 file:// 任意读更直接。

## 检测与防御

- 防御：校验与请求必须基于同一份最终字符串、同一解析器；禁止"拆分校验后再重组交给另一段逻辑解释"。
- 防御：URL 抓取只允许 http/https，拒绝 file/gopher 等 scheme；对 netloc 为空的 URL 直接拒绝，要求 `scheme://` 后必须是非空 authority；请求前解析 host 并拒绝回环、私网、链路本地地址。
- 检测：参数中出现 `:////`、多斜杠开头的 path、`file://`、`../`；host 校验日志中出现空 host/None 但同一请求稍后出现非空 host 的异常记录。
- 检测：响应或日志出现 `file:// scheme is supported only on localhost`、`file not on local host` 说明有人在试探 file 协议。
