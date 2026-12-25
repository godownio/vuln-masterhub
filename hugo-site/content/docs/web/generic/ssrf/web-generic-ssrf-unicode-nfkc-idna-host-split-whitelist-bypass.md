---
id: web-generic-ssrf-unicode-nfkc-idna-host-split-whitelist-bypass
title: Unicode NFKC/IDNA 主机名拆分绕过 URL host 白名单：℆ 规范化后注入 /，file:// 经 urlopen 读取本地文件
type: scenario
domain: web
path: web/generic/ssrf
technique: unicode-nfkc-idna-host-split-whitelist-bypass
tags:
- web
- ssrf
- python
- urllib
- urlparse
- unicode
- nfkc
- idna
- whitelist-bypass
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1277
  verified_at: '2026-12-14T23:32:47+08:00'
  notes: 已对照原文全文核对（原文无图片）：应用 urlparse 取 host 后对标签 encode(idna) 再 urlunsplit 重组并校验 hostname；U+2106 经 NFKC 展开 c/u 把 host 拆出 /，配合空格+@ 占位绕过前两轮检查，最终 file:// urlopen 读本地文件；原文 3.6.8 成功、3.7.3 抛 ValueError，属版本行为对比未给正式受影响区间，已 clear；卡片已用 victim.cc 占位未写原题域名
url: /docs/web/generic/ssrf/web-generic-ssrf-unicode-nfkc-idna-host-split-whitelist-bypass/
draft: false
kb_aliases:
- Unicode NFKC host 混淆
- IDNA 编码 host 绕过
- HostSplit
- 主机名拆分绕过
- ℆ 主机名绕过
- urlparse hostname 校验绕过
- file:// urlopen 任意文件读取
---

## 一句话结论

当 Python 应用先取 host、再对每个标签 `encode('idna')`（内部做 NFKC 规范化）、重组 URL 并按重组后的 hostname 做白名单校验时，可用 `℆`（U+2106，NFKC 展开为 `c/u`）等兼容字符把 host 尾部拆出 `/`：构造的原始 host 不等于受信域（绕过首轮黑名单/检查），规范化后的 hostname 却变成受信域（通过白名单）；随后 `urlopen` 请求 `file://受信域/<路径>` 时文件处理器忽略 host、按路径读取本地文件（原文以读取 `/usr/ffffffflag` 演示，`%2f` 在路径还原为 `/`）。

## 原理

- **NFKC 会把单个兼容字符展开成多字符，其中可能含保留分隔符**：`℆`(U+2106)→`c/u`、`℀`(U+2100)→`a/c`、`℁`(U+2101)→`a/s`、`℅`(U+2105)→`c/o`；全角字符同理：`／`(U+FF0F)→`/`、`＠`(U+FF20)→`@`、`：`(U+FF1A)→`:`、`＃`(U+FF03)→`#`、`？`(U+FF1F)→`?`。
- **IDNA 编码即 NFKC 规范化**：Python 的 `str.encode('idna')` 对非 ASCII 标签执行 nameprep（NFKC 等价），展开后若全为 ASCII 就直接返回该标签——不检查展开结果里是否混入了 `/`、`@` 等 URL 保留字符。于是 `c℆sr` 这类标签编码成 `cc/usr`，host 边界被“造”出了一个路径分隔符。
- **两次解析看到不同的 host**：`urlsplit/urlparse` 按分隔符切分 netloc。原始 URL 里 `℆` 是普通非 ASCII 字符，host 是整段 `x.c℆sr...`；应用自己或再解析时做了 IDNA/NFKC 后，字符串变成 `x.cc/usr...`，hostname 只剩 `x.cc`（受信域），其余落入 path。校验落在规范化后的 hostname 上，就会被绕过。
- **Python 版本差异**：较新的 `urllib.parse` 在 urlsplit 中增加 netloc 检查——对 netloc 做 NFKC，若发生变化且引入 `/?#@:` 就抛 `ValueError`（原文 Win Python 3.7.3 直接报错）；较旧版本（原文 Linux Python 3.6.8）无此检查，返回 success。
- **file:// 的落地效果**：`urllib.request.urlopen('file://victim.cc/usr%2ffffffflag')` 的文件处理器按 path 读取本地文件（host 不参与文件定位），`url2pathname` 的 unquote 把 `%2f` 还原成 `/`，最终读取 `/usr/ffffffflag`。若 sink 换成 http 客户端，同类的 host/path 边界混淆可用于白名单 SSRF。

## 触发条件

- 应用用 Python `urllib.parse` 解析用户传入的 URL，并对 host/标签做 `encode('idna')` 或 `unicodedata.normalize('NFKC', ...)` 后重组、再校验/请求。
- host 白名单校验发生在规范化之后（或校验与请求使用不同阶段的解析结果），且原始输入里可含非 ASCII/兼容字符。
- 运行环境未在 urlsplit 阶段拦截“NFKC 改变 netloc”的情况（原文 Python 3.6.8 可绕过，Python 3.7.3 直接抛 `ValueError`）。
- 请求 sink 允许 `file://`（urlopen 默认支持）或最终 host 可指向内网/受信域（SSRF 变体）。
- 攻击者能控制传入的 URL 参数。

## 利用步骤

1. 读代码确认解析链路：`urlparse(url).hostname` → `host.split('.')` 逐段 `encode('idna').decode()` → `'.'.join` → `urlunsplit` → 再次 `urlparse(...).hostname` 校验 → `urlopen(finalUrl)`。
2. 选定受信域，用兼容字符把 host 末尾和路径拼起来：受信域为 `victim.cc` 时，把最后一个标签写成 `c℆sr%2ffffffflag`，IDNA 后得到 `cc/usr%2ffffffflag`，拼回即 `victim.cc/usr%2ffffffflag`。
3. 在 netloc 里加 ` @111`（空格+@+占位 host）：首轮 `urlparse(url).hostname` 得到 `111`、整段 netloc 也不等于受信域，绕过前两次黑名单检查；空格还用于 `urlunsplit(...).split(' ')[0]` 截掉尾部。
4. 应用规范化后 `urlparse(finalUrl).hostname` 等于 `victim.cc`，白名单通过；`urlopen` 以 `file://` 读取 `/usr%2ffffffflag`，`%2f` 还原为 `/`，拿到本地文件内容。
5. SSRF 变体：把路径注入换成为 host 注入（如让规范化结果指向内网域/其他受信域），或利用解析差异让最终请求 host 与校验 host 不一致。

## PoC

```text
# 未打补丁的 Python（如 3.6.8）：原始 URL
file://victim.c℆sr%2ffffffflag @111

# 应用按 encode('idna') 规范化 host 后重组得到
file://victim.cc/usr%2ffffffflag
# urlparse(final).hostname == 'victim.cc'（白名单通过）
# urlopen(final) 以 file:// 读取本地 /usr/ffffffflag
```

```python
from urllib.parse import urlsplit, urlunsplit, urlparse
url = "file://victim.c℆sr%2ffffffflag @111"   # ℆ = U+2106，NFKC 展开为 c/u
parts = list(urlsplit(url))
parts[1] = ".".join(h.encode("idna").decode() for h in parts[1].split("."))
final = urlunsplit(parts).split(" ")[0]
assert urlparse(final).hostname == "victim.cc"
# urllib.request.urlopen(final).read() -> /usr/ffffffflag 内容
```

说明：`victim.cc` 为受信域占位；按目标受信域调整 `℆` 前后的字符，使 NFKC 展开后正好补全受信域并接上路径。原文实测 Python 3.6.8 返回 success、Python 3.7.3 直接抛 `ValueError: netloc ... contains invalid characters under NFKC normalization`。

## 变体与关联

- **字符变体**：`℀/℁/℅/℆` 四类兼容字符展开为 `a/c`、`a/s`、`c/o`、`c/u`；全角 `/ @ : # ?` 亦可直接把分隔符注入 netloc。选择哪一个取决于受信域尾部字符与要拼出的路径。
- **解析器变体**：不同语言/库对 IDNA、Punycode、反斜杠、`@`、空白字符的处理不同，都可能造成 host 边界不一致；浏览器侧类似差异见 [[web-generic-cors-safari-backtick-hostname-parser-whitelist-bypass]]。
- **sink 变体**：`urlopen` 默认支持 `file://`（任意文件读取）、`ftp://`；若仅允许 http(s)，可利用 host 混淆做白名单 SSRF 或访问受信域内的敏感路径。
- **关联**：[[web-generic-ssrf-avatar-urlopen-internal-service]]（urlopen 未校验内网）、[[upload-api-fileurl-ssrf-file-read]]（file:// 任意文件读取）。
- **边界**：新版 Python 在 urlsplit 阶段即抛错；应用不做 IDNA/NFKC 轮转、或校验与请求都使用同一个已规范化且拒绝分隔符的解析结果时，链不成立；sink 限制协议白名单时 file 读取不成立。

## 检测与防御

- **修复**：不要对用户输入 host 做 IDNA/NFKC 后直接信任；规范化后若 netloc 发生变化且出现 `/?#@:` 等保留字符，直接拒绝（与新版 Python 的 netloc 检查一致）。
- **统一解析**：一次解析得到 scheme/host/port/path 后，校验和请求使用同一份结果；协议白名单只允许 http/https，禁止 file/gopher 等；host 白名单用解析后的 host 精确比较（含端口与点号结尾规范化）。
- **升级**：使用包含 netloc NFKC 检查的 Python 版本（3.7.3+ 及安全回移）；关注 IDNA 解析相关安全公告。
- **检测**：URL 参数出现 U+2100–2106、全角分隔符、非 ASCII netloc；host 校验通过但最终请求协议为 file:// 或路径异常；日志中出现 `%2f` 等编码斜杠与受信域组合的请求；`ValueError: netloc ... contains invalid characters under NFKC normalization` 说明有探测行为。
