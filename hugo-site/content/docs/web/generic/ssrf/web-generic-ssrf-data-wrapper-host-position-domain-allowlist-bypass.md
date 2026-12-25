---
id: web-generic-ssrf-data-wrapper-host-position-domain-allowlist-bypass
title: URL 域名白名单只查子串/parse_url host 时，用 data:// 伪协议把允许域名放进 host 位投递任意内容（XXE/SSRF 载荷）
type: scenario
domain: web
path: web/generic/ssrf
technique: data-wrapper-host-position-domain-allowlist-bypass
tags:
- ssrf
- xxe
- php
- data-wrapper
- allowlist-bypass
- url-validation
- wrapper
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:40:15+08:00'
  notes: 已对照原文与全部37张图核对：RSS 阅读器仅允许 aliyun.com/baidu.com/qq.com 域名（图12），data://baidu.com/plain;base64 直接通过 host 检测并成功解析（图13/14），随后 XXE 读 /etc/passwd（图15）、php://filter 读源码（图16-18），与卡一致；原文未写明白名单实现（子串或 parse_url host），卡中按两种实现列触发条件；dedup 最接近候选为 compress.zlib+userinfo 变体，payload 形态与触发条件不同，非同链；原文无组件受影响版本，未设 versions；PoC 未本机复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-data-wrapper-host-position-domain-allowlist-bypass/
draft: false
kb_aliases:
- data:// 域名白名单绕过
- data://baidu.com/plain;base64
- RSS URL 白名单绕过
- 伪协议 host 位放允许域名
- data wrapper 投递 XXE
---

## 一句话结论

当 RSS 抓取/URL 代理类功能只允许 `baidu.com`、`qq.com` 等域名（实现为对整个 URL 做子串匹配，或用 `parse_url($url)['host']` 比对后缀），而底层用 PHP `file_get_contents` 读取时，可构造 `data://baidu.com/plain;base64,<base64内容>`：`baidu.com` 落在 data wrapper 的 host/媒体类型位置通过白名单，PHP 的 data wrapper 不校验媒体类型，直接返回 base64 解码后的任意内容——把 XXE 的 XML 或 SSRF 需要的响应体原样投递进解析器。

## 原理

- **白名单校验的是“字符串里有允许域名”**：常见写法是 `strpos($url, 'baidu.com') !== false` 或 `parse_url($url)['host']` 以允许域名结尾；前者只看整条 URL 是否包含子串，后者对 `data://baidu.com/plain;base64,...` 会解析出 `scheme=data`、`host=baidu.com`，两者都能通过。
- **data wrapper 对媒体类型不敏感**：`data://` 的语法是 `data://[<mediatype>][;base64],<data>`；PHP 只关心是否有 `;base64` 标志和逗号后的数据，媒体类型 `baidu.com/plain` 不合规范也会被忽略，照样返回 base64 解码结果。
- **为什么危险**：校验者以为“允许域名”意味着只能访问这些站点的内容，但 data wrapper 让攻击者完全控制返回的字节；对“抓取后交给 XML 解析器”的功能（RSS 阅读器），即可投递任意 XML——包括带外部实体的 XXE 载荷，进而读文件/SSRF。
- **与 URL 主机混淆类绕过的区别**：本手法不依赖 `@` userinfo 或 wrapper 嵌套，直接利用 data wrapper 的“host 位可以是媒体类型”这一解析差异，payload 更短。

## 触发条件

- PHP 的 `allow_url_fopen=On`、data wrapper 未被禁用。
- 功能把用户输入当 URL 读取（`file_get_contents`/`fopen`/curl 的 PHP 封装），前置白名单是子串匹配或 `parse_url` host 后缀匹配。
- 读取结果进入 XML/模板等解析器（RSS/XML 导入、模板渲染），或攻击者需要让服务端拿到指定响应体。
- 目标未对 `data://` 等伪协议做 scheme 白名单（只做了域名检查）。

## 利用步骤

1. 确认白名单实现：提交 `http://evil.com` 被拒，提交 `http://baidu.com@evil.com`、`http://evil.com/?baidu.com` 等测试判断是子串还是 parse_url host 检查。
2. 构造 `data://<允许域名>/plain;base64,<base64内容>`，把要让服务端解析的 XML（含 XXE 实体）或响应体做 base64 填入。
3. 提交后观察解析结果：XXE 实体被展开、文件内容出现在页面，即 data wrapper 投递成功。
4. 进一步用 `php://filter/read=convert.base64-encode/resource=...` 作为实体 URI 读取源码，或把实体 URI 指向 `http://127.0.0.1/` 内网接口做 SSRF。

## PoC

```text
rss_url=data://baidu.com/plain;base64,PD94bWwgdmVyc2lvbj0iMS4wIj8+PCFET0NUWVBFIGUgeG1sIFsgPCFFTlRJVFkgeHhlIFNZU1RFTSAiZmlsZTovLy9ldGMvcGFzc3dkIj4gXT48cnNzPjxkZXNjcmlwdGlvbj4meHhlOzwvZGVzY3JpcHRpb24+PC9yc3M+
```

（base64 解码后为带 `<!ENTITY xxe SYSTEM "file:///etc/passwd">` 的 RSS/XML。）

## 变体与关联

- `parse_url` host 校验的另一种绕过是 `compress.zlib://data:@<允许地址>/plain;base64,...`（userinfo 混淆 host），见 [[web-generic-ssrf-php-compress-zlib-data-wrapper-userinfo-host-bypass]]；本卡是把允许域名放在 data wrapper 自身 host/媒体类型位，适用于子串检查或 host 检查两种实现。
- XXE 载荷构造与 `php://filter` 读源码见 web/generic/xxe 下的基础卡；本卡只负责“绕过 URL 白名单把载荷送进解析器”。
- 边界：白名单按 scheme 精确白名单（只允许 http/https）、禁用 data wrapper、或读取前先校验内容类型时失效。

## 检测与防御

- 检测：请求参数出现 `data://`、`compress.zlib://`、`php://` 等非 http scheme；URL 参数中出现允许域名位于 `@` 前或媒体类型位置等异常形态。
- 防御：URL 白名单改为 scheme + 精确 host 校验（`parse_url` 后比较 host 全等，拒绝 userinfo 与非 http/https scheme）；禁用不必要的 wrapper（`allow_url_fopen` 按需关闭、`disable_functions` 限制）；XML 解析禁用外部实体（`libxml_disable_entity_loader(true)`、不传 `LIBXML_NOENT`）。
