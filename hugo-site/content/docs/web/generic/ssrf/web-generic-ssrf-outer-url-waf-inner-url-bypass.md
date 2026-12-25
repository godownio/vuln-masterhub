---
id: web-generic-ssrf-outer-url-waf-inner-url-bypass
title: 多层 URL 抓取只校验外层：0.0.0.0 通过公网判定 + 内层 url 参数未过 WAF 的 SSRF 绕过
type: scenario
domain: web
path: web/generic/ssrf
technique: outer-url-waf-inner-url-ssrf-bypass
tags:
- ssrf
- waf-bypass
- nodejs
- ip-check
- url-parse
- attack-surface
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V921
  verified_at: '2026-11-17T19:48:38+08:00'
  notes: 已对照原文代码与图01/02/03核对：SSRF_WAF 的 UrlParse hostname + isIp && IP.isPublic、FLAG_WAF 仅查外层 pathname、/search 的 127.0.0.1 来源校验与卡一致；0.0.0.0 通过公网判定的思路与原文一致。修正：原文构造为 /proxy?url=http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag，服务端第一跳实际是 /search?url=http://0.0.0.0:3000/search?url=...，需两层 /search 才到 /flag；已将步骤4与 PoC 中简化为单跳的'服务端实际请求'改为正确的两跳链路。图03 显示三层编码 payload 与 Flask 外带与原文一致。原文无 CVE/版本；dedup 候选均为不同 SSRF 绕过面，非同链
url: /docs/web/generic/ssrf/web-generic-ssrf-outer-url-waf-inner-url-bypass/
draft: false
kb_aliases:
- 0.0.0.0 绕过 SSRF 公网校验
- 内层 url 参数绕过 WAF
- proxy 嵌套 search SSRF
- is-ip isPublic 绕过
- 多层代理 SSRF
---

## 一句话结论

当 Node 应用的外层 `/proxy` 只对“外层 URL”做 WAF（要求 hostname 是公网 IP 且路径不以 `/flag` 开头），随后把用户可控的 `url` 原样拼进对 `127.0.0.1/search?url=` 的内部请求时，用 `0.0.0.0` 作为外层 host 可通过 `is-ip`+`IP.isPublic` 的公网判定，而真正的内层目标写在 `url` 参数里完全不经过 WAF；内层 `/search` 又因请求来自 127.0.0.1 被放行，从而访问 `/flag` 与整个内网。

## 原理

- **外层层级**：`/proxy` 要求 `req.session.admin`，对 `decodeURI(req.query.url)` 依次执行 `WAF_LISTS = [OTHER_WAF, SSRF_WAF, FLAG_WAF]` 的 `reduce(a&&b)` 校验，通过后请求 `http://127.0.0.1:${port}/search?url=${url}`。
- **SSRF_WAF 的缺陷**：`const host = new UrlParse(url).hostname.replace(/\[|\]/g,'')`；`return isIp(host) && IP.isPublic(host)`。`0.0.0.0` 既是合法 IPv4 字面量，又在所用 `ip` 库版本中被判定为 public，于是绕过“必须是公网 IP”的限制；随后服务端实际连接的是本机任意端口（此处为自身 3000）。
- **FLAG_WAF 的缺陷**：只检查外层 URL 的 `pathname` 是否以 `/flag` 开头；外层路径为 `/search`，天然通过。
- **内层 `/search` 不做 WAF**：它只校验 `/127\.0\.0\.1/.test(req.ip)`，由代理发出的本地请求天然满足；随后 `decodeURI(req.query.url)` 直接作为抓取目标，`url` 参数里的内网地址/敏感路径没有任何过滤。
- **为什么能读 `/flag`**：`/flag` 只允许 127.0.0.1 访问；把 `url` 参数设为 `http://127.0.0.1:3000/flag`，内层 `/search` 从本机访问它，返回内容经 `/proxy` 渲染回显。
- **可扩展性**：内层目标可换成任意内网 IP/端口（原文随后用它探测到内网 Netflix Conductor 8080 并读取 `/api/admin/config`），WAF 对真正的目标完全失效。

## 触发条件

- 应用存在“外层代理 → 内层搜索/抓取”的两级 URL 处理，且 WAF/白名单只作用于外层 URL。
- 内层请求由本机发起，内层接口按来源 IP（127.0.0.1）放行。
- 外层 IP 校验使用简单的 `is-ip`/`isPublic`，把 `0.0.0.0`（以及可能的类似特殊地址）判定为公网。
- 攻击者持有访问 `/proxy` 所需会话（原文通过数组参数登录绕过获得）。

## 利用步骤

1. 取得 admin 会话（原文 `username[]=admin&password=admin`）。
2. 构造外层 URL：`http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag`，整体 URL 编码后作为 `/proxy` 的 `url` 参数发送。
3. 服务端 WAF 看到的外层 host 是 `0.0.0.0`（公网判定通过）、路径 `/search`（不以 `/flag` 开头），放行。
4. 服务端第一跳请求 `http://127.0.0.1:3000/search?url=http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag`：第一层 `/search` 按 `url` 参数再抓 `http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag`，第二层 `/search` 再从本机抓 `http://127.0.0.1:3000/flag`；每层都因来源为 127.0.0.1 被放行，结果逐层回显到页面。
5. 把内层地址换成内网目标（如 `http://10.x.x.x:8080/api/admin/config`）继续探测，为后续组件漏洞（Conductor BCEL RCE）铺路。

## PoC

```http
GET /proxy?url=http%3A%2F%2F0.0.0.0%3A3000%2Fsearch%3Furl%3Dhttp%3A%2F%2F127.0.0.1%3A3000%2Fflag HTTP/1.1
Host: target
Cookie: session=<admin>
```

```text
外层校验结果：
hostname = 0.0.0.0      -> isIp=true, isPublic=true -> SSRF_WAF 通过
pathname = /search      -> 不以 /flag 开头             -> FLAG_WAF 通过
服务端实际第一跳请求 = http://127.0.0.1:3000/search?url=http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag
第一层 /search req.ip=127.0.0.1 -> 放行 -> 抓取 http://0.0.0.0:3000/search?url=http://127.0.0.1:3000/flag
第二层 /search req.ip=127.0.0.1 -> 放行 -> 抓取 http://127.0.0.1:3000/flag -> 回显
```

## 变体与关联

- 变体：内层参数名可能不同（`url`/`target`/`next`/`redirect`），只要外层校验与实际抓取目标不是同一个字符串都可尝试；多层代理可继续嵌套。
- 变体：特殊 IP 表示（十进制/八进制/十六进制、`0`、`[::]` 等）在不同 IP 库中可能被判为公网或解析到本机，是此类公网判定的通用绕过面。
- 关联：本链后续使用 [[web-java-component-conductor-cve-2020-9296-taskdefs-bcel-rce]]（内网 Conductor RCE）与 [[web-generic-crlf-nodejs-unicode-latin1-truncation-request-splitting]]（Node≤8 latin1 截断请求拆分，把 GET SSRF 升级为带 body 的 POST）；前置登录见 [[web-nodejs-express-array-concat-hash-login-bypass]]。
- 边界：WAF 校验最终解析后的 IP、递归解析所有 URL 参数、内层接口校验非本机来源、目标不可出网/不可访问内网时失效。

## 检测与防御

- 检测：审计代理类接口的外层 URL 与内层参数，关注 `0.0.0.0`、非公网/特殊 IP、内层出现 `127.0.0.1`/内网段的请求；监控本机对自身端口的 HTTP 回环请求激增。
- 修复：对所有层级的 URL 参数统一校验并解析到最终目标；禁止 `0.0.0.0`、回环、私网、元数据地址；内层接口不再仅凭来源 IP 放行，增加认证与目标白名单。
- 加固：使用经过维护的 SSRF 防护库（解析后按 IP 校验、拒绝重定向/嵌套）；限制应用出站与本机回环访问。
