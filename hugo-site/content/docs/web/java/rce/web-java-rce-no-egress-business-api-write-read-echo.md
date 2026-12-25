---
id: web-java-rce-no-egress-business-api-write-read-echo
title: 不出网/无回显 RCE 借业务写读接口回显：命令输出写进业务数据再从列表接口取回
type: scenario
domain: web
path: web/java/rce
technique: blind-rce-business-api-write-read-exfil
tags:
- java
- rce
- blind
- no-egress
- exfiltration
- api
- echo
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1098
  verified_at: '2026-12-13T00:34:39+08:00'
  notes: 已对照原文与图1-2核对；不出网时用addBook写入cat flag结果再getAllBooks读回的通道与原文curl及python脚本一致，无比赛名
url: /docs/web/java/rce/web-java-rce-no-egress-business-api-write-read-echo/
draft: false
kb_aliases:
- RCE 借业务接口回显
- 命令输出写业务数据
- 站内 API 当回显通道
- 无外网回显技巧
- addBook/getAllBooks 回显
---

## 一句话结论

当反序列化等漏洞只能“盲执行”命令、且目标不出网（无法用 DNS/HTTP 带外）时，如果应用自身提供“写入一条业务数据 + 列表/详情读回”的接口对，可以从 shell 里用 `curl` 调用本机应用接口，把 `cat /flag` 的输出写进标题、备注等业务字段，再从正常读接口取回完整结果；这条回显通道不依赖内存马、不依赖出网，只要应用与数据库还在正常工作即可。

## 原理

- 盲 RCE 的两个常见限制：命令在服务端执行但输出不回传（例如反序列化发生在请求处理链中、命令结果被丢弃），以及目标禁止出站流量，DNS/HTTP 外带都不可用。
- 业务应用通常自带 CRUD 接口：一个写接口（新增/修改记录）把用户输入存入数据库，一个读接口（列表/详情）把数据原样返回。应用进程自身可达 localhost 上的这些接口，通常也不需要经过出网防火墙。
- 因此可以把“命令输出”当成业务数据：在 shell 中执行 `curl -d "{\"title\":\"$(cat /flag)\"}" http://127.0.0.1:<port>/add`，数据落入数据库；再请求 `http://127.0.0.1:<port>/list`（或从外部直接访问同一读接口），从响应里正则提取结果。
- 该通道成立的关键是：写接口对攻击者可用（本机免认证或可获取 token）、读接口能返回刚写入的字段、字段长度足以容纳目标内容、应用与数据库未被 RCE 本身破坏。
- 与文件落地回显相比，这种方法不依赖 Web 目录可写，也不要求能访问文件；与内存马相比，不需要构造字节码注入；适合“应用功能完整但就是看不见命令输出”的场景。

## 触发条件

- 已获得命令执行（反序列化/表达式注入/命令注入等），但 HTTP 响应中看不到命令输出。
- 目标不能出网或出网被严格限制，DNSLog/HTTP 带外不可用。
- 应用自带可写的业务接口与可读的列表/详情接口，且从 shell 可访问（127.0.0.1 或内网地址）。
- 写接口无需认证，或能从配置/进程环境/数据库中取得可用凭证；读接口能返回写入内容。

## 利用步骤

1. 从进程参数、配置文件或 `ss -tuln` 确认应用监听端口与 API 前缀。
2. 选择一个“写入后能在列表/详情中读回”的字段（标题、备注、作者名、日志内容等）及对应写接口。
3. 在 shell 中把命令输出作为字段值调用写接口（注意 JSON 转义与命令替换）。
4. 请求列表/详情接口，检索刚写入的标记并用正则提取敏感内容；必要时分块写入以规避字段长度限制。
5. 清理写入的业务数据（如提供删除接口），减少痕迹。

## PoC

```bash
# 1) 把命令输出写入业务字段（本地调用应用自身接口）
curl -X POST "http://127.0.0.1:8080/api/rest/book/addBook" \
  -H "Content-Type: application/json" \
  -d '{"bookId": 1, "title": "'"$(cat /flag)"'", "author": "x", "publishDate": "2026-01-01", "price": 0.00}'
```

```python
# 2) 从读接口取回并提取
import re, requests
r = requests.get("http://127.0.0.1:8080/api/rest/book/getAllBooks")
m = re.search(r'flag\{[^}]+\}', r.text)
print(m.group(0) if m else "not found")
```

## 变体与关联

- 变体：写接口需要登录时，先从应用配置、环境变量或数据库读取 token/会话；也可改用应用自身的日志、评论、头像、文件名等可回显字段。
- 变体：若应用不提供合适写接口，可退回文件落地（写 Web 目录）或错误信息回显；能出网时优先 DNS/HTTP 带外。
- 关联：[[web-php-rce-blind-copy-target-over-existing-php-file]]（把文件复制到可访问路径回显）、[[web-generic-ssti-no-echo-append-source-route-readback]]（把输出追加到被路由回显的源码文件）、[[web-java-deser-hessian-solon-application-hessian-content-type-entry]]（本文 RCE 的入口）。
- 边界：写接口有严格内容校验/长度限制、读接口不返回该字段、或应用已被 RCE 打挂时通道不可用；写入业务数据会留下痕迹，需评估清理。

## 检测与防御

- 检测：应用进程/本机出现对自身业务接口的异常 `curl` 调用；写接口请求体中出现命令输出特征（如 `/etc/passwd` 内容、flag 格式、超长单行）；同一来源短时间内“写入即读取”的业务操作。
- 修复：修复上游 RCE 入口（反序列化、表达式注入等）是根本；业务接口增加鉴权与内容校验，限制单字段长度与字符集。
- 加固：出网限制之外，对 localhost 接口也做来源与凭证校验；数据库审计记录异常字段写入；对敏感数据读取做告警。
