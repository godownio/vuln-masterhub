---
id: web-generic-xxe-external-entity-internal-port-scan
title: XXE 外部实体探测内网端口：按 Connection refused 与响应内容差异判断端口开放
type: scenario
domain: web
path: web/generic/xxe
technique: xxe-entity-port-scan-error-differential
tags:
- xxe
- ssrf
- port-scan
- internal-recon
- php
- xml
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1260
  verified_at: '2026-12-14T16:43:58+08:00'
  notes: 已对照原文核对：外部实体 SYSTEM 指向 http://IP:port，开放 80 端口返回解析错误/内容、关闭 23 端口返回 Connection refused 的差异判断与原文截图一致；原文未标注受影响版本。
url: /docs/web/generic/xxe/web-generic-xxe-external-entity-internal-port-scan/
draft: false
kb_aliases:
- XXE 端口探测
- XXE 内网端口扫描
- 外部实体探测端口
- Connection refused 判断端口
- simplexml 端口扫描
---

## 一句话结论

当 XML 解析器允许外部实体且错误/响应可见时，把实体 `SYSTEM` URI 指向 `http://内网IP:端口`，解析器会主动连接该端口；开放端口返回服务响应或另一类协议错误，关闭端口返回 `Connection refused`/`I/O warning: failed to load external entity`，据此可逐个端口判断内网服务是否存活。

## 原理

- **外部实体解析即发起请求**：XML 解析器在展开 `<!ENTITY x SYSTEM "http://host:port">` 时会按 URI 建立连接并读取响应；URI 支持 `http/https/ftp/file` 等协议（PHP/libxml）。
- **错误差异即侧信道**：连接被拒绝时 libxml 报 `failed to open stream: Connection refused`；端口开放但非 HTTP 服务时可能报协议解析错误或返回原始响应；开放 HTTP 服务则可能把内容替换进实体并随业务响应回显。错误文本/响应内容的差异可用于区分端口状态。
- **盲测变体**：错误不回显时，可让实体指向攻击者控制的 Collaborator/DNS 域名验证解析器出网，或对开放/关闭端口的时间差异做判断；但纯端口探测通常依赖错误回显或日志可见。
- **为什么成立**：这是 XXE 的 SSRF 能力在“连接结果可观测”条件下的直接应用；解析器不区分内网/外网地址，业务也没有关闭外部实体。

## 触发条件

- 存在可注入 XML 的 XXE 点，且解析器允许外部实体与 http 协议；
- 错误信息回显到响应（bWAPP 等调试/低安全级别应用常见），或可读取服务端日志/通过带外观察；
- 目标内网可达被测端口；探测方知道内网网段。

## 利用步骤

1. 建立基线：向一个确定关闭的端口发实体（如 `http://127.0.0.1:1`），记录错误文本。
2. 依次替换为目标端口（如 22/80/3306/6379），对比响应/错误：出现 `Connection refused` 判为关闭；出现服务响应、协议错误或不同内容判为开放/有服务。
3. 用 `netstat -tln`（靶场/本机）或已知服务验证判断准确性。
4. 对开放端口进一步用 HTTP 路径/协议探测服务类型；无回显时改用 Collaborator/DNS 带外验证出网。
5. 探测结果用于横向选择目标（Redis/MySQL/内部 Web 等）。

## PoC

```xml
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE note[
    <!ENTITY Quan SYSTEM "http://192.168.246.136:80">
]>
<reset><login>&Quan;</login><secret>Any bugs?</secret></reset>
```

```xml
<!-- 关闭端口：错误中出现 Connection refused / failed to load external entity -->
<!DOCTYPE note[
    <!ENTITY Quan SYSTEM "http://192.168.246.136:23">
]>
<reset><login>&Quan;</login><secret>Any bugs?</secret></reset>
```

## 变体与关联

- XXE→SSRF 访问内网服务并借业务接口带回数据：见 [[web-generic-xxe-reflected-xml-ssrf-internal-service]]。
- XXE + php://filter 双 Base64 打内网 LFI：见 [[web-generic-xxe-php-filter-ssrf-internal-lfi-chain]]。
- 通用 SSRF 内网主机/服务发现：见 [[web-generic-ssrf-internal-service-canary-endpoint-catalog]]、[[web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery]]。

## 检测与防御

- 禁用 XML 外部实体（`libxml_disable_entity_loader(true)`、`resolve_entities=False`、`setExpandEntityReferences(false)`）。
- 生产环境关闭详细错误回显；限制服务端出站访问（内网 ACL、禁止解析器访问非白名单地址）。
- 检测：XML 请求体出现 `SYSTEM "http://` 指向内网地址/非常用端口；服务端短时间向多个端口发起连接（连接失败日志/防火墙告警）。
