---
id: web-java-deserialization-serialized-traffic-identification-signatures
title: Java 原生序列化流量三特征：明文 sr+类名+空白、Base64 rO0A 开头（hex AC ED 00 05）、Content-Type 如 application/x-serialization
type: scenario
domain: web
path: web/java/deserialization
technique: java-serialized-traffic-identification-signatures
tags:
- java
- deserialization
- traffic-analysis
- identification
- burp
- content-type
- base64
- pentest
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:49:34+08:00'
  notes: 已对照原文全文与关键图（02 hex ac ed 00 05 高亮+Base64 rO0AB、03 Content-Type application/x-serialization 与 sr java.util.HashMap、05 Freddy v2.0 识别 ObjectInputStream）核对：三特征（sr+类名+空白、rO0A/ac ed 00 05、Content-Type）、Java Deserialization Scanner 多 payload 报出、Freddy 仅识别不报漏洞均与原文一致；卡内无作者/机构/厂商名。dedup 无 related 候选，保留。未本地复跑。
url: /docs/web/java/deserialization/web-java-deserialization-serialized-traffic-identification-signatures/
draft: false
kb_aliases:
- Java 序列化流量特征
- sr 类名 反序列化流量
- rO0A base64 序列化
- AC ED 00 05
- application/x-serialization
- Content-Type 识别反序列化
---

## 一句话结论

判断一段 HTTP 流量是不是 Java 原生序列化数据，看三点：明文预览以 `sr` + 类名 + 空白字符开头（底层字节是魔数 `AC ED 00 05` 后跟类描述符，如 `sr java.util.HashMap ...`）；被 Base64 编码时必然以 `rO0A` 开头；Content-Type 有时直接写明（原文响应头为 `Content-Type: application/x-serialization`，同类还常见 `application/x-java-serialized-object`）。确认后用 Burp 插件 Java Deserialization Scanner 等做主动探测即可进一步确认可利用性。

## 原理

- **固定魔数决定一切**：Java 对象序列化流以 STREAM_MAGIC `0xACED` + STREAM_VERSION `0x0005` 开头（hex 视图中的 `ac ed 00 05`）；随后是 TC_OBJECT（`0x73`，ASCII `s`）与 TC_CLASSDESC（`0x72`，ASCII `r`），再接类名与空白/字段描述。因此未编码时的预览特征就是 `sr`、类名、空白字符（原文截图请求体：`sr java.util.HashMap ... loadFactor ... threshold ...`）。
- **Base64 特征**：对 `0xACED0005...` 做 Base64，结果固定以 `rO0A` 开头（如 `rO0ABXNy...`）。只要 body、参数或 Cookie 是 Base64 且以此开头，就说明该处很可能在做 Java 原生反序列化。
- **Content-Type 特征**：服务端在响应头里直接给出 `Content-Type: application/x-serialization`（原文返回包），说明响应体是序列化数据；Dubbo HTTP Invoker 等场景常见 `application/x-java-serialized-object`；这类头本身就是识别线索。
- **双向都可能出现**：原文为 C/S 架构（客户端是安装版 Java 桌面程序，服务端 JBoss），请求 POST `.../login.action`（`User-Agent: Apache-HttpClient/4.2.4 (java 1.5)`）带序列化 HashMap，响应也以 `Content-Type: application/x-serialization` 返回序列化对象——请求和响应都要看。
- **确认后的探测工具**：原文用两个会主动扫描反序列化漏洞的 Burp Suite 插件——Java Deserialization Scanner（能识别流量并报出漏洞，使用多种 payload：Apache Commons Collections 3 系列 Alternate payload / DNS / Sleep、JSON 等）；Freddy（v2.0 只识别出 ObjectInputStream，未报漏洞）。扫描结果中的 DNS/Sleep 带外特征可佐证类路径上存在可用 gadget 库。

## 触发条件

- 有 HTTP 代理/抓包视角，能看到请求或响应体（或参数/Cookie）。
- 目标使用 Java 原生序列化（`ObjectInputStream.readObject`）在某一端反序列化客户端可控数据。
- 响应头/请求头或 body 中出现上述任一特征。

## 利用步骤

1. 抓包看明文：body 是否以 `sr` + 类名开头（或含 `java.util.HashMap` 等类名）。
2. 看 Hex：是否以 `ac ed 00 05` 开头。
3. 看 Base64：是否以 `rO0A` 开头（URL 编码/二次编码时要先解码）。
4. 看 Content-Type：`application/x-serialization`、`application/x-java-serialized-object` 等。
5. 用 Java Deserialization Scanner 主动扫描（多种 gadget/DNS/Sleep payload），或用 Freddy 识别 ObjectInputStream。
6. 确认能反序列化后，用 ysoserial 生成对应 gadget 链 payload 复现（如 Jdk7u21、CommonsCollections3）。

## PoC

```text
# 特征 1：明文预览
POST .../login.action HTTP/1.1
Content-Length: 82
User-Agent: Apache-HttpClient/4.2.4 (java 1.5)

sr java.util.HashMap ... loadFactor ... threshold ...

# 特征 2：hex 魔数 与 Base64
Hex:    ac ed 00 05 ...
Base64: rO0ABXNy...
# （Base64 解码后同样以 ac ed 00 05 开头）

# 特征 3：Content-Type
HTTP/1.1 200 OK
Content-Type: application/x-serialization
Content-Length: 277

sr java.util.HashMap ...
```

## 变体与关联

- **变体**：Base64 的 `rO0A` 也可能出现在 Cookie 里（如 Shiro rememberMe 密文解密后的负载）；`Content-Type: application/x-java-serialized-object` 见 [[web-java-deser-dubbo-http-httpinvoker-java-serialized-rce]]。
- **关联**：确认流量后再选链，见 [[web-java-deserialization-ysoserial-gadget-chain-switch-ids-signature-bypass]]；双向流量的另一面（响应包也序列化）见 [[web-java-deserialization-client-side-response-rogue-server-attack]]。
- **边界**：若流量被压缩/加密（如 DES 加密后再序列化），特征会被掩盖，需先解层；明文预览乱码时可只看魔数。

## 检测与防御

- **防御**：应用内对不可信输入禁止直接 `ObjectInputStream.readObject`；必须用时上白名单过滤（resolveClass/SerialKiller/JEP 290）。
- **检测**：WAF/IDS 对请求体、参数、Cookie 中 `rO0A`、`ac ed 00 05`（含 URL 编码、Base64 变体）与 `application/x-*serializ*` 类 Content-Type 告警；对 `sr java.` 明文标记。
