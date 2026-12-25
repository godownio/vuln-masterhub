---
id: web-generic-sqli-json-content-type-downgrade-waf-bypass
title: JSON 注入点把 Content-Type 从 application/json 改为 application/text：WAF 不解析请求体跳过 SQLi 检测，后端仍按 JSON 解析
type: scenario
domain: web
path: web/generic/sqli
technique: json-content-type-downgrade-waf-body-bypass
tags:
- web
- sqli
- waf-bypass
- content-type
- json
- parser-differential
- oracle
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V993
  verified_at: '2026-11-21T18:10:49+08:00'
  notes: 已对照原文与图5-11核对：JSON 接口 SQLi 被 WAF reset、/**/与大小写混写绕过 and、nvl2 判定 Oracle、DBMS_XDB_VERSION.CHECKIN 报错尝试未打通、改 Content-Type application/json 为 application/text 后同一 payload 返回业务响应，均与原文一致；后端仍按 JSON 解析为据业务响应的合理推断，原文随后用 sqlmap 继续利用。未验证点：未实际复现。
url: /docs/web/generic/sqli/web-generic-sqli-json-content-type-downgrade-waf-bypass/
draft: false
kb_aliases:
- Content-Type 改 application/text
- JSON WAF 绕过
- WAF 不解析 JSON 请求体
- json 改 text 绕过 waf
- Content-Type 降级绕过
- SQLi JSON body bypass
---

## 一句话结论

JSON 接口的 SQL 注入 payload 被 WAF 拦截时，把请求头 `Content-Type: application/json` 改成 `application/text`（或任意其他类型，只改 “json” 四个字符），WAF 便不再按 JSON 解析和检测请求体，而后端仍把 body 当 JSON 解析并执行业务 SQL——同一个此前被 reset 的 payload 直接返回正常业务响应，随后可交给 sqlmap 批量跑数据。

## 原理

- **WAF 按 Content-Type 选择解析器**：多数 WAF 先看 `Content-Type` 决定用哪种解析器（JSON、表单、multipart、XML）。声明为 `application/json` 时，WAF 递归解析 JSON 各字段并对值做 SQLi 规则匹配；声明为未知/非 JSON 类型（如 `application/text`）时，WAF 可能不做 JSON 解析，只按原始字节做简单关键字匹配，甚至完全跳过请求体检测。
- **后端不校验 Content-Type**：JSON 接口的实现常直接读取请求体交给 JSON 库（Jackson/JSON.parse/手写解析），或用 `@RequestBody` 但未严格限制媒体类型；只要 body 仍是合法 JSON，字段照常绑定，SQL 照常拼接执行。WAF 与后端对同一请求体的“解析归属”不一致，就形成绕过。
- **改动极小、效果稳定**：原文仅将 `application/json` 改为 `application/text`（`json`→`text` 四个字符），此前的 payload `{"loginId":"admin'and 1='1",...}` 从未改时的 `Connection reset`（WAF 阻断）变为 HTTP 200 业务错误响应，证明 WAF 已不再检测该 body。
- **多层过滤要逐层拆**：原文先遇到关键字层（`and` 被拦），用 `/**/` 与大小写混写 `anD` 绕过并拿到业务响应；随后仍有字段级 SQLi 检测，最终用 Content-Type 降级整体跳过 JSON 检测。WAF 往往按“先分类、再逐层规则”工作，找到分类解析的差异点比硬刚关键字更有效。
- **为什么后端仍解析**：接口原本就是 JSON API，服务端代码按 JSON 读取 body；Content-Type 只是声明，不是强制约束。若框架严格返回 415，则该接口不适用，但对“手动读取 body/宽松绑定”的实现通常可行。

## 触发条件

- 目标为 JSON 请求体接口，存在 SQL 注入（字段值进入 SQL 拼接），且 WAF 对 `application/json` 请求体执行 SQLi 检测。
- WAF 对非 JSON Content-Type 不解析或只做粗粒度关键字匹配；后端对 Content-Type 不严格校验，仍按 JSON 解析 body。
- 攻击者能修改请求头并观察响应差异（WAF reset/403 vs 后端业务响应）。
- 注入字段在 JSON 中可正常传递（后端反序列化后进入查询）。

## 利用步骤

1. 用 `Content-Type: application/json` 发送带 SQLi payload 的 JSON 请求，记录 WAF 响应特征（如连接被 reset、403、拦截页）。
2. 保持 body 完全不变，仅把 `Content-Type` 改为 `application/text`（或 `text/plain`、`application/x-www-form-urlencoded` 等其他类型），重放。
3. 对比响应：若返回后端业务响应（200、业务错误 JSON、SQL 报错）而非 WAF 拦截，说明 WAF 未解析该 body；若仍被拦，换其他类型/大小写/参数继续试。
4. 用之前被拦的完整注入 payload 验证可执行性（布尔差异、报错、延时），确认后端仍按 JSON 解析。
5. 将请求交给 sqlmap：用 `--data` 指定 JSON body，并在 `--headers` 中覆盖 `Content-Type: application/text`，或写 tamper/代理脚本固定该头，批量枚举/拖库。
6. 记录 Content-Type 差异与响应对比作为绕过证据。

## PoC

```http
# 基线：application/json，WAF 拦截（连接被 reset）
POST /<api>/login HTTP/1.1
Host: target
Content-Type: application/json

{"loginId":"admin'and 1='1","password":"<密文>","tele":1,"email":"<...>"}


# 绕过：只改 Content-Type，body 不变，后端返回业务响应
POST /<api>/login HTTP/1.1
Host: target
Content-Type: application/text

{"loginId":"admin'and 1='1","password":"<密文>","tele":1,"email":"<...>"}
```

```bash
# sqlmap 固定 Content-Type 的示意（按实际参数调整）
sqlmap -r request.txt --data '{"loginId":"admin*","password":"...","tele":1,"email":"..."}' \
  --headers "Content-Type: application/text" --batch
```

说明：接口路径、字段值与密文已脱敏；原文在改头后用同一 payload 得到 HTTP 200 业务错误响应，随后用 sqlmap 继续利用。

## 变体与关联

- **Content-Type 变体**：`application/text`、`text/plain`、`application/xml`、`application/x-www-form-urlencoded`（body 仍为 JSON）、删除 Content-Type、大小写/参数变体（`Application/Json; charset=UTF-8`）；不同 WAF 的分类规则不同，逐个对比响应即可找到不解析的类型。
- **与 [[web-generic-sqli-content-type-dual-header-waf-bypass]] 的差异**：该卡用重复 `Content-Type` 让 WAF 判为文件上传、Tomcat 按表单解析；本卡是单头“降级”为未知类型，让 WAF 不解析 JSON body，后端仍按 JSON 解析，解析差异的方向不同。
- **与 [[web-generic-http-smuggling-chunked-waf-body-inspection-bypass]] 的关联**：同属“WAF 与后端对请求体解析不一致”的绕过思路（分块传输 vs Content-Type 分类）。
- **关键字层配合**：WAF 仍做原始字节关键字匹配时，可用 `/**/`、大小写混写（`anD`）、编码/版本注释等降低命中；原文先用此法过了 `and` 关键字层。
- **边界**：后端严格校验 Content-Type 并返回 415、或 WAF 对未知类型也解析 JSON/做全量语义检测时，该手法失效；需要继续尝试其他解析差异（method、chunked、双头等）。

## 检测与防御

- **WAF 侧**：不要只按声明的 Content-Type 决定是否解析；对 JSON 形态的 body 无论声明类型都按 JSON 解析并执行 SQLi/XSS 检测；对 Content-Type 与 body 实际格式不一致的请求直接拦截或升级检测。
- **后端侧**：接口显式校验并限制 Content-Type（如仅接受 `application/json`），不匹配返回 415；使用 JSON 反序列化后再拼接 SQL 的代码改为参数化查询/预编译。
- **检测**：同一接口短时间内出现 `application/json` 被 WAF 拦截、随后 `application/text`/`text/plain` 返回业务响应的请求对；JSON body 与 Content-Type 不匹配；同一参数在改头后出现 SQL 报错/延时差异。
- **加固**：根本防御是参数化查询与最小权限数据库账号；网关统一规范化 Content-Type，拒绝冲突/异常类型；监控 WAF 放行但后端 SQL 错误的差异事件。
