---
id: web-generic-sqli-waf-comment-cross-parameter-wrap-bypass
title: 跨参数注释包裹绕 WAF：a=/*&payload&b=*/ 让注释剥离器吞掉恶意参数、后端按参数边界解析
type: scenario
domain: web
path: web/generic/sqli
technique: waf-comment-cross-parameter-parse-differential
tags:
- sqli
- waf-bypass
- comment
- parser-differential
- parameter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V987
  verified_at: '2026-11-21T02:02:27+08:00'
  notes: 已对照原文与截图核对：跨参数注释包裹 a=/*&id=1 union select&b=*/、WAF 类型判断、后端忽略未知参数均与原文一致；机理为基于原文现象的合理推断，未复现
url: /docs/web/generic/sqli/web-generic-sqli-waf-comment-cross-parameter-wrap-bypass/
draft: false
kb_aliases:
- 假参数注释包裹绕过 WAF
- a=/* b=*/ 绕过
- 注释跨参数包裹
- WAF 不管注释内容
- 智能 WAF 注释绕过
---

## 一句话结论

当 WAF 在关键字匹配前会把整条 Query String 里的 `/* … */` 区间当注释跳过、而后端只按参数名取值时，可以增加两个假参数：`a=/*` 打开注释、`b=*/` 闭合注释，把真正带 payload 的参数夹在两者之间（`?a=/*&username=1' and 1='1&b=*/`）——WAF 看到的中间参数全在注释里而不做检测，后端忽略未知的 a/b、照常把恶意参数值拼进查询。

## 原理

- **两套解析器对“注释范围”的理解不同**：
  - WAF 侧：在 URL 解码后的整条字符串上做预处理，把 `/*` 到 `*/` 之间的内容当作注释整体跳过（或直接删除），再对剩余文本跑关键字/正则规则。注释的起止不要求落在同一个参数值里。
  - 后端侧：并不按 SQL 注释语义解析 Query String，而是按 `&` 拆参数、按参数名取值；`a`、`b` 不是业务参数，被直接忽略，注释符只是其他参数值里的普通字符，对拼接结果没有影响。
- 因此 `a=/*` 与 `b=*/` 之间的所有参数在 WAF 视野里“消失”，但后端仍逐个读取它们。攻击者只需把恶意值放进自己关心的参数（如 username），WAF 从未检查到那段文本。
- 文章实测的前提是“智能型 WAF 不会管注释里的内容”：`/*我在这里无论是啥内容，他都不会拦截我*/` 直接放行。先确认这一行为，再用它做包装。
- 文章同时给了一个 WAF 类型判断方法：对**不存在的参数**发 `?x=1 union select`，仍被拦截说明是流量型 WAF（对整条流量做检测，而非只校验有效参数）；若放行则更可能是代码型 WAF（只检查业务实际读取的参数值），需要换思路。

## 触发条件

- WAF 在检测前对 `/*…*/` 做剥离/跳过（不区分参数边界），且对 HTML/SQL 注释内容不做关键字匹配。
- 后端只读取固定参数名的参数，未知参数会被忽略而不是报错。
- 存在一个后端真正读取、且值会被拼接进 SQL/HQL（或输出到页面）的参数。
- 如果后端对参数顺序或“只取第一个同名参数”等细节有要求，需要按它的拼接逻辑调整注释边界与 payload 位置（文章目标恰好只取 username/realname/sfzh 等业务参数）。

## 利用步骤

1. **判断 WAF 类型**：发 `?x=1 union select`（x 为不存在的参数）。被拦 → 流量型 WAF，继续；放行 → 代码型 WAF，说明它只检查有效参数，可改用其他思路。
2. **验证注释不检测**：把被拦关键字包进注释，如 `?id=1/* union select */`，确认不再被拦（此时 SQL 也不会执行，因为整段被注释）。
3. **构造假参数包裹**：`?a=/*&<业务参数>=<payload>&b=*/`。先发一个无攻击性的值，确认页面正常、a/b 被忽略。
4. **逐步验证 payload**：先在包裹结构中验证布尔差分（SQLi）或弹窗（XSS），确认 WAF 不再拦截、后端开始执行。
5. 用完整注入 payload 继续利用，例如文章中的 `a=/*&username=1' and 1='1&realname=1&sfzh=111'&b=*/`。
6. 若后端拼接时注释符会“泄漏”进 SQL（例如它把整个 Query String 拼进查询），需要把 `*/` 放在不参与拼接的假参数里，并确保最终 SQL 仍语法合法——文章目标的注释符只被 WAF 看见。

## PoC

```http
GET /tz/add?a=/*&username=1' and 1='1&realname=1&sfzh=111'&b=*/ HTTP/1.1
Host: www.A.com
```

变体验证（目的只是确认放行）：

```http
GET /?a=/*&id=1 union select&b=*/ HTTP/1.1
```

文章截图显示：普通 `?x=1 union select` 返回 WAF 拦截页；上述注释包裹形式正常返回；随后布尔条件 `1' and 1='1` 在包裹结构中被后端执行（注册查重接口返回“此用户名【1' and 1='1】已存在!”）。

## 变体与关联

- 假参数名可用任意不被后端读取的名字；也可插入多个假参数，把 payload 与收尾的 `'` 等分到不同参数里，适配后端拼接顺序。
- 除 SQLi 外同样适用于 XSS：把 `<script>` 等 payload 放进被回显的参数，用 a/b 注释包裹让 WAF 跳过（文章作者明确称该 WAF 对注入和 XSS 测试“毫无阻拦”）。
- 同族但机制不同的注释绕过：[[web-generic-sqli-oracle-comment-context-mismatch-safedog-bypass]]（`/*` 藏在 SQL 字符串字面量里，WAF 当注释、Oracle 不当）、[[web-generic-sqli-ai-waf-mysql-versioned-comment-bypass]]（AI WAF 忽略注释、MySQL 版本注释执行）、[[web-generic-sqli-safedog-comment-parser-differential-regexp]]（`#` 在正则字符类与 WAF 注释语义的错位）。本条的特殊点是注释起止**跨越参数边界**，依赖“WAF 全局剥离注释 + 后端按参数取值”的差异。
- 关联利用场景：[[web-generic-sqli-hql-nhibernate-antlr-error-mssql-cast-extraction]]（本条在原文中即为该 HQL 注入投递 payload）。
- 边界：WAF 若先按 RFC 拆分参数再逐值检测、或对未闭合/跨参数 `/*` 直接拒绝、或检测前做参数重组，则失效。

## 检测与防御

- WAF/网关：先按 RFC 3986 解析 Query String 为参数键值对，再对每个参数值分别做规范化与检测；不要把整条原始串的 `/*…*/` 简单剥离后再匹配，更不能因注释跳过检测。
- 对“注释符出现在多个参数值中”“未闭合注释”“大量未知参数夹带可疑值”的组合做告警。
- 应用：所有数据库输入参数化；对未知参数可直接拒绝而非静默忽略；统一错误页，避免 WAF 类型与后端行为被轻易区分。
- 检测：请求中出现 `a=/*`、`*/` 与 SQL/XSS 关键字同包；同一来源对不存在参数发注入特征。
