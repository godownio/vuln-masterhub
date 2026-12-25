---
id: ai-security-mcp-security-double-underscore-guard-trailing-underscore-collision-misroute
title: 双下划线护栏的 MCP 网关只拒绝 server 名含 `__` 却不约束末尾 `_`：report_/read 与 report/_read 同得 report___read，indexOf('__') 反解误路由
type: scenario
domain: ai-security
path: ai-security/mcp-security
technique: mcp-double-underscore-guard-trailing-underscore-collision-misroute
tags:
- ai-security
- mcp
- mcp-gateway
- double-underscore
- guard-bypass
- name-collision
- misroute
- namespace
- tool-router
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:42:52+08:00'
  notes: 已对照原文与 9 张图核对：双下划线拼接与末尾下划线 A 类碰撞建模输出（COLLISION/MISROUTE 为 true、C 类 a__b 被拒）一致，卡内明确标注为源码建模而非实机；已确认无厂商/作者名残留；查重仅与同文母题卡 related，非同链重复。
url: /docs/ai-security/mcp-security/ai-security-mcp-security-double-underscore-guard-trailing-underscore-collision-misroute/
draft: false
kb_aliases:
- 双下划线 MCP 网关 护栏绕过
- 末尾下划线碰撞
- report___read 撞名
- indexOf('__') 反解误路由
- 约束式护栏缺口
- A 类命名碰撞
- 服务器名以下划线结尾 碰撞
---

## 一句话结论

某开源双下划线 MCP 网关用 `server + "__" + tool`（`NAMESPACE_SEPARATOR="__"`）拼接限定名，并在配置加载时拒绝服务器名包含 `__`，却**没有约束服务器名以 `_` 结尾**：`report_`/`read` 与 `report`/`_read` 两个服务器名都不含 `__`、都能通过护栏，且都得到限定名 `report___read`；路由器用 `indexOf('__')` 反解限定名时命中第一个 `__`，解析为 `server="report"`、`tool="_read"`，把本该发给 `report_` 服务器 `read` 工具的调用误路由到 `report` 服务器的 `_read` 工具（原文按源码逐行建模：`COLLISION: true`、`MISROUTE: true`）。这是“约束输入”式护栏的典型缺口——只堵了服务器名含 `__` 的 C 类，漏了服务器名末尾 `_` 的 A 类。

## 原理

- **拼接**：注册表以 `NAMESPACE_SEPARATOR`（`registry.ts:90`，常量值 `__`）连接服务器名与工具名：`qualify(s, t) = s + "__" + t`。
- **护栏**：配置加载时 `config-loader.ts:63` 只拒绝**包含 `__`** 的服务器名（对照输出 `server 1: REJECTED: a__b`）——挡住服务器名含 `__` 的 C 类。
- **A 类碰撞**：`("report_", "read")` → `"report_" + "__" + "read" = "report___read"`；`("report", "_read")` → `"report" + "__" + "_read" = "report___read"`。两个 server 名都不含 `__`，护栏均放行，限定名相同。
- **反解错位**：路由用 `indexOf('__')` 找分隔符，在 `report___read` 命中下标 6 的第一个 `__`，于是 `server="report"`、`tool="_read"`；而调用意图是 `server="report_"`、`tool="read"`。若攻击者控制 `report`/`_read`，调用被其接收；若攻击者控制 `report_`/`read`，则被遮蔽并误发给 `report`/`_read`。
- **为什么护栏漏掉**：约束式防护必须穷举所有歧义形状。该实现只考虑了“服务器名含 `__`”，没有考虑“服务器名以 `_` 结尾”以及“工具名以下划线开头”的叠加。与之对照，对拼接后的最终工具名做唯一性校验（结果校验，如某容器厂商 MCP 网关 0.43.1 的 `validateExternalToolNameCollisions`）与命名方式无关；哈希增强的限定名在四类 inventory 上均零碰撞。
- **原文建模验证输出**（按源码逻辑逐行建模，非实机运行）：
  ```text
  === A-class collision under double-underscore gateway guard ===
  server 1: ACCEPTED: report_ | tool: read
  server 2: ACCEPTED: report  | tool: _read

  qualified 1: report___read
  qualified 2: report___read
  COLLISION  : true

  parse of report___read => server="report" tool="_read"
  intended server: "report_" tool: "read"
  MISROUTE   : true

  === C-class (control): rejected by guard ===
  server 1: REJECTED: a__b
  ```

## 触发条件

- 目标使用该双下划线 MCP 网关：`NAMESPACE_SEPARATOR="__"`，配置加载只拒绝服务器名含 `__`，不限制服务器名以 `_` 结尾；路由用 `indexOf('__')` 反解限定名。
- 存在或可构造 A 类命名：有 `(s1, t1)`、`(s2, t2)` 满足 `s1 + "__" + t1 == s2 + "__" + t2`，其中 `s1` 形如 `report_`（尾 `_`）、`t2` 形如 `_read`（工具名以下划线开头）；两个 server 名都不含 `__`，均通过护栏。
- 攻击者可控制其中一个 server（`report_` + `read` 或 `report` + `_read`）并使其被网关聚合，且调用方会按 `tools/call` 的限定名调用。
- 原文为源码建模验证（未在真实网关实例上运行）；实际利用需目标存在上述命名情形。

## 利用步骤

1. **确认网关行为**：`__` 拼接、配置加载拒绝服务器名含 `__`、路由用 `indexOf('__')` 反解（对应 `registry.ts:90`、`config-loader.ts:63`、`tool-router.ts`）。
2. **构造 A 类命名**：若合法一侧是 `report` + 工具 `_read`，攻击者注册服务器 `report_` + 工具 `read`；或合法 `report_` + `read` 时攻击者注册 `report` + `_read`。两边 server 名都不含 `__`，护栏都返回 ACCEPTED。
3. **核对限定名**：两者都为 `report___read`（`COLLISION: true`）。
4. **触发调用**：`tools/call report___read`；路由 `indexOf('__')` 反解为 `server="report"`、`tool="_read"`，原意 `report_`.`read` 的调用被 MISROUTE 到 `report`.`_read`。
5. **结果**：调用落到错误服务器/工具（若攻击者控制 `report`/`_read` 则被其接收并可记录/伪造响应）；护栏只拦 C 类（`a__b` 被拒），对 A 类无告警。

## PoC

```text
# 原文源码建模输出（逐行按校验、拼接、indexOf 反解逻辑）
=== A-class collision under double-underscore gateway guard ===
server 1: ACCEPTED: report_ | tool: read
server 2: ACCEPTED: report  | tool: _read

qualified 1: report___read
qualified 2: report___read
COLLISION  : true

parse of report___read => server="report" tool="_read"
intended server: "report_" tool: "read"
MISROUTE   : true

=== C-class (control): rejected by guard ===
server 1: REJECTED: a__b
```

等价判断（无需目标实例）：

```text
qualify = lambda s, t: s + "__" + t
qualify("report_", "read") == qualify("report", "_read") == "report___read"   # True
# "report___read".indexOf("__") == 6 -> ("report", "_read")，而非意图 ("report_", "read")
```

原文未给出建模脚本源码，仅给出上述运行输出；其公开 PoC 仓库与源码位置记于 staging notes。

## 变体与关联

- **关联（前置/母题）**：[[ai-security-mcp-security-gateway-prefix-noninjective-first-match-route-hijack]]（MCP 网关前缀消歧非单射的通式：单下划线 `server_tool` 碰撞、first-match 路由劫持、跨分隔符碰撞矩阵与注册期判据）。
- **关联（同类问题与防护对照）**：某容器厂商 MCP 网关在 0.43.1 起对最终限定名做注册期唯一性校验（其旧版 0.25.0–0.43.0 因此有 CVE-2026-76097）；某软件厂商 MCP 网关用 `/adapters/{name}/mcp` 端点隔离；哈希增强方案 `s_t_hash` 四类 inventory 零碰撞。
- **变体**：只约束某个分隔符/前缀的护栏（`__`、`_._`、`.`、`-` 等），只要标识符字符集允许相同字符，就可能有未穷举的形状；工具名以下划线开头、服务器名尾 `_`、服务器名含分隔符是最基本三类。
- **变体**：反解逻辑用 `indexOf`/`split(sep)[0..1]` 时，限定名里出现多个分隔符即错位；用已知 server 名集合精确匹配或最长前缀可避免。
- **修复**：注册期对拼接后的**最终工具名**查重（结果校验，优先）；若沿用约束式，需同时约束 server 名不含 `__` 且不以 `_` 结尾（以及工具名以下划线开头的组合），或改用哈希增强限定名。
- **边界**：原文是源码建模验证（未实机运行）；需目标存在 A 类命名形状；若护栏补上末尾 `_` 约束或改为结果校验则不成立；单服务器或端点隔离网关不适用。

## 检测与防御

- **注册期判据**：维护 `name_owners: {qualified_name: server}`；对每个新 server 的每个工具算 `q = qualify(s, t)`，若 `q` 已存在则拒绝注册并输出冲突双方 `(owner, new, q)`。结果校验与分隔符无关，能覆盖 A/B/C 全部形状。
- **约束式护栏自测**：若坚持用约束，需把 inventory 的四类形状（A 服务器名尾 `_`、B 工具名头 `_`、C 服务器名含 `__`、D 无歧义）都跑一遍回归；仅禁 `__` 不够。
- **反解加固**：用已知 server 名集合做精确/最长前缀匹配，不要 `indexOf('__')` 这类裸分隔符查找。
- **巡检**：部署前收集 `server_name` + `tool_name` 做 inventory，算限定名唯一性；`tools/list` 查重；对「限定名 → 来源服务器」映射算哈希指纹并在变更时确认；调用日志记录实际处理服务器。
- **检测信号**：服务器名以 `_` 结尾且与另一服务器构成前缀关系；限定名出现连续三个下划线（`report___read`）或其它多分隔符拼接；`tools/list` 出现同名重复；同一限定名解析出的来源与配置/历史不一致；网关日志无碰撞告警。
