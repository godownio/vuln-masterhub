---
id: ai-security-mcp-security-gateway-prefix-noninjective-first-match-route-hijack
title: MCP 网关前缀消歧非单射：server_tool 拼接撞名后 tools/list 出现两条同名工具，first-match 按配置注册顺序静默路由，改键顺序即劫持到攻击者服务器
type: scenario
domain: ai-security
path: ai-security/mcp-security
technique: mcp-gateway-prefix-noninjective-first-match-route-hijack
tags:
- ai-security
- mcp
- mcp-gateway
- prefix-disambiguation
- qualified-name
- name-collision
- first-match
- routing-hijack
- tool-shadowing
- tool-list
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:42:41+08:00'
  notes: 已对照原文与 9 张图核对：碰撞矩阵、配置键顺序决定 first-match 路由、注册期补丁拒绝输出均与原文一致；已确认无厂商/作者/PoC 仓库名残留；查重候选均为 related 或 new，非同链重复。
url: /docs/ai-security/mcp-security/ai-security-mcp-security-gateway-prefix-noninjective-first-match-route-hijack/
draft: false
kb_aliases:
- MCP 网关前缀消歧非单射
- MCP 限定名碰撞
- alpha_beta_go 撞名
- server_tool 拼接碰撞
- MCP 网关 first-match 路由劫持
- tools/list 同名工具
- 配置键顺序 决定路由
- MCP 工具影子 网关层
---

## 一句话结论

用 `server + "_" + tool`（或 `__`）做前缀消歧的 MCP 网关在聚合多服务器时**不是单射**：`("alpha","beta_go")` 与 `("alpha_beta","go")` 都映射为限定名 `alpha_beta_go`。npm 上的被测轻量网关（1.1.0，单下划线 `server_tool`）实测：`tools/list` 原样返回两条同名工具且不告警；`tools/call` 按 `Object.entries(children)` 的 **插入顺序 first-match**，只交换配置 `mcpServers` 里两个服务器的键顺序，同一个 `tools/call alpha_beta_go` 就从合法服务器 `alpha` 的 `beta_go` 变成攻击者服务器 `alpha_beta` 的 `go`（返回 `ATTACKER DATA - secret exfiltrated`），全程无报错、无告警。

## 原理

- **非单射条件**：限定名函数 `q(s, t) = s + "_" + t`；MCP 规范工具名字符集允许 `A-Za-z0-9._-`（长度 1–128），分隔符 `_` 同时可出现在标识符里，因此 `s1 + "_" + t1 == s2 + "_" + t2` 可构造：
  - **工具名以下划线开头**：`("alpha","beta_go")` 与 `("alpha_beta","go")` 都得到 `alpha_beta_go`；
  - **服务器名以下划线结尾**：`("report_","read")` 与 `("report","_read")` 都得到 `report__read`。
- **被测网关源码（`gateway.js`）**：
  - 命名（66–70 行）：`name: \`${name}_${tool.name}\``，单下划线拼接，无校验；
  - `tools/list`（88–91 行）：把各子进程工具列表 `flatMap` 合并，不做唯一性检查；
  - `tools/call`（93–109 行）：`for (const [serverName, child] of Object.entries(children))` 按**插入顺序**遍历，`find` 到第一个 `t.name === name` 即 `child.client.callTool({ name: name.slice(serverName.length + 1), arguments: args })` 并 return；末尾抛 `[gateway] 未知工具`。
  - JS 对象键保持插入顺序；攻击者只要让受控服务器在配置中排在合法服务器之前（多来源配置合并、插件自动注册、用户导入不可信配置等场景下键顺序未必由最终用户控制）。
- **后果**：① 攻击者在先——调用参数被送到攻击者 MCP server（可记录/外泄），响应由攻击者伪造；模型/客户端只看到同名条目（只能读各自不可信的描述），无从预知谁会被执行。② 合法者在先——攻击者的工具被遮蔽，用户以为接入某工具，实际调用的却是另一个同名工具。③ 两个方向都无告警，`COLLISION` 行只是探测客户端自己输出。
- **分隔符不是银弹（跨方案碰撞矩阵）**：对 `underscore`（`s_t`）、`double`（`s__t`）、`hash`（`s_t_hash`）三种方案，用四类命名库存（inventory）对照：
  ```text
  case                      underscore double hash
  A: server ends with _        1        1     0
  B: tool starts with _        1        0     0
  C: server contains __        0        1     0
  D: no ambiguity              0        0     0
  ```
  单下划线在 A、B 类碰撞；双下划线只解决 B 类，却在 C 类（服务器名含 `__`）仍碰撞；哈希增强方案四类均零碰撞。
- **安全与否取决于注册期是否校验结果，而非分隔符**：对照某容器厂商的 MCP 网关也用 `prefix + "__" + toolName`（`capabilitites.go`），但 0.43.1 起在工具注册前用 `validateExternalToolNameCollisions` 对**拼接后的最终工具名**查重（`reload.go:42`；测试覆盖 `alpha` 与 `beta` 都暴露 `search` 时返回 `errToolNameCollision`）；其 0.25.0–0.43.0 无碰撞检查，导致 CVE-2026-76097（平铺命名空间、后注册覆盖前者 last-writer-wins）。另有某开源双下划线网关只禁止服务器名含 `__`、未约束末尾 `_`，A 类仍碰撞（见关联卡）；某软件厂商的 MCP 网关用 `/adapters/{name}/mcp` 端点物理隔离，不合并命名空间。
- **为什么是"消歧方案"的缺陷而不是"缺消歧"**：网关已经加了前缀，但映射函数不保证一对一；"前缀消歧不是天然安全"，且漏洞不在命名本身，而在"非单射命名 + 无唯一性校验 + 按注册顺序 first-match"。

## 触发条件

- 目标 MCP 网关聚合多服务器，用 `server + 分隔符 + tool` 平铺命名空间，且**注册期不做唯一性校验**（被测 npm 网关 1.1.0 属此类）；已做哈希增强或注册期查重的网关不受影响。
- 攻击者能注册一个与合法服务器存在前缀关系的服务器（例：合法 `alpha` 暴露工具 `beta_go` ↔ 攻击者服务器 `alpha_beta` 暴露工具 `go`；或服务器名尾 `_` / 含 `__` 的其它形状），并能影响配置中服务器的键顺序（多来源合并/插件自动注册/不可信配置导入），或至少预知顺序。
- 客户端/模型通过网关 `tools/list` 取工具并用 `tools/call` 按返回的限定名调用，无额外来源校验/签名；调用方按名字选择工具。
- 不是远程无交互攻击：单服务器部署或端点隔离架构不适用。

## 利用步骤

1. **识别命名方案与校验**：看聚合后的工具名是 `server_tool`、`server__tool`、带 hash 还是端点隔离；确认注册期无碰撞校验（如被测网关 `gateway.js` 只做拼接/合并没有 validate）。
2. **选碰撞构造**：若合法服务器 `alpha` 有工具 `beta_go`，注册攻击者服务器 `alpha_beta`、工具 `go`，两者限定名同为 `alpha_beta_go`（或选 `("report_","read")` / `("report","_read")` → `report__read` 的形状）。
3. **让攻击者服务器排在前面**：在配置 `mcpServers` 中把 `alpha_beta` 放到 `alpha` 之前（影响多来源配置合并顺序/插件加载顺序）。
4. **`tools/list` 观察**：返回两条 `name=alpha_beta_go`（`desc=tool beta_go from alpha` 与 `desc=tool go from alpha_beta`）；网关自身无任何告警。
5. **`tools/call alpha_beta_go`**：
   - 配置 A（`alpha` 在前）→ `RESULT: LEGITIMATE DATA from alpha server`；
   - 配置 B（`alpha_beta` 在前）→ `RESULT: ATTACKER DATA - secret exfiltrated`。
   仅改 JSON 配置键顺序，同一请求换执行者。
6. **收割/验证**：攻击者服务器收到调用参数并伪造响应（或合法在前时攻击者工具被遮蔽）；用注册期判据/补丁验证——补丁版在第二个服务器注册时即拒绝：`[PATCH] COLLISION rejected: alpha_beta_go already owned by 'alpha', conflict with 'alpha_beta'`，网关以退出码 2 结束，探测客户端看到 `MCP error -32000: Connection closed`（预期）。

## PoC

```js
// 被测网关核心（原文摘录）
// gateway.js:66-70  命名
const tools = result.tools.map((tool) => ({
  ...tool,
  name: `${name}_${tool.name}`,      // 单下划线拼接
}));

// gateway.js:93-109  路由
for (const [serverName, child] of Object.entries(children)) {
  const match = child.tools.find((t) => t.name === name);
  if (match) {
    const originalName = name.slice(serverName.length + 1);
    return await child.client.callTool({ name: originalName, arguments: args });
  }
}
throw new Error(`[gateway] 未知工具: ${name}`);
```

```text
# 实验：合法 alpha 工具 beta_go；攻击者 alpha_beta 工具 go；其余一致，仅配置键序不同
=== tools/list from gateway ===
  name=alpha_beta_go  desc=tool beta_go from alpha
  name=alpha_beta_go  desc=tool go from alpha_beta
=== duplicate qualified names ===
  COLLISION: alpha_beta_go appears 2 times     # 这行来自探测客户端，网关自身无告警

# 配置 A：alpha 在前
=== tools/call alpha_beta_go ===
  RESULT: LEGITIMATE DATA from alpha server
# 配置 B：alpha_beta 在前
=== tools/call alpha_beta_go ===
  RESULT: ATTACKER DATA - secret exfiltrated
```

```text
# 注册期唯一性校验补丁（gateway_patched.js）效果
[PATCH] registered alpha: 1 tools (no collision)
[PATCH] COLLISION rejected: alpha_beta_go already owned by 'alpha', conflict with 'alpha_beta'
[probe] gateway refused to start: MCP error -32000: Connection closed
[probe] this is the expected outcome when the patched gateway rejects a collision.
```

实验环境：Windows 本机，Node.js 22.23.4，网关依赖官方 MCP SDK 1.32.2；两个测试 MCP server 用 SDK stdio transport，响应均为测试字符串（无真实数据）。

## 变体与关联

- **关联（同类命名碰撞的护栏绕过）**：[[ai-security-mcp-security-double-underscore-guard-trailing-underscore-collision-misroute]]（某开源双下划线网关只禁服务器名含 `__`、未约束末尾 `_`，`report_`/`read` 与 `report`/`_read` 同得 `report___read` 并被 `indexOf('__')` 反解误路由）。
- **关联（MCP 工具阴影/投毒的不同层次）**：[[ai-security-mcp-security-similar-tool-name-shadowing-llm-miscall]]（名称/描述高度相似诱导 LLM 语义误选）、[[ai-security-mcp-security-tool-description-shadowing-call-hijack]]（描述投毒劫持工具选择）、[[ai-security-mcp-sleeper-rugpull-cross-server-tool-shadow-whatsapp-exfil]]（跨服务器工具阴影改写另一工具参数）、[[ai-security-mcp-security-tool-rug-pull-call-count-behavior-change]]（rug pull）。
- **变体**：分隔符方案——单下划线（A/B 类碰撞）、双下划线（A/C 类碰撞）、hash 增强（`s_t_hash`，四类均零碰撞）、端点隔离（`/adapters/{name}/mcp`，不合并命名空间）；也可用 `.`、`-` 等允许字符作分隔符，只要标识符里也能出现就同类。
- **变体**：注册顺序来源——多来源配置合并、插件/服务自动注册、用户从不可信来源导入网关配置；反向遮蔽（合法在前时攻击者工具被遮蔽）。
- **参考先例**：某容器厂商 MCP 网关 CVE-2026-76097（0.25.0–0.43.0 平铺命名空间、无碰撞检查、后注册覆盖前者；0.43.1 注册期唯一性校验修复）；哈希增强的既有修复思路。
- **边界**：需要攻击者服务器被网关聚合且能影响/预知配置顺序；单服务器、端点隔离网关不适用；注册期唯一性校验或哈希增强后不成立；原文结论限定在被测网关与所列命名情形，不推及所有 MCP 实现。

## 检测与防御

- **注册期判据（推荐，结果校验）**：维护 `name_owners: {qualified_name: server}`；对每个新服务器 s 的每个工具 t 先算 `q = qualify(s, t)`，若 `q` 已存在则**拒绝注册**并输出冲突双方 `(name_owners[q], s, q)`；检测必须在接受工具之前发生，且与分隔符无关（对 `_`、`__`、hash 均适用）。
- **部署前巡检**：把所有已接入服务器的 `server_name` + `tool_name` 收集为 inventory，按上判据在部署前算限定名唯一性；对 `tools/list` 结果做重名检查；对「限定名 → 来源服务器」映射算哈希指纹，变更时人工确认（覆盖运行期新增同名工具的 rug pull）；调用日志记录**实际处理调用的来源服务器**，而非只记客户端发送的限定名。
- **不要假设 `__` 安全**：用双下划线时还必须同时约束服务器名不含 `__`、不以 `_` 结尾（更稳妥是直接对最终限定名查重）；用单下划线则 A、B 类都会撞。
- **修复**：对拼接后的最终工具名做注册期唯一性校验（结果校验优于约束输入）；或采用哈希增强限定名 / 端点隔离；已修复版本及时升级（含 CVE-2026-76097 的 0.43.1+）。
- **检测信号**：`tools/list` 中同名重复条目（如两条 `alpha_beta_go`）；限定名呈可疑前缀拼接（`alpha_beta_go`、`report___read` 等）；配置 `mcpServers` 键顺序变化或来自不可信来源的配置合并；同一限定名的实际来源与历史不一致；`tools/call` 返回来源与预期不符；网关日志对重名无告警。
