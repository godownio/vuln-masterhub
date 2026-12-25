---
id: defense-hardening-agent-config-approval-exec-authority-recheck
title: Agent 配置变更自动审批的权限依据必须来自当前真实可执行能力：exec 可调用性校验、autoApproveChanges 优先级与父路径重叠、写盘前实时复核与 runtimeOwned 活配置读取
type: scenario
domain: defense
path: defense/hardening
technique: agent-config-approval-exec-authority-recheck
tags:
- ai-security
- agent-security
- hardening
- approval-bypass
- authorization
- exec-authority
- toctou
- runtime-config
- openclaw
- cve-2026-145077
cve:
- CVE-2026-145077
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T19:02:59+08:00'
  notes: 已对照原文第 4-6 节核对：exec 权威校验（resolveGatewayExecAuthority/hasUnrestrictedGatewayExecution、unverifiedExecutionPolicy、coreTools/callableTools、effectiveHost=gateway、gateway exec policy gate）、autoApproveChanges 优先级六层、delegated-change-policy 父路径重叠与仅精确 config-set false 放行、applyDecision/beforePersistentApply 写前复核、runtimeOwned 与 readDelegationConfig 活配置读取及公开 SDK 隔离、六个相关提交 sha、同仓子 Agent 委托与 Gateway 维护操作对照、三组回归测试 30/1/1，均与原文一致。原文修复方案已实跑，卡中未夸大。未在本机复跑。
url: /docs/defense/hardening/defense-hardening-agent-config-approval-exec-authority-recheck/
draft: false
kb_aliases:
- Agent 配置自动审批加固
- OpenClaw 配置审批修复
- exec 可调用性校验
- unverifiedExecutionPolicy
- autoApproveChanges 优先级
- 审批开关父路径重叠
- beforePersistentApply 写盘前复核
- runtimeOwned 活配置读取
- 委托权限实时复核
---

## 一句话结论

「受限 Agent 自动改配置/自授权」类审批，权限依据必须是**当前真实可执行能力**而不是配置里的默认策略文本：判断 Full Access 要校验 `exec` 仍在最终可调用工具列表（`tools.deny` 没禁且来自宿主核心工具）、执行位置是 Gateway 本机（非 node/沙箱）且没有 `before_tool_call`/`trustedToolPolicy` 钩子（`resolveGatewayExecAuthority` + `hasUnrestrictedGatewayExecution`）；把“能否自动审批”从命令执行权限解耦出显式开关 `tools.openclaw.autoApproveChanges`（Agent 级覆盖全局，`false` 优先于显式 Full Access，`true` 才放行自动审批）；任何触到 `autoApproveChanges` 叶子及其**父路径**（`tools.openclaw`/`tools`/`agents`）的 `config set`/`config unset`/`config-set-ref` 一律人工审批（只允许精确把叶子设为 `"false"` 的纯自降权）；自动审批在**写盘前**用可重调用的 `assertAutoApproveChangesCurrent` 再复核，且复核读的是**实时活配置**（`runtimeOwned`、内部透传 `readDelegationConfig`），公开 SDK 入口强清 `readDelegationConfig: undefined` 并打 `unverifiedExecutionPolicy: true`。

## 原理

- **漏洞根因一句话**：旧版 `fullPermission` 只看 `tools.exec` 默认策略、不看 `tools.deny` 是否禁掉 `exec`，不管 node 远端/hook，且是静态布尔；审批侧 `applyDecision` 的写前回调只查 run 存活。修复要同时解决“推断依据错了”和“检查-写盘之间隔了异步（TOCTOU）”两件事。
- **① exec 权威校验（`src/agents/execution-authority.ts`，v2026.11.4 第 7–48 行）**：

```typescript
export function resolveGatewayExecAuthority(
  options: { unverifiedExecutionPolicy?: true } | undefined,
  coreTools: readonly AnyAgentTool[],
  callableTools: readonly AnyAgentTool[],
): "gateway-host" | undefined {
  return !options?.unverifiedExecutionPolicy &&
    callableTools.some((tool) => tool.name === "exec" && coreTools.includes(tool))
    ? "gateway-host"
    : undefined;
}

export function hasUnrestrictedGatewayExecution(params: {
  execAuthority: "gateway-host" | undefined;
  execPolicy: Pick<ResolvedExecDefaults, "effectiveHost" | "security" | "ask">;
  sandboxed?: boolean;
  workspaceOnly?: boolean;
}): boolean {
  return (
    params.execAuthority === "gateway-host" &&
    params.sandboxed !== true &&
    params.workspaceOnly !== true &&
    params.execPolicy.effectiveHost === "gateway" &&
    params.execPolicy.security === "full" &&
    params.execPolicy.ask === "off" &&
    !hasGatewayExecPolicyGate()
  );
}
```

  - `hasGatewayExecPolicyGate()`：`getGlobalHookRunnerRegistry()` 里 `getToolHookMatcherScope(registry, "before_tool_call")` 或 `getTrustedToolPolicyMatcherScope(registry)` 的 scope `matchAll` 或 `toolNames.includes("exec")` 时返回 true → 不认可 Full Access。
  - 内部装配入口 `src/agents/agent-tools.ts`（431–432 行 `assembleOpenClawCodingTools`）向委托工具注入动态回调 `delegationExecAuthority`；公开 SDK 工厂 `createOpenClawCodingTools`/`createOpenClawCodingToolsAsync`（722–744 行）和插件入口 `src/agents/harness/host-capability.ts:179` 会打 `unverifiedExecutionPolicy: true`（外部传入的策略不可信）。
- **② autoApproveChanges 显式开关与优先级**（`src/config/zod-schema.agent-runtime.ts` 565–570、633、728 行；`src/agents/tools/openclaw-delegate-tool.ts` v2026.11.4 第 168–201 行 `assertAutoApproveChangesCurrent`）：Agent 级 `agents.entries.<id>.tools.openclaw.autoApproveChanges` 优先于全局 `tools.openclaw.autoApproveChanges`。优先级从高到低（`system-agent-approval.ts:259` 与 `assertAutoApproveChangesCurrent`）：
  1. 修改审批开关本身：任何想开启、放宽或删除 `autoApproveChanges` 的提案无条件人工审批；
  2. 会话隔离与沙箱限制（openclaw-delegate-tool 141–172）：permissionMode 非 `"full"`、`workspaceOnly: true`、运行期间沙箱配置变化 → 强制人工，即使配了 `autoApproveChanges: true` 也绕不过；
  3. `autoApproveChanges === false` → 人工（**优先于显式 Full Access**）；
  4. `autoApproveChanges === true` → 允许自动审批（即使直接 `exec` 被禁用或处于 ask 模式）；
  5. 未配置 + 显式 Full Access（`permissionMode === "full" && execPolicy.security === "full" && execPolicy.ask === "off"`）→ 允许；
  6. 未配置时默认推断：仅 `hasUnrestrictedGatewayExecution(...)` 为 true 才允许。
- **③ 防自提权：开关父路径重叠**（`src/system-agent/delegated-change-policy.ts` 第 10–40 行 `describeDelegatedChangePolicyApproval`）：对 `config-set`/`config-unset`/`config-set-ref`，`path = parseConcreteConfigPath(operation.path)`；若是 `agents` 下则 `grant = ["agents","entries",path[2],"tools","openclaw","autoApproveChanges"]`，否则 `["tools","openclaw","autoApproveChanges"]`；`overlaps = path.slice(0, Math.min(path.length, grant.length)).every((part, index) => part === grant[index])`。`!overlaps` 不拦；唯一放行的是 `path.length === grant.length && kind === "config-set" && value.trim() === "false"`（精确把叶子设为 false，纯自降权）。意义：只查完整路径会被 `config-unset` 或覆盖父对象（`tools.openclaw`、`tools`、`agents`）把原 `false` 抹掉或顺带给其他 Agent 加权限，所以必须按前缀重叠拦。
- **④ 写盘前实时复核（TOCTOU）**：把静态布尔换成可重调用的 `assertAutoApproveChangesCurrent`；`system-agent-approval.ts` v2026.11.4 第 203–222、258–279 行 `applyDecision` 在自动审批时把它放进 `resolveOperatorApproval` 的 `beforePersistentApply` 回调（`assertLiveApprovalAuthority(); if (automatic) callerIdentity!.assertAutoApproveChangesCurrent!();`），由 `SystemAgentChatEngine.resolveOperatorApproval`（`src/system-agent/chat-engine.ts:161-182`）在 `applyApprovedPersistentOperation` 写盘前同步调用；管理员在准备期间把 `autoApproveChanges` 改成 false、改沙箱策略或挂新 exec 钩子 → 写入在最后一刻中止。
- **⑤ 运行期配置读取器要读活对象（两次追加提交）**：
  - `11a0a9680d2`：`src/config/runtime-config-capture-state.ts` 32–48 行加 `runtimeOwned: boolean`，`src/config/runtime-snapshot.ts` 495–506 行据此持续读取最新配置——否则异步配置重发布后，早期捕获的配置对象引用与 `runtimeConfigPublication.current?.config` 脱节，`createRuntimeConfigReader` 误以为是独立静态快照，漏掉管理员刚做的撤销。
  - `a38363bbb0e`：内部执行链路（`attempt-tool-prepare.ts:339-341`）稳定传宿主绑定的 `readDelegationConfig` 给委托工具——判断沙箱配置是否变化用请求开始时快照，复核授权读实时配置；公开 SDK 入口 `createOpenClawCodingTools` 显式把 `readDelegationConfig` 置 `undefined` 并强打 `unverifiedExecutionPolicy: true`，防外部传入伪造读取器。
- **⑥ 同仓同类管理操作的统一原则**：`sessions_spawn` 子 Agent 委托（`src/agents/delegated-tool-policy.ts`：`hasCurrentDelegationGrant` 查 `subagents.delegateToolsTo`、`delegatedToolDenyFloor` 保子 Agent 不放宽原禁用、`captureDelegatedToolPolicyAssertion` 用 `readDelegationConfig` + `createRuntimeConfigReader`）、Gateway 维护操作（`gateway-tool.ts`、`command-owner-facts.ts`、`gateway-state-owner.ts`：`senderIsOwner`/`operatorAuthority`，`update.cleanup` 等经 `sessionMutationCommitGuard` 提交前复核所有者）。共性：配置变更看审批开关、子 Agent 看委托关系、维护操作看所有权，且提交前都要实时复核。
- **修复提交（v2026.11.3..v2026.11.4）**：`3768440300f`（核心修复，PR #196984）、`f38131f934b`、`7af9ee549e4`、`02021f24d73`、`11a0a9680d2`（runtimeOwned）、`a38363bbb0e`（readDelegationConfig 透传与公开 SDK 隔离）。

## 触发条件

- 设计/审计对象：AI Agent 网关或 IDE Agent 中「Agent 可借管理工具/委托通道修改自身或他者权限配置」的自动审批机制；审批依据来自可被 `tools.deny`/`tools.allow`/沙箱/钩子改写的“默认策略”文本；或审批与写入之间存在异步间隔（TOCTOU）。
- 触发评估的时机：修复 CVE-2026-145077 类 Full Access 误判（OpenClaw < v2026.11.4 / < 2026.10.33）；评审自动审批开关能否被 Agent 自己通过父路径覆盖绕过；评审公开 SDK/插件能否注入伪造的执行策略或配置读取器。

## 利用步骤

1. **升级**：OpenClaw 升到 `v2026.11.4`（Stable）/`2026.10.33`（Extended Stable）及以上（含 PR #196984 与两次追加提交）。
2. **显式关自动审批**：不需要自主改配置的 Agent，设 `tools.openclaw.autoApproveChanges: false`（或 `agents.entries.<id>.tools.openclaw.autoApproveChanges: false`）——即使会话切到 Full Access 也强制人工确认。
3. **收掉管理工具**：不需要改配置的 Agent 把 `openclaw` 管理工具一并禁用；不要以为禁了 `exec`/`write`/`edit`/`apply_patch` 就安全。
4. **按“真实可执行能力”重写 Full Access 判定**（自研/参照实现）：只看最终可调用工具里是否还有核心 `exec`（`tools.deny` 没禁）、`effectiveHost === "gateway"`（排除 node/sandbox）、无 `before_tool_call`/`trustedToolPolicy` 钩子、非 `workspaceOnly`；对公开 SDK/插件传入的策略打 `unverifiedExecutionPolicy: true` 拒绝采信。
5. **审批开关防自提权**：对 `autoApproveChanges` 叶子及其父路径做前缀重叠检查，非精确 `config-set false` 一律人工；`config-unset`/覆盖父对象/设置 `true` 全部人工。
6. **写盘前实时复核**：把静态授权布尔改成可重调用的校验函数，挂到持久化前的 `beforePersistentApply` 回调；读取用 `runtimeOwned` 活配置（异步重发布下仍指向最新 config），公开 SDK 的 `readDelegationConfig` 置空并打 `unverifiedExecutionPolicy: true`。
7. **审计排查**：查 `openclaw.sqlite` 的 `diagnostic_events` 表 `system-agent-audit` 与 `config-audit` 记录，核对受限 Agent 是否在无人工审批下改过 `tools.deny`/`tools.*`/`agents.*`；历史排查看 `config.set` 的 `path` 与 `configHashBefore/After`（`system-agent-audit` 的 config.set + `config-audit` 的 config.write 成对出现）能否对上审批记录。

## PoC

```typescript
// 修复后（v2026.11.4）判定要点（摘自 execution-authority.ts）
const execAuthority = resolveGatewayExecAuthority(options, coreTools, callableTools);
hasUnrestrictedGatewayExecution({ execAuthority, execPolicy, sandboxed, workspaceOnly });
// tools.deny 禁掉 exec（callableTools 不含 exec）→ execAuthority=undefined → 拒绝自动审批
// 公开 SDK 调用方（unverifiedExecutionPolicy: true）→ execAuthority 恒为 undefined
```

```bash
# 回归测试（v2026.11.4，原文实跑）
node scripts/run-vitest.mjs run --config test/vitest/vitest.agents.config.ts src/agents/tools/openclaw-delegate-tool.test.ts              # 30 passed
node scripts/run-vitest.mjs run --config test/vitest/vitest.gateway.config.ts src/gateway/server.delegated-administration.product.test.ts  # 1 passed（准备期把 autoApproveChanges 改 false → 写盘前拦住）
OPENCLAW_E2E_SKIP_BUILD=1 OPENCLAW_E2E_USE_PREBUILT_DIST=1 node scripts/run-vitest.mjs run --config test/vitest/vitest.e2e.config.ts test/system-agent-delegation-authority.e2e.test.ts  # 1 passed
# 修复版实测：同一 config set agents.entries.restricted-demo.tools.deny [] 请求弹出人工审批卡，未点确认则不写盘
```

本机未复跑。

## 变体与关联

- [[ai-security-agent-security-openclaw-config-change-approval-fullaccess-bypass]]：同文攻击卡（CVE-2026-145077：受限 Agent 用 openclaw 管理工具清空 tools.deny 自提权）。
- 同产品既有卡：[[ai-security-agent-security-openclaw-node-invoke-approval-field-injection-rce]]（node.invoke `approvalDecision` 字段注入绕过 system.run 审批——审批链路输入未校验的另一面，可对照本卡的写盘前复核）、[[ai-security-agent-security-openclaw-trusted-proxies-localhost-auth-bypass]]、[[ai-security-agent-security-openclaw-control-ui-gatewayurl-token-leak-rce]]、[[ai-security-agent-security-openclaw-docker-exec-path-command-injection-cve-2026-24763]]。
- 设计关联：[[ai-security-agent-security-hitl-capability-dangerous-tool-guard]]（HITL 权能门禁：授权标记只能由前端写入、LLM/工具无写通道——与本卡“审批开关本身不可被 Agent 改”同思路）、[[ai-security-agent-security-lies-in-the-loop-hidden-command-approval-rce]]（人类审批被欺骗）。
- 通用变体：任何 Agent 网关的“check → 异步准备 → 写盘”链路都适用写盘前实时复核；同类加固三件套 = 按真实可执行能力判定授权 + 显式开关及其父路径不可被被授权方改写 + 复核读实时活配置（`runtimeOwned` / 不采信外部传入策略）。
- 边界：`hasGatewayExecPolicyGate` 依赖 `getGlobalHookRunnerRegistry()` 的 hook scope（`matchAll` 或 `toolNames` 含 `exec`），钩子注册方式变化需回归；`exec` 被包装/改名后 `coreTools.includes(tool)` 依赖宿主装配的核心工具列表，公开 SDK 自造的同名工具不算。

## 检测与防御

- **检测/审计信号**：`system-agent-audit` 的 `config.set` 出现在无人操作时段、无 `operator` 审批事件、`path` 命中 `agents.entries.*.tools`/`tools`/`agents`/`autoApproveChanges`；`configHashBefore` 非空而 `configHashAfter` 中 deny 变空；同一会话短时间出现 `openclaw 管理工具` + `config set`/`config unset`；升级 v2026.11.4 后若出现“准备期间管理员改 autoApproveChanges=false 仍写盘成功”→ runtimeOwned/readDelegationConfig 未生效，需检查是否公开 SDK 路径传入了 `unverifiedExecutionPolicy`。
- **防御要点**：见“利用步骤”1–7；总原则：审批权限依据取“真实可执行能力 + 实时配置”，不取静态默认策略；审批开关及父路径不许 Agent 自改；写盘前复核且读活对象；公开 SDK 标记不可信。
- **事件响应**：升级到 v2026.11.4/2026.10.33；检查 `openclaw.sqlite` 历史 `config.set` 与 `config.write`；恢复被清空的 `tools.deny`、轮换暴露凭据（若 exec 已被放开）；对受影响 Agent 显式加 `autoApproveChanges: false`。
