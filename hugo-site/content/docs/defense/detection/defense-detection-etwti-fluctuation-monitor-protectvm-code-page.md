---
id: defense-detection-etwti-fluctuation-monitor-protectvm-code-page
title: EtwTi-FluctuationMonitor：订阅 Microsoft-Windows-Threat-Intelligence 的 PROTECTVM 事件，代码页权限二次翻转即告警（捕捉睡眠混淆足迹）
type: scenario
domain: defense
path: defense/detection
technique: etwti-fluctuation-monitor-protectvm-code-page-transition
tags:
- defense
- detection
- etw
- etwti
- threat-intelligence
- sleep-obfuscation
- memory-protection
- edr
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:16:46+08:00'
  notes: 已对照原文文字与 img/24/25 核对：订阅 Microsoft-Windows-Threat-Intelligence 的 KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL（img/24 provider GUID 与关键字列表）；回调解析 BaseAddress/ProtectionMask/LastProtectionMask，对 non-exec→exec 或 writable→non-writable 的代码页首次变化插入 g_ImmutableCodePages，再次变化输出 is fluctuating（img/25 源码即此逻辑），与原文“阈值是1”的说明一致。卡片另注 EtwTi 订阅需 EDR/反恶意软件签名权限属正确的边界说明。路径 defense/detection 合法，无 sources/URL/作者，dedup 次候选均 related/new 非同链。未验证点：未实际订阅 EtwTi 复跑。
url: /docs/defense/detection/defense-detection-etwti-fluctuation-monitor-protectvm-code-page/
draft: false
kb_aliases:
- EtwTi-FluctuationMonitor
- PROTECTVM 权限翻转检测
- KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL
- 代码页 fluctuating 告警
- 睡眠混淆检测
---

## 一句话结论

睡眠混淆（EKKO/Cronos 等）在休眠期会反复把 shellcode 所在代码页在 `RW` 与 `RX` 之间翻转；正常模块的代码页加载后极少再改权限，因此可订阅 ETW Threat-Intelligence 提供者的 `KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL` 事件：某个代码页首次发生权限变化时记入不可变集合 `g_ImmutableCodePages`，若同一页之后再次变化就输出 `... is fluctuating` 告警——阈值本质上为 1 次重复翻转（Black Hat Asia 2023《You Can Run, but You Can't Hide》思路，jdu2600/EtwTi-FluctuationMonitor 实现）。

## 原理

- **睡眠混淆的足迹**：EKKO/Cronos 一类技术先用 `VirtualProtect`/`NtProtectVirtualMemory` 把 shellcode 页改为 `RW`（或 `RWX`）并加密/替换，休眠结束再改回 `RX` 解密执行；一轮睡眠至少产生两次保护属性变化，且周期性重复。这正是「一块内存反复修改权限」的异常行为。
- **EtwTi 事件源**：`Microsoft-Windows-Threat-Intelligence` 是内核向安全产品提供的 ETW 提供者，包含内存保护变更（`PROTECTVM`）、跨进程读写、线程注入等事件；`KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL` 关键字对应本进程内的保护变更事件。
- **监控逻辑**：注册 ETW 回调后，对每个 PROTECTVM 事件取目标页地址：
  - 第一次看到该页权限变化 → 插入 `g_ImmutableCodePages`（标记「已变化过」）；
  - 再次看到同一页变化且已在集合中 → 说明权限在反复翻转，输出 `... is fluctuating` 告警（实现里阈值设为 1，即第二次变化即告警）。
- **为什么有效**：JIT/正常加载器的代码页通常一次性从 `RW` 切到 `RX` 后不再反复；频繁 RW↔RX 往返是内存扫描规避/睡眠混淆的强特征，且比扫描内容更抗加密（只看页属性，不看字节）。
- **权限门槛**：Threat-Intelligence ETW 提供者受微软限制，普通用户态进程无法订阅；需要以反恶意软件（ELAM/EDR 驱动）身份或具备相应签名/权限才能消费，这也是该检测多出现在 EDR/安全产品中的原因。

## 触发条件

- 目标为 Windows（EtwTi 提供者可用），检测方具备订阅 `Microsoft-Windows-Threat-Intelligence` 的权限（EDR/安全驱动或测试环境放开限制）。
- 被监控进程执行睡眠混淆：shellcode 页在 `RW/RWX ↔ RX` 之间反复切换（EKKO、Cronos、Foliage 等）。
- 监控覆盖目标进程（Local 关键字只覆盖本进程，跨进程需对应 provider/keyword 与权限）。

## 利用步骤（检测流程）

1. 以具备权限的组件订阅 `Microsoft-Windows-Threat-Intelligence`，启用 `KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL`（本进程）或对应跨进程关键字。
2. 在事件回调中提取被修改的页基址与新保护属性（`PAGE_EXECUTE*` / `PAGE_READWRITE` 等）。
3. 维护 `g_ImmutableCodePages` 哈希集合：首次出现的代码页插入集合，不做告警。
4. 若事件对应的页已在集合中（第二次及以后的变化），输出 fluctuating 告警并记录调用栈/PID/页地址，供 EDR 关联进程行为。
5. 与其它检测面组合：调用栈中地址无执行权限（`non_executable_memory`）、私有可执行内存、线程起始地址不在模块内等，降低误报。

## PoC

```c
// 逻辑示意（实际需以 ETW/Threat-Intelligence API 订阅，普通用户态无法直接消费）
// 伪代码：PROTECTVM 事件回调
VOID OnProtectVmEvent(ULONG_PTR PageBase) {
    if (!g_ImmutableCodePages.contains(PageBase)) {
        g_ImmutableCodePages.insert(PageBase);   // 第一次权限变化：只记录
    } else {
        Alert("0x%p is fluctuating", PageBase);  // 第二次变化：告警（阈值 1）
    }
}
```

（原文以 jdu2600/EtwTi-FluctuationMonitor 项目演示订阅与告警输出，图 24/25 为 provider 与回调配置。）

## 变体与关联

- 变体：阈值可调（如 3 次翻转才告警）以降低 JIT/热补丁误报；可同时监控 `RWX` 分配、跨进程 `PROTECTVM`（需相应权限）。
- 变体：与 `non_executable_memory`（调用栈地址无执行权限）、HSB 遥测不对称（APC vs Timer）等检测组合，形成睡眠混淆的多维检测。
- 关联：[[pentest-c2-hsb-sleep-obfuscation-evasion-ntdll-gadget-stack-dup]]（HSB 睡眠混淆实现）；[[defense-detection-sleep-obfuscation-telemetry-asymmetry-apc-vs-timer]]（遥测不对称检测）；EKKO/Cronos 的实现卡见既有 sleep-obfuscation 系列。
- 边界：EtwTi 订阅权限受限、事件可能被内核回调篡改/绕过；攻击者改用不翻转权限的休眠（如仅加密不 RWX）、或把翻转做在非代码页/被排除区域时该检测失效。

## 检测与防御

- 检测：同一代码页在短时间内多次 `PROTECTVM` 事件（RW↔RX）；私有内存页反复切换可执行属性；与线程起始地址、调用栈异常组合告警。
- 防御/检测加固：在 EDR 内核组件中启用 Threat-Intelligence 订阅并保护自身回调；对 JIT 引擎（如 .NET/Java）配置白名单避免误报；把页权限翻转与内容扫描、调用栈检测联动。
