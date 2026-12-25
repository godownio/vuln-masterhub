---
id: code-analysis-vuln-discovery-flag-driven-allocation-size-type-confusion
title: 标志驱动的类型混淆模式：按 isCrossAdapter 分配 0xE8/0xC0 并写 0x20 标记，消费侧只验标记不验实际大小——CVE-2018-8405 dxgkrnl 越界写
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: flag-driven-allocation-size-type-confusion
tags:
- windows
- kernel
- type-confusion
- vulnerability-pattern
- dxgkrnl
- allocation-size
- flag-confusion
- oob-write
- code-audit
- cve-2018-8405
cve:
- CVE-2018-8405
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V967
  verified_at: '2026-11-20T07:05:37+08:00'
  notes: 已对照原文全文与9张图核对：01-06为C++ static_cast/dynamic_cast 讲义；07 CreateSharedResource 按 isCrossAdapter 分配 0xE8/0xC0、+0x0C |=0x20、+0xC0/+0xC4/+0xC8 清零、+0xD0/+0xD8=0x164；08 CreateAllocation 检查 0x20 后把 v175/v176/v177 写入 +176/+180/+184 并调 VidMmGetAllocationSection；09 补丁在 DXGDEVICE::OpenResourceObject 处 test al,20h 校验——与卡片一致。评估：属模式卡（path=code-analysis/vuln-discovery/pattern），非利用卡；原文明确无 exploit，卡片已标 confidence medium、PoC 为“无 PoC”，且给出审计方法与真实 CVE/补丁，不算过薄，保留不删。dedup 仅与自身 exact 命中，其余同类为不同 CVE 卡。未设置 affected_versions（原文未给受影响版本区间）。未复现。
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-flag-driven-allocation-size-type-confusion/
draft: false
kb_aliases:
- CVE-2018-8405
- dxgkrnl 类型混淆
- isCrossAdapter 0x20 标志
- DXGSHAREDRESOURCE CreateSharedResource
- 分配大小与类型标记分离
- 跨适配器标志伪造
- C++ static_cast 下转型混淆
---

## 一句话结论

对象创建路径用可控的 `isCrossAdapter` 标志决定分配 `0xE8`（跨适配器）或 `0xC0`（普通）内存，并在跨适配器对象 `+0x0C` 写入 `0x20` 标记；后续 `DXGDEVICE::CreateAllocation` 只检查这个 `0x20` 标记就按 `0xE8` 布局写入用户可控字段（偏移 176/180/184 等），当标记被伪造而对象实际为 `0xC0` 时构成类型混淆并越界写。CVE-2018-8405（`dxgkrnl.sys`）即此类模式，补丁在创建/打开资源对象处校验标记与实际对象类型。

## 原理

- **分配侧把大小和标记绑定在同一个标志上**：`DXGSHAREDRESOURCE::CreateSharedResource` 中 `if (isCrossAdapter)` 分支 `operator new(0xE8, 'KgxD', PagedPool)` 分配跨适配器对象，初始化时在 `+0x0C` 置 `0x20` 位、`+0xD0/+0xD8` 写 `0x164` 等字段（另有 `+0xC0/+0xC4/+0xC8` 清零）；否则走 `operator new(0xC0, ...)` 的普通对象分支。类型（布局）与分配大小由同一输入决定。
- **消费侧只验标记、不验实际大小**：`DXGDEVICE::CreateAllocation` 的汇编等价逻辑形如 `if (!(*(_DWORD *)(obj_related + 0x0C) & 0x20)) { 断言/日志 }`，通过 `0x20` 检查后就把对象按跨适配器布局解释，把用户可控的 `v175`/`v176`/`v177` 依次写入 `+176`/`+180`/`+184`，再调用 `VidMmGetAllocationSection` 等组装分配。标记位与实际分配大小脱钩，攻击者单独伪造 `0x20` 位、传入 `0xC0` 对象，消费侧就会按 `0xE8` 结构读写，造成越界写/字段重叠（类型混淆）。
- **为什么成立**：内存安全类型混淆的通用条件是“同一块内存被两种不兼容的布局解释”。这里布局选择来自一个可伪造的标志而非对象自身不可篡改的类型信息，且分配与使用发生在不同函数、缺少一致性校验；因此只需在两条路径之间制造不一致即可。
- **C++ 侧的同类模型**（原文前半部分的教学对照）：`static_cast` 只在编译期检查，父类指针转成错误子类后，访问子类新增字段会越过真实对象边界（内存安全破坏），调用虚函数会按**实际对象**的 vtable 分发到错误槽位（控制流劫持）；`dynamic_cast` 会在运行时做类型检查并返回空，可作为对照。教学 demo 中 `Exec` 与 `Greeter` 同序号虚函数槽位分别指向 `system` 包装与 `sayHi`，把 `Exec` 对象当 `Greeter` 调用即执行 `system("/usr/bin/xcalc")`。
- **审计方法**：在对象创建处跟踪“分配大小/初始化标记”的决策变量，检查其能否被外部输入影响；再检查所有按该标记选择布局的消费点，是否重新验证对象实际类型/大小。原文提到对该类漏洞可强制运行时检查对象分配类型来辅助发现。

## 触发条件

- 目标为 Windows 内核 DirectX 图形组件（`dxgkrnl.sys`），本地低权限用户可向设备提交资源创建/打开请求并影响 `isCrossAdapter` 或等价标志位。
- 创建路径与使用路径对同一个标志的解释不一致（使用侧仅凭标记选布局）。
- 原文由 fuzz 发现，未给出具体 IOCTL/调用序列；文中也指出此类无 crash 的类型需开启特殊池才较容易 fuzz 出来。

## 利用步骤

原文只给出根因与补丁，未提供可复现利用步骤或 exploit：
1. 构造资源对象时伪造 `+0x0C` 的 `0x20`（跨适配器）标记，同时让对象按 `0xC0` 大小分配。
2. 触发 `CreateAllocation` 等消费逻辑，其在 `0x20` 检查通过后按 `0xE8` 布局写入用户可控值（`v175`~`v177`）→ 越界写。
3. 补丁前该不一致可达；补丁后在 `DXGSHAREDRESOURCE::CreateSharedResource` 创建完对象后、`DXGDEVICE::OpenResourceObject` 上层对 `0x20` 标志做一致性检查，阻断伪造。

## PoC

无 PoC（原文未提供 dxgkrnl 的触发代码；仅给出漏洞伪代码/汇编截图与 C++ 教学 demo）。

## 变体与关联

- C++ `static_cast` 非法下转型混淆：父类指针转错误子类后字段访问越界、虚函数按实际 vtable 错位分发（教学 demo 可弹计算器）。
- [[binary-pwn-kernel-cve-2023-36802-mskssrv-type-confusion-previousmode-token-steal]]：Windows 内核类型混淆的完整利用案例（对象被按错误类型解释后窃取 token）。
- [[binary-pwn-kernel-cve-2020-12351-bleedingtooth-a2mp-sk-filter-type-confusion-rop]]：Linux 内核把 `amp_mgr` 当 `sock` 传递的类型混淆。
- [[binary-pwn-browser-v8-cve-2018-17463-object-create-side-effect-checkmaps-type-confusion]]：浏览器 JIT 侧的类型混淆（不同机制，对比理解“布局解释不一致”本质）。
- 变体：其它“按 flags/版本字段选择结构体布局”的内核对象；审计时同样关注分配与消费的决策变量是否可被单独伪造。

## 检测与防御

- 代码审计：定位“分配大小/类型由可控标志决定”的创建函数，检查消费侧是否只信标志；要求在同一对象内保存不可伪造的类型/大小并与分配绑定。
- 防御：打补丁（`dxgkrnl` 在创建/打开资源对象处校验跨适配器标记）；对象布局选择使用类型安全封装/句柄表；对同类内核对象做标记与分配的一致性断言。
- 检测：内核崩溃转储中出现 `dxgkrnl` 的池越界写特征；启用特殊池后对该类分配大小（`0xC0`/`0xE8`）的异常访问进行监控。
