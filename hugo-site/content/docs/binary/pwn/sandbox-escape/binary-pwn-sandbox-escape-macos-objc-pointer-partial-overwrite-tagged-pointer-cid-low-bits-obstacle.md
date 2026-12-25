---
id: binary-pwn-sandbox-escape-macos-objc-pointer-partial-overwrite-tagged-pointer-cid-low-bits-obstacle
title: macOS WindowServer 利用约束：mach 端口/ConnectionID 低位恒置位，用 CID 部分覆盖 Objective-C 指针必变成 Tagged Pointer（内联对象数据），悬空 objc_msgSend 路线在跨块破坏下不可行，破坏目标只能选非 CoreFoundation 指针（如 HotKey 链表 next）
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: macos-objc-pointer-partial-overwrite-cid-low-bits-tagged-pointer-obstacle
tags:
- macos
- windowserver
- objc
- tagged-pointer
- mach-port
- connectionid
- partial-overwrite
- exploitation-constraint
- sandbox-escape
- pwn
cve: []
affected_versions: macOS 10.13.3（原文利用对象为 macOS 10.13.3 的 WindowServer）
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:03:34+08:00'
  notes: 已对照原文与配图核对：ConnectionID 低位恒置位采样（图08）、0x7fef7b414140→0x7fef0000FE13（图09）、Tagged Pointer 结论与原文一致；affected_versions macOS 10.13.3 原文明确表述；未复现
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-macos-objc-pointer-partial-overwrite-tagged-pointer-cid-low-bits-obstacle/
draft: false
kb_aliases:
- Tagged Pointer 陷阱
- ConnectionID 低位恒置位
- mach 端口号低两位
- Objective-C 指针部分覆盖
- 悬空 objc_msgSend 不可行
- macOS 跨块破坏约束
---

## 一句话结论

在 macOS WindowServer 利用中，用越界写原语把 WindowServer ConnectionID（CID）写入某个 Objective-C/CoreFoundation 指针的低 32 位时，由于 mach 端口号（因而 ConnectionID）的最低位/低位总是被置位（原文称「最后两位总是被设置」），被部分覆盖的指针在 Objective-C 运行时看来必然带上 tagged 标记，从而被当作内联对象数据的 Tagged Pointer 而不是可解引用的内存指针；这使「悬空 objc_msgSend() 对象 → 方法调用 → 代码执行」的经典路线无法通过简单的跨块破坏实现，破坏目标只能锁定为非 CoreFoundation 指针（例如 WindowServer 的 HotKey 链表 `next` 指针）。

## 原理

- **经典路线**：若攻击者能完全控制悬空 Objective-C 对象的内容，就可以通过 Objective-C 方法调用实现代码执行（该技术在公开文献中已有记载并被用于 WindowServer 利用）。所以很自然会想把某对象的 Objective-C 指针部分破坏，让它指向攻击者控制的数据，得到悬空对象。
- **ConnectionID 低位恒置位**：对 WindowServer ConnectionID 的采样（如 0x0000FAC5、0x0000EC4B、0x0000F983、0x0000FAD3、0x0000EC5F、0x0000F993、0x0000FAE3、0x0000EC6F、0x0000F9A7、0x0000EE0B、0x0000EC0F）显示最低位恒为 1；原文指出 macOS 上所有 mach 端口号的「最后两位总是被设置」，这似乎是 XNU mach 端口创建代码中屏蔽操作的产物，作者未发现这两个位与已定义功能有关联，认为很可能是一个（无害的）bug。
- **Tagged Pointer 语义**：在 Objective-C/CoreFoundation 内部，「指针」的最底部位表示它应被当作可解引用的真实内存指针，还是当作内联对象数据的 Tagged Pointer。一旦最底部的位置位，Objective-C 运行时便把它当内联对象处理，而不再当作可解引用指针。
- **后果**：用跨块破坏部分覆盖 Objective-C 指针时（原文图示：`0x7fef7b414140` → `0x7fef0000FE13`，低 32 位被 ConnectionID 0x0000FE13 覆盖），低位被置位，指针必然变成 Tagged Pointer；仅这一点就让悬空 objc_msgSend() 技术无法通过简单的跨块破坏达成代码执行。
- **对策**：由于没有其他办法能在不进行对齐的情况下执行写入（该原语的写入是 24 字节对齐的），作者被迫把破坏对象锁定为「非 CoreFoundation 指针」——最终选中首字段为链表 next 指针的 WindowServer HotKey 对象（跨块破坏其 `next` 低 32 位得到悬空 HotKey，再用 HotKey 相关 API 做泄漏/位翻转，见关联卡）。

## 触发条件

- 写入值包含低位恒置位的值（如 WindowServer ConnectionID），且写入落点能覆盖目标指针的低位/低 32 位。
- 待破坏的目标是 Objective-C/CoreFoundation 指针（其低位被运行时用作 tagged 标记）。
- 攻击者没有额外手段清掉或控制这些低位（原文没有不对齐的写）。

## 利用步骤

1. 评估写入值：若写入值是 mach 端口/ConnectionID 一类，先采样多个连接确认其低位恒置位（如截图中的 ConnectionID 列表）。
2. 若破坏目标原为 Objective-C/CoreFoundation 指针（对象首字段、数组中的对象/字符串引用等），不要指望部分覆盖后仍被当普通指针解引用——低位被置位即变成 Tagged Pointer。
3. 改用非 CoreFoundation 指针作为跨块破坏目标：如 WindowServer HotKey 对象的 `next` 链表指针（结构首字段）；覆盖其低 32 位为 CID 后，配合堆喷射让它指向攻击者可控数据，得到悬空 HotKey（后续用 HotKey API 做泄漏与位翻转）。
4. 若必须用 CoreFoundation 对象，需要另找不含低位置位约束的写入值或额外能力（原文该路径不成立）。

## PoC

原文 ConnectionID 采样（最低位均为 1）：

```text
ConnectionID: 0x0000FAC5
ConnectionID: 0x0000EC4B
ConnectionID: 0x0000F983
ConnectionID: 0x0000FAD3
ConnectionID: 0x0000EC5F
ConnectionID: 0x0000F993
ConnectionID: 0x0000FAE3
ConnectionID: 0x0000EC6F
ConnectionID: 0x0000F9A7
ConnectionID: 0x0000EE0B
ConnectionID: 0x0000EC0F
```

用 ConnectionID 部分覆盖 Objective-C 指针（原文图示）：

```text
0x7fef7b414140  -->  0x7fef0000FE13     （低 32 位被 ConnectionID 0x0000FE13 覆盖）
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-macos-windowserver-cve-2018-4193-hotkey-fengshui-cfstring-bitflip-objc-msgsend]]——同一 CVE-2018-4193 的完整利用链；后续正是改用 HotKey 对象作为跨块破坏目标，并以 CFStringRef 位翻转 + 释放父 CFMutableArray 后的 objc_msgSend 劫持完成代码执行。
- 关联：[[binary-pwn-sandbox-escape-macos-windowserver-post-exploit-cleanup-resume-slxserver-loop]]——同系列利用后的清理与恢复执行。
- 同系列方法：[[code-analysis-dynamic-fuzzing-frida-windowserver-heap-track-random-first-dword-corruption]]——用 Frida 随机破坏筛出 HotKey 目标的 DBI 模糊测试方法。
- 变体：其他低位恒置位的句柄/端口类写入值（mach port name、部分内核句柄）部分覆盖指针时存在同样的 tagged 陷阱；结果形如 `0x7fef0000FE13` 的「指针」在运行时按内联对象解释，通常导致异常行为/崩溃而非可控解引用。
- 边界：若写入值低位可控（普通整数或可清零的值）、或写的是非指针字段，则不受此约束。

## 检测与防御

- 该约束属于漏洞利用侧分析；防御上仍以修补越界写漏洞（CVE-2018-4193）与收紧 WindowServer 的调用接口面为主。
- 检测：WindowServer 崩溃报告中出现与 tagged pointer / objc_msgSend 相关的异常；单连接出现海量 `CGSSetConnectionProperty`/`CGSSetHotKey` 调用（详见关联卡）。
