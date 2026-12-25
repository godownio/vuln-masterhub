---
id: code-analysis-reverse-windows-ntdll-stub-offset-one-nop-ff25-hook
title: 偏移 +1 的 NOP 前缀内联钩：ntdll 存根首字节垫 90 再写 FF 25 跳板，绕过只检查 +0 字节的 Hook 检测器
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: inline-hook-offset-one-nop-prefix-ff25
tags:
- windows
- inline-hook
- hook-detection
- evasion
- ntdll
- anti-debug
- x64
- memory-patch
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:19:11+08:00'
  notes: 已对照原文核对：机制、触发条件、步骤与实测输出一致；无 CVE；affected_versions 留空（文中系统/构建号仅为测试与分析对象版本）。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ntdll-stub-offset-one-nop-ff25-hook/
draft: false
kb_aliases:
- 偏移 +1 内联钩
- 90 FF 25 钩子
- nop 前缀 inline hook
- 跳过首字节的 Hook
- +1 偏移挂钩
- offset+1 inline hook
- ScyllaHide +1 Hook
---

## 一句话结论

在目标函数入口首字节先写 1 字节 `90`（nop），再在偏移 `+1` 处写 `FF 25 00 00 00 00` 加 8 字节绝对目标地址（x64 的 RIP 相对间接跳转 + 内联 8 字节指针），使钩子跳转起点不在函数首字节；只检查 `func[0] == 0xE9/0xFF`、或只从 `+0` 偏移匹配跳转模式的检测器会完全漏报。x64dbg 反反调试插件在 ntdll 的 8 个 `Nt*` 存根上实际留下的就是这种 `90 FF 25 ...` 挂钩，检测端必须扫描 `0..15` 字节窗口并按实际偏移报告（如 `类型=3, 偏移=+1`）。

## 原理

- 现场字节（运行态 `ntdll!NtMapViewOfSection`，VA `0x00007FF9E05768E0`）：`90 FF 25 00 00 00 00 | 68 2A 46 AC 78 02 00 00`。`90` 是 nop；`FF 25 00000000` 是 `jmp qword ptr [rip+0]`（6 字节，disp32=0 时目标地址取自紧随其后的 qword）；后 8 字节 `0x00000278AC462A68` 即跳转目标。
- 目标落在 `0xA000` 字节、`MEM_PRIVATE + PAGE_EXECUTE_READWRITE` 的未背书内存里，页内可见 `HookLibraryx64.dll`、`HookedNtMapViewOfSection`、`HookedNtQueryInformationProcess`、`HookedNtSetInformationThread`、`HookedNtClose` 等字符串——这是注入的 hooking DLL，不是模块映射。
- 为什么放偏移 +1：nop 使真正的跳转指令起点变为 `func+1`。简化版检测器看到 `func[0] == 0x90` 就判定“不是跳转”，而它的模式匹配只从 `+0` 开始（如只找 5 字节 `E9 rel32` 或从 +0 起的 `FF 25`），因此整类钩子漏报。实测同一 ntdll 的相邻槽（`+0x20` 步长）中 `ZwSetInformationFile` 仍是干净的 `4C 8B D1 B8 27 00 00 00 F6 04 25 08 03 FE 7F 01 ...`，而 `NtMapViewOfSection` 已是 `90 FF 25 ...`，同屏三态对照可一眼看出差异。
- 为什么用 `FF 25` + 8 字节指针：x64 的 `E9 rel32` 只能跳到 ±2GB 内，而注入的 hooking DLL 常位于与 ntdll 相距较远的地址；`FF 25 00000000` 后接 8 字节绝对指针是 14 字节远跳形式，可到任意 64 位地址，且只改 `RIP`，不占用通用寄存器。
- 实测该插件一次留下 8 处此类偏移 `+1` 挂钩（含 `NtMapViewOfSection`、`NtDuplicateObject`、`NtClose` 等）；原文的检测器在 `0..15` 字节窗口逐偏移匹配 7 类跳转模式后把这些全部标为 `类型=3（HOOK_JMP_FF25）, 偏移=+1`。
- 实现边界：`FF 25` 的 disp32 不一定为 0；若非 0，跳转目标按 `RIP + disp32` 取内存 qword，所以解析时需按指令语义计算，而不能假定指针紧随其后。

## 触发条件

- 目标为 Windows x64（x86 同理可用 `E9`/`FF 25` 变体），被 Hook 的 `ntdll.dll`、`kernel32.dll` 等导出函数入口可写（`VirtualProtect` 改 RWX 或目标映射本就可写）。
- 钩子写入者在首字节放置 NOP 或其它 1 字节填充，使实际跳转指令起点不在 `+0`。
- 跳转目标位于私有可执行内存（如注入的 hooking DLL / trampoline）或距原函数较远的地址。
- 检测器只检查首字节 `func[0]`，或只在 `+0` 偏移套用跳转模式，未在 `0..15` 窗口内按偏移扫描、也未与干净基准做整段比对。
- 多线程进程写多字节补丁需先挂起其它线程或保证写入顺序；原文未处理该竞态。

## 利用步骤

1. 取目标函数运行时地址（如 `ntdll!NtMapViewOfSection`），读取开头 16 字节。
2. 若首字节为 `0x90`（或其它填充），检查 `+1` 起是否为 `FF 25`；把 `+1+6` 起的 8 字节按小端读成目标地址（例 `0x00000278AC462A68`）。
3. 用 `VirtualQuery` 检查目标地址所在页属性：`MEM_PRIVATE + PAGE_EXECUTE_READWRITE` 属高风险；用 `GetModuleHandleExA(FROM_ADDRESS)` 反查归属，落在无模块区间即未背书。
4. 转储目标页字符串（`HookedNt*`、hooking DLL 名）辅助确认，但不要把字符串当作唯一依据。
5. 若要在授权环境中复现同类偏移钩子：备份原入口字节，`VirtualProtect(PAGE_EXECUTE_READWRITE)`，依次写 `90`、`FF 25 00 00 00 00`、8 字节绝对地址（共 15 字节），恢复页属性；卸载时写回原字节。
6. 检测侧：对每个高危导出函数，从 `func` 起在 `0..15`（建议 `0..31`）窗口逐个偏移匹配 `E9 rel32`、`EB rel8`、`FF 25 disp32`、`48 B8 imm64 FF E0/D0`、`48 B8 ... 50 C3`、`68 imm32 C3`、`68 ... C7 44 24 04 ... C3`；命中时输出 `(类型, 偏移)`，偏移不为 0 本身即可疑。

## PoC

最小检测片段（示意，未执行）：

```c
#include <windows.h>
#include <stdint.h>
#include <string.h>

// 在 func 的前 window 字节内找 FF 25；返回命中偏移与目标地址
static int find_ff25_any_offset(const BYTE *func, int window,
                                int *out_off, UINT64 *out_target) {
    for (int i = 0; i + 6 <= window; i++) {
        if (func[i] == 0xFF && func[i+1] == 0x25) {
            int32_t disp;
            memcpy(&disp, func + i + 2, 4);
            // FF 25 是 RIP 相对间接跳转：目标值 = *(qword *)(指令下一条地址 + disp)
            // disp == 0 时就是紧跟在指令后的 8 字节绝对地址
            *out_target = *(UINT64 *)(func + i + 6 + disp);
            *out_off = i;
            return 1;
        }
    }
    return 0;
}
```

在授权测试中复现该钩子布局（仅用于自建实验/逆向研究与检测验证）：

```c
// 备份原 15 字节 -> 写入 90 | FF 25 00000000 | target(qword)
BYTE patch[15] = {0x90, 0xFF, 0x25, 0, 0, 0, 0};
memcpy(patch + 7, &target_addr, 8);
DWORD old;
VirtualProtect(func, 15, PAGE_EXECUTE_READWRITE, &old);
memcpy(func, patch, 15);
VirtualProtect(func, 15, old, &old);
// 卸载：VirtualProtect 后写回备份的原 15 字节
```

## 变体与关联

- 偏移可继续加大：首字节可用多个 `90`、`66 90`、`CC` 等填充，把 `FF 25` 推到 `+2/+3/...`；检测窗口应覆盖到 16~32 字节，并逐偏移匹配而非只在 +0 匹配。
- 同一思路可套用在 5 字节 `E9 rel32`（`90 E9 ...`）或 12 字节 `48 B8 imm64 FF E0`（`90 48 B8 ...`）上；`FF 25` 只是 x64 远跳最常用的形式。
- 与热补丁钩取的关系：[[code-analysis-reverse-windows-hotpatch-7byte-inline-hook]] 利用函数前 7 字节 `CC` 填充区把实际入口改到 `func-5`，同样是“入口偏移被挪动”导致只查 `func[0]` 的判断不可靠；本卡是往正方向（`+1`）挪。
- 关联：[[code-analysis-reverse-windows-x64-e9-thunk-inline-hook-restore-call]]、[[code-analysis-reverse-windows-x86-inline-hook-packet-intercept]]、[[code-analysis-reverse-windows-absolute-jump-inline-hook-detour]]（各类 inline hook 安装与恢复）、[[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]（反反调试插件 hook 上下文的检测与绕过）。
- 与干净基准比对：用 `\KnownDlls\` 映射或重定位后的磁盘字节做整段比较也能发现偏移钩子，但 x86 存根比对必须先处理 `FIXUP_OFF32` 重定位，否则会产生大量误报。

## 检测与防御

- **不能只看 `func[0]`**：从函数起始按 0..15（建议 0..31）偏移扫描全部跳转模式，并把 `偏移 != 0` 的命中视为可疑。
- **整段基线比对**：与 `\KnownDlls\` 只读映射或磁盘 PE（按重定位修正）比较完整函数头，而不是只比首字节；基准不要取自可能已被污染的当前 ntdll 内存。
- **检查跳转目标**：解析 `FF 25` 目标，若落在 `MEM_PRIVATE + PAGE_EXECUTE_READWRITE` 页、未签名模块或非模块区间，应强告警；`GetModuleHandleExA(FROM_ADDRESS)` 反查归属。
- **检查内存字符串**（`HookedNt*`、hooking DLL 名）只作辅助，攻击者可以改名。
- **防御**：启用 ACG/CIG/CFG 提高改页成本；EDR 对自身 ntdll 完整性做周期性校验；采用多种检测（首字节、窗口扫描、整段基线、目标页属性）叠加；内核侧遥测不依赖用户态字节。
