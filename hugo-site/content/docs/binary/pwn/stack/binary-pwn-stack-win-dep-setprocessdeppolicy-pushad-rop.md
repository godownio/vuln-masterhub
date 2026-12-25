---
id: binary-pwn-stack-win-dep-setprocessdeppolicy-pushad-rop
title: Windows DEP 绕过：pushad;ret 一次性布局调用 SetProcessDEPPolicy(dwFlags=0) 后 ret 回栈上 shellcode
type: scenario
domain: binary
path: binary/pwn/stack
technique: win-dep-setprocessdeppolicy-pushad-rop-chain
tags:
- pwn
- stack
- windows
- dep
- rop
- pushad
- setprocessdeppolicy
- shellcode
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1260
  verified_at: '2026-12-14T16:35:06+08:00'
  notes: 已对照原文核对：pushad;ret 一次性布置 SetProcessDEPPolicy(0) 参数的 ROP 链与原文 gadget 列表、栈布局一致；API 可用性随系统版本差异与原文表一致；原文未标注受影响版本。
url: /docs/binary/pwn/stack/binary-pwn-stack-win-dep-setprocessdeppolicy-pushad-rop/
draft: false
kb_aliases:
- SetProcessDEPPolicy ROP
- pushad ret 布置 API 参数
- Windows 关闭 DEP ROP
- pop ebp pop ebx pushad
- shellcode.exe pwn
---

## 一句话结论

当 32 位 Windows 程序开启 DEP 但允许进程内关闭（OptIn/OptOut）时，可用 ROP 链调用 `kernel32!SetProcessDEPPolicy(0)` 关闭 DEP，再返回栈上执行 shellcode；链上用 `pushad; ret` 把 EDI/ESI 布置为两个 `ret` 滑板、EBP 布置为 API 地址、EBX 布置为参数 0、ESP 布置为 shellcode 地址，以极少 gadget 完成一次带参 API 调用并直接返回到 shellcode。

## 原理

- **DEP 可被进程内 API 关闭**：OptIn/OptOut 模式下，进程可调用 `SetProcessDEPPolicy(dwFlags)` 修改自身 DEP 状态；AlwaysOn 模式下该调用失败，只能走改页属性/新分配可执行内存路线。
- **pushad 的压栈顺序**：`pushad` 依次压入 EAX、ECX、EDX、EBX、ESP、EBP、ESI、EDI，因此 EDI 位于栈顶。随后 `ret` 依次弹出 EDI、ESI、EBP 作为返回地址。
- **布局技巧**：把 EDI、ESI 都设为 `ret` gadget（滑板），EBP 设为 `SetProcessDEPPolicy` 地址；第三次 `ret` 进入 API 时，栈顶是 pushad 保存的 ESP 槽——把它设为 shellcode 地址，它成为 API 的返回地址；其下 EBX 槽成为 API 的第一个参数（0）。API 返回后直接 ret 到 shellcode。
- **前置 gadget**：用 `pop ebp; ret`、`pop ebx; ret`、`pop edi; ret` 把上述值装入寄存器，链首的 `retn`/NOP 用于对齐与跳过。
- **为什么成立**：pushad 把 8 个寄存器一次性写入栈，等价于同时布置“两个 ret 滑板 + API 地址 + 返回地址 + 参数”，比逐个 pop 参数更省 gadget，适合栈空间/坏字符受限的 32 位环境；关闭 DEP 后栈页可执行，返回 shellcode 即可运行。

## 触发条件

- 32 位 Windows 栈溢出可精确覆盖返回地址，栈上可布置 ROP 链；
- DEP 为 OptIn/OptOut（可被进程内 API 关闭），非 AlwaysOn；`SetProcessDEPPolicy` 的可用性随系统版本不同（XP/Vista/Win7 各 SP 存在差异），需按目标系统确认；
- kernel32/user32 等模块地址可预测（无 ASLR 或已泄露）；
- 能定位 `pop ebp/ebx/edi; ret`、`pushad; ret`、API 地址等 gadget。

## 利用步骤

1. 确定溢出偏移，确认返回地址可控、栈上空间足够放 ROP 链与 shellcode。
2. 确认目标系统支持 `SetProcessDEPPolicy` 且 DEP 可关闭（查 API 可用性表/实际调用）。
3. 按寄存器布局布置：EDI=`ret` gadget，ESI=`ret` gadget，EBP=`SetProcessDEPPolicy`，ESP=shellcode 地址，EBX=0；随后 `pushad; ret`。
4. 用 `pop ebp/ebx/edi; ret` 依次填充寄存器，触发返回进入链。
5. API 关闭 DEP 后返回栈上 shellcode 执行；若不可传 `\x00` 等字节，可用指令运算构造参数。

## PoC

```python
# 原文 gadget 链（地址来自其测试环境，仅示意结构；顺序/语义需按调试确认）
rop_gadgets = [
    0x7c801d5d,  # RETN（对齐/滑板）
    0x90909090,  # nops
    0x7c863e63,  # POP EBP # RETN [kernel32.dll]
    0x7c862144,  # SetProcessDEPPolicy() [kernel32.dll]
    0x7c80dfdd,  # POP EBX # RETN [kernel32.dll]
    0x00000000,  # dwFlag = 0
    0x7c810afe,  # POP EDI # RETN [kernel32.dll]
    0x7c810afe,  # skip 4 bytes
    0x77d23ad9,  # PUSHAD # RETN [user32.dll]
]
# pushad 后栈布局（对应原文示意图）：
# EDI -> RETN, ESI -> RETN, EBP -> API, ESP -> shellcode_addr, EBX -> arg(0)
# 之后依次压入 EDX/ECX/EAX，最后是 shellcode
```

## 变体与关联

- DEP 绕过的其他路线（VirtualProtect/VirtualAlloc/ZwSetInformationProcess、RWX 页复用）：见 [[binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass]]。
- 同类“一次性布置 API 参数”的思路也可用 `popad`/栈迁移实现，需按可用 gadget 选择。
- 关闭 DEP 后仍需处理 ASLR/栈地址可预测性，见 [[binary-pwn-stack-win32-aslr-partial-overwrite-jmp-eax]]。

## 检测与防御

- 对全部进程启用 AlwaysOn DEP（64 位）或 EMET/Exploit Protection 强制 DEP，使 `SetProcessDEPPolicy` 无法关闭保护；编译启用 `/NXCOMPAT` 并确保依赖 DLL 均启用 DEP。
- 检测：进程调用 `SetProcessDEPPolicy`/`SetProcessInformation` 关闭 DEP；崩溃转储中 EIP 指向栈/堆等非映像区域；ROP 链特征（连续 `pop reg; ret` 与 `pushad; ret`）。
- 加固：DEP + ASLR + CFG + GS + SafeSEH 组合，避免出现 RWX 页。
