---
id: binary-pwn-stack-short-shellcode-sub-bl-jmp-rbx
title: 5 字节短 shellcode：rbx 已持有近处指针时用 sub bl, imm8 调整低字节后 jmp rbx
type: scenario
domain: binary
path: binary/pwn/stack
technique: short-shellcode-sub-bl-jmp-rbx
tags:
- pwn
- shellcode
- short-shellcode
- register
- rbx
- jmp
- stack-overflow
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1147
  verified_at: '2026-12-13T11:16:48+08:00'
  notes: 已对照原文核对：原文给出的5字节80 eb 1c ff e3即sub bl,0x1c加jmp rbx（原文注释写0x18与字节不符，按反汇编取0x1c正确）；卡片原借位描述有误，已修正为低字节模256回绕（bl小于立即数时指针实际前移256减立即数）；原文无二进制细节，confidence medium 合理
url: /docs/binary/pwn/stack/binary-pwn-stack-short-shellcode-sub-bl-jmp-rbx/
draft: false
kb_aliases:
- shortshell
- 5 字节 shellcode
- sub bl 调整指针
- jmp rbx 短跳转
- 极短 shellcode
- 寄存器近处指针跳转
---

## 一句话结论

当题目只允许写入极短字节（如 5 字节）且 `rbx` 恰好保存了可执行缓冲区附近/内部的地址时，`80 eb XX`（`sub bl, imm8`，只改 rbx 低 8 位）加 `ff e3`（`jmp rbx`）即可在 5 字节内把执行流精确挪到目标位置，省掉 mov/pop 等长指令；偏移是否成立取决于原低字节与回绕关系，需按实际地址计算。

## 原理

- **指令编码**：`80 /5 ib` 是 `SUB r/m8, imm8`，ModRM `0xEB` 指向 `bl`；`FF /4` 是 `JMP r/m64`，ModRM `0xE3` 指向 `rbx`。因此字节序列 `80 eb XX ff e3` 解码为 `sub bl, XX; jmp rbx`。
- **为什么改低字节就够**：`bl` 是 `rbx` 的最低 8 位。若已知代码执行时 `rbx` 指向一个栈缓冲区（例如 `read` 的缓冲区指针恰好留在 rbx 中），而下一阶段 shellcode 就在其前后 255 字节以内，改低字节即可在 256 字节窗口内移动指针，无需更长的 `mov/add r64, imm` 指令。
- **回绕细节**：`sub bl, XX` 只影响低 8 位且不传播到高位，减法在低字节内按模 256 回绕：`new_bl = (bl − XX) mod 256`。若原 `bl < XX`，低字节回绕成 `bl − XX + 256`，指针实际向前（高地址）移动 `256 − XX` 而不是向后 `XX`；此时若目标是更低地址，应改用 `add bl, XX`（`80 c3 XX`）。
- **成立前提**：目标地址（二阶段 shellcode/代码）已存在且可执行（栈可执行、mmap 区可执行，或目标在代码段内）；rbx 在到达这段 shellcode 时未被改写。
- 根因：短输入限制只压缩了攻击者能写的字节数，不能消除寄存器中已有的指针信息；x86 的字节级寄存器操作让“调指针 + 跳转”只需 4–5 字节。

## 触发条件

- 可注入的 shellcode 长度极小（≈4–5 字节），不足以放下常规跳转/装载指令。
- 执行到注入点时某个通用寄存器（常见 `rbx`，也可能是 `rax`/`rcx`/`rdx`）持有与目标相差在 ±255 内的指针。
- 目标位置已布置二阶段 shellcode 或已有可利用代码，且内存可执行。
- 能通过调试（gdb）确认寄存器值与目标地址的低字节关系。

## 利用步骤

1. 调试定位：在 shellcode 执行点查看 `rbx` 值，确认它指向缓冲区内部还是附近，并确定二阶段 shellcode 的相对偏移。
2. 计算 `imm8`：`imm = ((rbx & 0xff) - (target & 0xff)) mod 256`，按目标低字节大小选择 `sub bl, imm` 或 `add bl, (target_low - rbx_low)`，并注意低字节回绕方向（见原理）。
3. 布置二阶段：在目标地址写入后续 shellcode（如 ORW/`execve`），确保这段短跳转执行时它已在内存中。
4. 发送 5 字节：`80 eb XX ff e3`；若寄存器是 32 位低字节外的其它寄存器，需加 REX 前缀（如 `r12b` 用 `41 80 ec XX` + `41 ff e4`）。
5. 观察是否跳到二阶段并完成利用；偏移错误时用 core/gdb 校验实际落点。

## PoC

```python
# sub bl, 0x1C ; jmp rbx
payload = b"\x80\xeb\x1c\xff\xe3"
```

```asm
; 等价的汇编语义
sub bl, 0x1C
jmp rbx
```

说明：示例中偏移字节按实际编码取 `0x1C`（若注释/推导给出不同数值，以反汇编结果为准）；目标在 rbx 上方时把 `sub` 换成 `add bl, imm8`（`80 c3 XX`）。

## 变体与关联

- 变体（寄存器）：`al/cl/dl` 用 `80 e8/80 e9/80 ea`，`bl` 用 `80 eb`；`r8b–r15b` 需 REX 前缀；也可用 `sub bx, imm8`（`66 83 eb XX`）扩大调整范围到 16 位。
- 变体（跳转方式）：`push rbx; ret`（`ff f3` 或 `53 c3`）、`call rbx`（`ff d3`）等 2–3 字节跳转替代 `jmp rbx`。
- 关联：[[binary-pwn-sandbox-escape-5byte-jmp-rel32-backdoor]]（5 字节 `jmp rel32` 跳到固定地址的短跳转思路）；[[binary-pwn-stack-arbitrary-null-byte-return-redirect-shellcode]]（用空字节/低字节改写返回地址的同类“少字节改写控制流”技巧）。
- 边界：rbx 距目标超过 ±255 字节时单次低字节调整不可达；rbx 指向不可执行内存时跳过去会 NX 崩溃；ASLR 下偏移需在同一次运行内确定（低字节相对关系通常稳定）。

## 检测与防御

- 防御：不要依赖“限制输入长度”保护存在寄存器指针泄露的执行流；开启 NX（栈/堆不可执行）、CET/影子栈可显著提高此类短跳转的利用门槛。
- 防御：在进入高权限/敏感执行路径前清理通用寄存器（避免把栈缓冲区指针留在 rbx 等寄存器中），并将二阶段载荷落脚区设为不可执行。
- 检测（审计/CTF 侧）：输入长度异常小且包含 `80 eb/80 c3/ff e3/ff f3` 等字节对，提示低字节指针调整短跳转；调试时关注 rbx 与缓冲区布局。
