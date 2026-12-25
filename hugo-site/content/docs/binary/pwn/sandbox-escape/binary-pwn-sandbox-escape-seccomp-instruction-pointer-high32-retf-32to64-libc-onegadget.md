---
id: binary-pwn-sandbox-escape-seccomp-instruction-pointer-high32-retf-32to64-libc-onegadget
title: seccomp 按 instruction_pointer 高位过滤（只放行 IP≥4GB 的 syscall）：32 位兼容 shellcode 用 push 0x33+far retf 切回 64 位，跳高地址 libc one_gadget 让 execve 从高 IP 发出
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: seccomp-instruction-pointer-high32-filter-bypass-retf-32to64-high-address-syscall
tags:
- pwn
- seccomp
- sandbox-escape
- retf
- compat-mode
- onegadget
- libc
- x64
- shellcode
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:38:46+08:00'
  notes: 已对照原文核对：BPF 过滤（A=instruction_pointer>>32；A!=0 跳 ALLOW，A==0 KILL，即 syscall 时 IP 需大于 0xFFFFFFFF）与原文逐条一致；24 字节 payload（push 0x33 + e8 10 00 00 00 调用行尾 retf + 16 字节 64 位 stub mov rax,fs:[rdx+0x900]; add rax,0xf1147; call rax + retf）与原文代码一致，32→64 模式切换与从高地址 libc 发起 syscall 的原理说明正确；0xf1147 为原文环境 one_gadget 偏移，rdx 与 fs:[rdx+0x900] 取址点原文未展开，卡片已如实注明；未设 affected_versions；无比赛名。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-seccomp-instruction-pointer-high32-retf-32to64-libc-onegadget/
draft: false
kb_aliases:
- seccomp 过滤 instruction_pointer
- IP 高位过滤绕过
- 32位切64位 retf shellcode
- push 0x33 retf 切回64位
- 高地址 one_gadget 过 seccomp
- seccomp IP 需大于 FFFFFFFF
---

## 一句话结论

当 seccomp BPF 不看 syscall 号、而是按 `instruction_pointer >> 32` 过滤——把 IP 小于 4GB（高 32 位为 0）发出的 syscall 一律 KILL、只放行 IP ≥ 0x100000000 的 syscall——且用户 shellcode 在 32 位兼容模式执行时，24 字节即可绕过：32 位代码 `push 0x33; call +0x10; <16 字节 64 位代码>; retf` 利用 `retf` 弹出 EIP 并把 CS 装成 0x33 切回 64 位模式，随后的 64 位代码从 `fs` 读 libc 指针并跳到高地址的 libc one_gadget，让最终 `execve` 的 syscall 从 libc 高地址发出，命中放行条件。

## 原理

- **过滤器形态（原文 BPF）**：
  ```text
  0000: A = instruction_pointer >> 32
  0001: if (A != 0x0) goto 0003     # A != 0 → 0003
  0002: return KILL
  0003: return ALLOW
  ```
  即 `instruction_pointer >> 32 == 0`（IP < 4GB）的 syscall 被 KILL，只有 IP ≥ 0x100000000 的 syscall 放行（原文表述"syscall 的时候 IP 需要大于 FFFFFFFF"）。
- **为什么 32 位兼容模式下发 syscall 必死**：64 位 ELF 先用 `retf` 切到 32 位兼容代码段执行用户 shellcode（CS=0x23），32 位模式下 EIP 只有 32 位，`int 0x80` 等任何系统调用的 instruction_pointer 都 < 4GB → 被过滤器 KILL。直接在当前上下文发 syscall 不可能过。
- **切回 64 位**：Linux x86-64 的 64 位用户代码段选择子是 0x33。在 32 位模式执行 `push 0x33; ...; retf`（0xCB）时，far return 依次弹出 4 字节 EIP 和 2 字节 CS；CS=0x33 使 CPU 进入 64 位模式并把 EIP 零扩展为 RIP。这让"输入 shellcode 里前半段是 32 位、后半段是 64 位"成为可能。
- **24 字节布局**：`6a 33`（push 0x33，2 字节）+ `e8 10 00 00 00`（call rel32 = +0x10，5 字节，调用目标为行尾的 `cb`）+ 16 字节 64 位代码 + `cb`（retf，1 字节）= 24 字节。`call` 压栈的返回地址（即 16 字节 64 位代码的起始）正好是 `retf` 弹出给 EIP 的值，配合栈上的 0x33 完成 32→64 切换。
- **从高地址发 syscall**：16 字节 64 位代码 `mov rax, fs:[rdx+0x900]; add rax, 0xf1147; call rax`——从 FS 基指向的 TLS/线程结构（偏移由入口残留寄存器 rdx 参与）取一个 libc 指针，加 one_gadget 偏移 `0xf1147` 后跳转；该 one_gadget 位于 libc 的高地址（0x7f...，≥ 4GB），它在 libc 内执行并直接发起 `execve` 等系统调用，此时 instruction_pointer 高 32 位非 0 → 过滤器 ALLOW。
- **为什么能成立**：过滤条件约束的是"syscall 指令所在地址"，不是 syscall 号或参数；攻击者不改变 syscall 语义，只改变"从哪段地址执行 syscall"——用 far return 完成模式切换、再借库函数（高地址）代为发系统调用。
- **边界**：需要 libc 版本/one_gadget 偏移可知，且 `fs:[rdx+0x900]` 在目标上下文里确实指向 libc 地址（rdx 为题目入口残留/给定值，原文未展开）；若过滤器同时校验 arch 或 syscall 号则本链不成立。

## 触发条件

- seccomp BPF 对 `instruction_pointer`（高 32 位或区间）做判定并只放行高地址 syscall；不做 arch/参数白名单。
- 用户可控输入在 32 位兼容模式（或低地址）执行，且长度受限（本例 24 字节）。
- 已知目标 libc 及可用 one_gadget 偏移；入口寄存器中 rdx 能让 `fs:[rdx+0x900]` 读到 libc 指针。
- CPU/内核支持 32↔64 模式切换（x86-64 默认支持）。

## 利用步骤

1. 用 seccomp-tools 等导出 BPF，确认过滤条件：本例只检查 `instruction_pointer >> 32`，IP<4GB 即 KILL。
2. 确认输入 shellcode 执行在 32 位兼容模式（CS=0x23、EIP 32 位），因此不能直接 `int 0x80`/syscall。
3. 按 24 字节限制拼装：2 字节 `push 0x33` + 5 字节 `call +0x10` + 16 字节 64 位 stub + 1 字节 `retf`。
4. 64 位 stub 用 `fs:[rdx+0x900]` 取 libc 指针并加目标 libc 的 one_gadget 偏移（本例 0xf1147）；确保 16 字节内完成（mov/add JMP 或 call）。
5. 发送 shellcode；one_gadget 在 libc 高地址发起 `execve`，syscall 的 IP 高 32 位非 0，过滤放行，拿到 shell/读 flag。

## PoC

原文拼装（pwntools）：

```python
from pwn import *

context(bits=32, arch='i386')
sc1  = asm('retf')          # cb，放在行尾
sc11 = asm('push 0x33')     # 6a 33

context(bits=64, arch='amd64')
sc2  = asm('mov rax, fs:[rdx+0x900]; add rax, 0xf1147; call rax')  # 16 字节

payload = sc11 + '\xe8\x10\x00\x00\x00' + sc2 + sc1   # 2+5+16+1 = 24 字节
p.sendline(payload)
```

说明：`0xf1147` 为该题目标 libc 的 one_gadget 偏移；`rdx`/`fs:[rdx+0x900]` 的定位按原题本文未展开，换 libc/环境需重新算偏移并确认 TLS 取址点。

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-seccomp-no-arch-check-i386-compat-execve]]——seccomp 黑名单未校验 arch，切 32 位兼容模式用 i386 syscall 号绕过；本卡相反，是过滤器只放行高地址 syscall，需切回 64 位并借高地址库代码发 syscall。
- 关联：[[binary-pwn-sandbox-escape-orw-missing-open-openat-retfq-i386-open]]——retfq 切 32 位兼容模式调用 i386 open；[[binary-pwn-sandbox-escape-orw-x32-abi-syscall-bit-bypass]]——x32 ABI 改 syscall 号。
- 变体：不跳 one_gadget 时，可跳任意位于高地址的 libc/ld 中的 `syscall; ret` 片段并在寄存器里备好 execve 参数；或若能在 ≥4GB 处 mmap 可执行页，直接跑高地址 shellcode（需先有高地址可执行权）。
- 边界：过滤器若同时检查 `arch`（AUDIT_ARCH_X86_64 / I386）、syscall 号或参数则失效；无 libc 泄露且无 one_gadget 时需另找高地址代码；kvASLR/CFI 不影响本模式切换但会影响 one_gadget 偏移。

## 检测与防御

- 防御：seccomp 过滤不能只看 instruction_pointer 高位；按 `arch` + syscall 号 + 关键参数做白名单，禁用危险 syscall（execve/execveat/openat 等）；可在内核启动参数/编译选项关闭 32 位兼容（no ia32 emulation）避免 32↔64 切换。
- 检测：进程在被允许的地址区间之外触发 seccomp KILL（SIGSYS / 审计日志）说明有低地址 syscall 尝试；监控 `execve` 的 IP 全落在 libc 段高地址且非正常调用路径；对提供"有限长度 shellcode 执行"的服务收紧输入与 seccomp 规则。
