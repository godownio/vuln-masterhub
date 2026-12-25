---
id: binary-pwn-rop-x64-csu-hidden-pop-rdi-rsi-gadgets
title: Linux x64 __libc_csu_init 万能 Gadget 与错位解码隐藏 Gadget：pop6 段 + call [r12+rbx*8] 段调任意 1/2/3 参函数，pop rdi;ret 藏于 pop r15 字节内
type: scenario
domain: binary
path: binary/pwn/rop
technique: x64-csu-hidden-unaligned-pop-rdi-rsi-gadgets
tags:
- pwn
- rop
- x64
- ret2csu
- libc-csu-init
- gadget
- unaligned
- stack-overflow
- ret2libc
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:22:30+08:00'
  notes: 已对照原文与8张图逐张核对：__libc_csu_init 反汇编 0x400600/0x40061A/0x400616、pop6 56 字节/含 ret 64 字节、隐藏 pop rdi;ret(0x400623, 41 5F C3 的 +1)、pop rsi;pop r15;ret(0x400621, 41 5E 的 +1)、三张栈布局表与原文一致；已修正双参调用栈空间 56→48 字节（6 qword）并澄清单参泄露链 24 字节布局不含后续返回地址。dedup 仅自身 exact 重复，top related 为 ret2csu-write-got-leak-ret2libc，不同映射与论述重点，dedup_review 成立；标题/别名/正文无比赛名；domain=binary=path 首段；无 sources 字段无 CVE；原文为通用手法无受影响版本；未验证点：未在本机重跑 PoC。
url: /docs/binary/pwn/rop/binary-pwn-rop-x64-csu-hidden-pop-rdi-rsi-gadgets/
draft: false
kb_aliases:
- Linux x64 万能 Gadget
- __libc_csu_init 通用 gadget
- ret2csu
- 隐藏 Gadget pop rdi
- 错位解码 pop rdi;ret
- pop rsi 从 pop r14 字节拆出
- csu 0x40061A 0x400600
---

## 一句话结论

Linux x64 程序只要链接 libc，编译器自动生成的 `__libc_csu_init` 就自带万能 Gadget：从尾部 pop6 段（示例 0x40061A：`pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret`）布置六个寄存器后 ret 到中段（示例 0x400600：`mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8]`，rbx=0、rbp=1 走出去），即可通过 GOT 指针调用任意三参函数；同一片指令字节还能错位解码出隐藏的 `pop rdi; ret`（0x400622 的 `pop r15; ret` 即 `41 5F C3`，从其 +1 字节 0x400623 起是 `5F C3`）和 `pop rsi; pop r15; ret`（0x400620 的 `pop r14` 即 `41 5E`，从 +1 字节 0x400621 起是 `5E 41 5F C3`），分别以 24 字节 / 48 字节栈空间完成单参、双参函数调用。

## 原理

- **万能 Gadget 的来源**：`__libc_csu_init` 是 glibc 启动代码里的 `_init`/`__libc_csu_init` 系列，编译器生成固定的“循环 pop 寄存器 + 调函数指针”序列，任何调用 libc 的 x64 ELF 都自带；不需要目标程序自己提供 `pop rdx` 等寄存器 gadget。
- **pop6 段（示例 0x40061A）**：依次 `pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret`，从栈上取 6 个 qword。之后 ret 到中段 0x400600。
- **中段（示例 0x400600）**：`mov rdx, r13; mov rsi, r14; mov edi, r15d; call qword ptr [r12+rbx*8]`；随后 `add rbx, 1; cmp rbx, rbp; jnz 0x400600`，再 `add rsp, 8; pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret`（0x400616）。只要设置 `rbx=0`、`rbp=1`（`rbx+1==rbp` 不再循环），就只调一次 `[r12]`；`r12` 放目标函数 GOT 表项地址（不是 PLT），`r13/r14/r15` 对应 `rdx/rsi/rdi` 三个入参（寄存器映射随编译器/版本不同，必须以目标反汇编为准——另一常见映射是 `rdx←r14, rsi←r13, edi←r12d, call [r15+rbx*8]`）。
- **循环调用**：若 `rbp=rbx+1` 且栈空间足够，中段会反复 `call [r12+rbx*8]`（rbx 递增、指针按 8 字节步进），可一次连续调多个 GOT 项。
- **栈空间开销**：pop6 需要 6 个寄存器 qword + 1 个 ret 返回地址 = 56 字节；若再把“ret 进 0x40061A”的返回地址算上就是 64 字节（x64 栈布置图中的 8 个 qword）。中段调完还要再 pop6 消耗 0x38 字节。
- **隐藏 Gadget 的由来（x86 变长指令错位解码）**：`pop r15; ret` 的编码是 `41 5F C3`，从 `41` 之后（+1 字节）解析就是 `5F C3` = `pop rdi; ret`；`pop r14` 是 `41 5E`，从 +1 字节是 `5E 41 5F C3` = `pop rsi; pop r15; ret`。反汇编器按正常边界展示时看不到这些“隐藏 gadget”，但 CPU 从中间地址开始执行完全合法，ROPgadget 类工具用未对齐字节扫描可自动找到。
- **为什么够用**：栈溢出后的典型需求是 (1) 用 `puts(puts@got)` 等单参函数泄 libc 地址 → (2) `system("/bin/sh")` 也是单参；单参调用用隐藏的 `pop rdi; ret` 只占 3 个 qword（24 字节：gadget 地址、第一入参、目标函数地址）即可。双参调用用 `pop rsi; pop r15; ret` + `pop rdi; ret` 组合（0x400621 → 第二入参 → 任意值给 r15 → 0x400623 → 第一入参 → 目标函数）。
- **为什么成立**：csu 代码使用 GOT 间接调用（`call [r12+rbx*8]`），GOT 在程序装载时被填入 libc 函数真实地址，所以不需要知道 libc 基址即可调用 `puts`/`write` 等；泄漏 libc 后即可算 `system` 与 `/bin/sh`。

## 触发条件

- Linux x64 ELF 存在栈溢出（可覆盖返回地址）、无 canary 或已绕过、NX 开启（需 ROP）。
- 程序链接 libc 且未被 strip 掉 `__libc_csu_init`（或能定位该段字节）。
- 非 PIE 或已泄露代码基址，可获得 csu 段地址；样本地址（0x400600–0x400624）仅为示例，需按目标二进制重算。
- 存在可用于泄漏的 GOT 项（如 puts@got/write@got）及二次输入机会。

## 利用步骤

1. 反汇编定位 `__libc_csu_init`：记下 pop6 段、中段 `mov rdx/rsi/edi; call [r*+rbx*8]`、收尾段地址，确认寄存器映射与 call 基址寄存器（r12 或 r15）。
2. 用 ROPgadget/未对齐反汇编确认隐藏 gadget：`pop rdi; ret` 位于 pop r15 的 `41` 之后一字节（示例 0x400623），`pop rsi; pop r15; ret` 位于 pop r14 的 `41` 之后（示例 0x400621）。也可直接扫描 `5f c3`、`5e 41 5f c3` 字节串。
3. 计算溢出偏移，构造单参泄露链：`pop rdi; ret` + `puts@got` + `puts@plt` + 返回地址（正文 24 字节布局为前 3 个 qword，另加返回地址共 32 字节），读取泄漏的 libc 地址。
4. 计算 libc 基址，求 `system` 与 `/bin/sh` 偏移；若需要三参函数（如 write(1, got, n) 或 read(0, bss, n)），用 csu pop6+中段模板布置 rbx/rbp/r12/r13/r14/r15（注意收尾 0x38 填充）。
5. 第二次溢出用 `pop rdi; ret` + `/bin/sh` + `system` 拿 shell；需要双参函数时按 `pop rsi; pop r15; ret` → 第二参 → 垃圾 → `pop rdi; ret` → 第一参 → 函数地址 的栈布局拼接。
6. 验证 shell / 输出；注意 x64 栈 16 字节对齐（必要时插一个裸 `ret`）。

## PoC

示例地址取自原文样例程序（0x400600 中段、0x40061A pop6、0x400616 收尾、0x400621 隐藏 pop rsi、0x400623 隐藏 pop rdi；目标需重算）：

```text
# 单参调用（24 字节栈空间）
0x400623                 # ret 到 pop rdi; ret
第一个入参                # pop rdi
目标函数地址              # ret 到目标函数

# 双参调用（48 字节栈空间，6 个 qword）
0x400621                 # ret 到 pop rsi; pop r15; ret
第二个入参                # pop rsi
anything                 # pop r15（占位）
0x400623                 # ret 到 pop rdi; ret
第一个入参                # pop rdi
函数地址                  # ret 到目标函数

# 三参 / 万能 gadget（64 字节栈空间）
0x40061A                 # ret 到 pop rbx
0                       # rbx = 0
1                       # rbp = 1（rbx+1==rbp 只循环一次）
目标函数的 GOT 地址       # r12 -> call [r12+rbx*8]
第三个入参                # r13 -> mov rdx, r13
第二个入参                # r14 -> mov rsi, r14
第一个入参                # r15 -> mov edi, r15d
0x400600                 # ret 到 mov rdx, r13; ... call [r12+rbx*8]
```

（原文为概念性栈布局说明，无完整 exp 脚本；实际利用需叠加 libc 泄漏与二次溢出，参见关联卡 PoC。）

## 变体与关联

- **同主题已验证卡**：[[binary-pwn-rop-ret2csu-write-got-leak-ret2libc]]（不同编译映射的 csu 两段式 + write(1, GOT, n) 泄 libc 模板，含收尾 0x38 填充细节）；[[binary-pwn-rop-alarm-got-syscall-ret2csu-orw]]（csu 调 syscall gadget ORW）；[[binary-pwn-rop-brop-blind-stop-gadget-plt-dump-libc]]（BROP 中用直方图扫 csu pop6，并指出 pop rdi;ret = brop_gadget+9 错位）。
- **其他架构 csu**：[[binary-pwn-rop-aarch64-ret2csu-register-mapping-ret2libc]]、[[binary-pwn-rop-aarch64-ret2csu-mprotect-shellcode]]、[[binary-pwn-rop-arm32-ret2csu-csu-init-loop-gadget]]、[[binary-pwn-rop-mips-ret2csu-libc-csu-init]]。
- **变体**：寄存器映射有两种主流（r12/r13/r14/r15 或 r15/r14/r13/r12 对应 call/rdx/rsi/rdi）；循环模式（rbp=rbx+1）连调多个 GOT 项；隐藏 gadget 可由任意 `41 5F C3`/`41 5E` 字节串错位得到；用 one_gadget 替代 system。
- **边界**：csu 被 strip 或 -fno 生成变体时需找等价序列；开启 full RELRO 只是 GOT 只读，用 GOT 项作“函数指针来源”仍可（不能改写）；CET/IBT 等防护可能限制未对齐 gadget 跳转。

## 检测与防御

- 编译/加固：`-fno-asynchronous-unwind-tables` 等不解决；用 `-static-pie`、strip 后去除 `__libc_csu_init` 符号、或改编译器/链接脚本减少 csu 序列（但 glibc 静态链接仍可能包含），配合 Full RELRO、CET/IBT、栈 canary。
- 检测面：ROP 链中出现 `pop rbx..pop r15` 六连 pop 到 `call [reg+rbx*8]` 的模式，或未对齐地址（如 pop r15 的 +1）作为返回地址；监控 `puts@got`/`write@got` 泄漏后二次溢出。
- 防御观念：只要链接 glibc、编译器生成 csu 序列且未开 CET，pop rdi/pop rsi 隐藏 gadget 几乎必然存在，必须从缓解措施（RELRO/PIE/canary/IBT）而非“难找 gadget”上防守。
