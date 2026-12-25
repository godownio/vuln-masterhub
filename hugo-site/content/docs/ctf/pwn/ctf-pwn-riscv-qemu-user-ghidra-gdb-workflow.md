---
id: ctf-pwn-riscv-qemu-user-ghidra-gdb-workflow
title: RISC-V Pwn 分析与调试环境：Ghidra 反编译 + qemu-riscv64 用户态 -L/-g + gdb-multiarch/gef，兼 jal/ra 调用约定
type: scenario
domain: ctf
path: ctf/pwn
technique: riscv-pwn-ghidra-qemu-gdb-workflow
tags:
- ctf
- pwn
- riscv
- qemu-user
- ghidra
- gdb
- calling-convention
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V953
  verified_at: '2026-11-18T05:24:38+08:00'
  notes: 已对照原文核对：Ghidra 9.2 反编译 RISC-V（IDA 7.5 不支持）、qemu-riscv64 4.2.1 -L/-g、gdb-multiarch 9.2+gef target remote（img/01/02 版本截图一致）；寄存器 ABI 表（img/03）、jal ra 存 pc+4、非叶子函数 sd/ld ra（main/add1/add2 反汇编 img/04-07）均与原文一致；现有异构架构 qemu-gdb-multiarch 卡未覆盖 RISC-V，新卡成立。未验证点：未本机复跑；无受影响版本。
url: /docs/ctf/pwn/ctf-pwn-riscv-qemu-user-ghidra-gdb-workflow/
draft: false
kb_aliases:
- RISC-V 调试环境
- qemu-riscv64 -g
- gdb-multiarch gef riscv
- RISC-V 寄存器约定
- jal ra offset
---

## 一句话结论

RISC-V Pwn 题可用 Ghidra 9.2 完成静态反编译（IDA 7.5 尚不支持 RISC-V），用 `qemu-riscv64 -L ./lib -g <port> ./binary` 做用户态动态模拟，并用支持 RISC-V 的高版本 `gdb-multiarch` + gef `target remote` 调试；理解 `a0-a7` 传参、`jal ra, offset` 把 pc+4 存入 `ra`、非叶子函数把 `ra` 保存到栈上的约定，是识别栈溢出与定位返回地址偏移的前提。

## 原理

- **工具链现状**：Ghidra 9.2 对 RISC-V 反编译效果足够；qemu 已集成 riscv 架构，用户态模式配合 `-L` 指定库路径即可跑动态链接的 RISC-V 程序；`gdb-multiarch` 9.x + gef 支持 riscv 目标，可下断点、看寄存器/内存。
- **寄存器约定**：x0=zero，x1=ra（返回地址），x2=sp（栈指针），x3=gp，x4=tp，x5-x7=t0-t2（临时），x8-x9=s0-s1（callee 保存），x10-x17=a0-a7（参数/返回值），x18-x27=s2-s11（callee 保存），x28-x31=t3-t6（临时）。函数调用优先用寄存器传参，不够时用栈。
- **调用与返回**：`jal ra, offset` 将下一条指令地址（pc+4）放入 `ra` 并跳转；叶子函数不调用子函数，不需要保存 `ra`；非叶子函数开场把 `ra` 存到栈上（如 `sd ra, 0x18(sp)` / `c.sdsp ra,0x18(sp)`），结尾恢复后 `ret`（即 `jalr x0, 0(ra)`）。因此栈溢出可覆盖保存的 `ra` 劫持返回地址，偏移以反汇编中的 `sd ra` 位置为准。
- **识别叶子/非叶子函数**：反汇编中无子调用且不写 `ra` 到栈的函数是叶子函数；反之会在栈帧中出现 `ra` 槽位，溢出时计算到该槽位的距离。
- **qemu-user 特性**：模拟器下堆地址不随机化、地址布局相对固定，可利用固定地址做 ret2shellcode 或写死地址；但与真机/远程镜像的 libc 基址可能不同，需分别确认。

## 触发条件

- 拿到 RISC-V（riscv64/riscv32）ELF 题，IDA 版本不支持该架构或反编译效果差。
- 程序为动态链接且有配套 `lib/`（用 `-L` 指定）；静态链接可省略 `-L`。
- 需要动态确认栈帧布局、`ra` 偏移、堆地址与 libc 行为。

## 利用步骤

1. 用 Ghidra 9.2 导入 ELF，确认架构（如 `em_riscv64-little`）、函数边界与 `main_handler`/关键处理函数。
2. 启动用户态模拟并开调试端口：`qemu-riscv64 -L ./lib -g 1234 ./binary`。
3. 另开终端：`gdb-multiarch ./binary`，加载 gef，`target remote :1234`，即可下断点、`info registers`、`x/` 查看内存、栈与寄存器。
4. 在非叶子函数入口/`ret` 前断点，确认 `ra` 在栈上的槽位与缓冲区起点距离，计算溢出偏移。
5. 结合 `cat /proc/self/maps`（如在题目环境可用）或固定地址特性判断堆/libc 是否随机化，决定泄露或写死地址的利用方式。
6. 生成 shellcode：pwntools 当时不支持 RISC-V shellcode，可直接使用 shell-storm 的 `execve("/bin/sh")` 片段并按其字节核对寄存器设置。

## PoC

```bash
# 版本参考：qemu-riscv64 4.2.1、gdb-multiarch 9.2
qemu-riscv64 -L ./lib -g 1234 ./harmoshell

gdb-multiarch ./harmoshell
# (gdb) source gef.py
# (gdb) target remote :1234
# (gdb) b *0x...        # 非叶子函数入口/ret 前
# (gdb) info registers  # 查看 ra/sp/a0-a7
# (gdb) x/16gx $sp
```

```text
jal ra, offset   # ra = pc + 4，跳转执行
sd  ra, 0x18(sp) # 非叶子函数保存返回地址
ld  ra, 0x18(sp) # 函数返回前恢复
ret              # jalr x0, 0(ra)
```

## 变体与关联

- 变体：无 libc 文件的静态题可直接 `qemu-riscv64 -g`；真机/远程需按其实际地址布局调整。
- 关联：使用该环境完成的栈溢出 ret2shellcode 题见 [[ctf-pwn-riscv-qemu-user-echo-stack-overflow-ret2heap-shellcode]]，堆溢出 tcache/free_hook 题见 [[ctf-pwn-riscv-qemu-user-echo-heap-overflow-tcache-freehook-shellcode]]。
- 关联：其他架构的 qemu 调试与 shellcode 经验可对比参考，如 MIPS32 的 I/D cache 同步问题在 RISC-V 上不存在，不能照搬。
- 边界：qemu-user 与真实硬件/完整系统模拟在地址随机化、系统调用与信号行为上有差异，最终需按目标环境验证。

## 检测与防御

- 检测（CTF/审计）：对 RISC-V 二进制同样按 `read/memcpy` 长度与缓冲区大小、`ra` 保存槽位、用户可控偏移累加等模式审计。
- 加固（出题/真实固件）：开启 NX/ASLR/PIE，限制用户输入长度并校验偏移；不要把“qemu-user 地址固定”当作最终验收依据。
