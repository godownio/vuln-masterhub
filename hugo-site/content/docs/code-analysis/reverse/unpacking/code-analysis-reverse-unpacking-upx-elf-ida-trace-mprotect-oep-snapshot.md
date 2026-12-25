---
id: code-analysis-reverse-unpacking-upx-elf-ida-trace-mprotect-oep-snapshot
title: UPX 压缩的 32 位 ELF 手动脱壳：IDA 函数跟踪定位 mprotect 系统调用作锚点，单步过 popa 到 OEP 后内存快照 dump
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: upx-elf-ida-function-trace-mprotect-oep-snapshot
tags:
- reverse
- unpacking
- upx
- elf
- ida
- oep
- mprotect
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1061
  verified_at: '2026-12-11T04:28:29+08:00'
  notes: 已对照原文与全部14张图核对：入口0x08089298断点、Function tracing、sys_mprotect@0x08089556(eax=0x7D,edx=5)、rep movsd解压循环、jmp dword ptr[edi]步入、sys_munmap/popa/ret、OEP=0x08048736与e_entry一致、Take memory snapshot与P重建函数均与图一致；未本地复跑。dedup首选改标志位UPX ELF64 IDC段dump卡为不同触发条件与OEP定位/dump手段，--force理由成立；dup-scan未涉及本卡
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-upx-elf-ida-trace-mprotect-oep-snapshot/
draft: false
kb_aliases:
- ELF UPX 手动脱壳
- IDA 函数跟踪脱壳
- mprotect 断点找 OEP
- popa 定位 OEP
- Take memory snapshot 脱壳
---

## 一句话结论

UPX 压缩的 ELF 入口先跑解压 stub，解压到 mmap 出的内存后必然调用 mprotect 改页权限再跳入执行；用 IDA 远程调试的 Function tracing 跑一遍记录入口执行过的系统调用，从跟踪窗口找到 `int 80h; sys_mprotect` 下断点，单步跟随 mmap 区解压循环末尾的 jmp 与 stub 收尾的 `sys_munmap; popa; ret`，ret 落地处即 OEP；再用 Take memory snapshot（或 IDC）保存已解压镜像，在 OEP 处 P 重建函数即可反编译分析。

## 原理

- UPX ELF 的 stub：程序入口先 `sys_mmap` 申请内存，把压缩数据解压/拷贝到该区域，然后 `sys_mprotect` 把区域改成可执行，最后 `jmp` 进入解压后的代码。解压过程不能用 F8 盲目跳过——中间穿插多次系统调用与跳转。
- 函数跟踪（Debugger → Tracing → Function tracing）：挂上后 F9 一次跑完，IDA 会在 Tracing window 里记录执行过的 call/系统调用序列（本例可见 `sys_open`、`sys_mmap`、`sys_mprotect` 等）。UPX 解压到可执行内存前必然改页权限，因此跟踪序列里出现 `int 80h; sys_mprotect` 就是一个稳定的“解压即将完成”锚点，比逐条 F8/F7 找 OEP 省时且不易跑飞。
- 在该 `int 80h` 处下断点重跑：命中时寄存器已按系统调用约定布好（如 `eax=0x7D` 即 mprotect 调用号、`edx=5` 为 PROT 参数），F8 过掉系统调用后执行 `jmp edx` 跳进刚被赋予执行权限的 mmap 区，那里是 `rep movsd` 一类的拷贝/解压循环；循环尾部 `jmp dword ptr [edi]` 进入解压完成的代码。
- 继续单步可见 stub 收尾的 `int 80h; sys_munmap; popa; ret`：`popa` 恢复入口处压栈保存的寄存器现场，`ret` 落到原程序的 OEP。本例 OEP=0x08048736，呈现典型 glibc `_start` 特征（`xor ebp,ebp; pop esi; mov ecx,esp; and esp,0FFFFFFF0h; push ...; call __libc_start_main; hlt`），且与 ELF 头 e_entry 字段（0x08048018 处的 dd offset）一致，可交叉验证。
- 停在 OEP 时进程内存中已是完整原始镜像。`Take memory snapshot` 把内存写盘（等价于手工 dump）；停止调试后在 OEP 处按 P 将字节重定义为函数，F5 反编译即可分析原逻辑。

## 触发条件

- 目标为 UPX（或改版 UPX）压缩的 Linux ELF，需要动态脱壳：标准 `upx -d` 不可用、需观察壳行为或教学/CTF 练习场景；本例为 32 位 ELF。
- 具备 IDA Pro 与 linux_server（64 位用 linux_server64）远程调试，或可本机调试并 dump 进程内存。
- 允许执行样本，能获取进程内存快照。

## 利用步骤

1. IDA 加载 ELF，确认入口落在解压 stub（本例 0x08089298），在入口处下断点并启动 Remote Linux debugger。
2. `Debugger → Tracing → Function tracing`，F9 运行到结束；打开 Tracing window 查看记录的函数/系统调用序列。
3. 在序列中定位 `int 80h ; LINUX - sys_mprotect`（本例 0x08089556，前有 `push 5; pop edx`、`push 7Dh; pop eax` 布置 mprotect 参数），在该地址下断点并重启调试。
4. 命中断点后 F8 过系统调用，跟随 `jmp edx` 进入 mmap 区的解压代码（`rep movsd` 拷贝循环）；在循环尾部 `jmp dword ptr [edi]` 处 F7 步入。
5. 单步经过 stub 收尾的 `int 80h ; sys_munmap; popa; ret`，ret 后停下的地址即 OEP（本例 0x08048736）；用 ELF 头 e_entry 字段交叉验证。
6. `Debugger → Take memory snapshot` 保存内存镜像（也可用 IDC 脚本按 program header dump 段）。
7. 停止调试、重新加载 dump 镜像，在 OEP 处按 P 创建函数，F5 反编译定位校验逻辑/字符串等。

## PoC

无 PoC（原文为操作流程，未附脚本）。关键路径可复现为：

```text
# 32 位 UPX ELF，IDA 远程调试
# 1) 入口断点 -> Debugger/Tracing/Function tracing -> F9
# 2) Tracing window 找到: int 80h ; LINUX - sys_mprotect @ stub 内
# 3) 该处下断重跑 -> F8 过 mprotect -> jmp edx 进入 mmap 区
# 4) rep movsd 解压循环 -> 尾部 jmp dword ptr [edi] F7 步入
# 5) stub 收尾 sys_munmap; popa; ret -> OEP（glibc _start 特征）
# 6) Debugger/Take memory snapshot -> 停止调试 -> OEP 处 P 重建函数
```

## 变体与关联

- 通用流程与 PE 路线：[[code-analysis-reverse-unpacking-upx-manual]]（概念概述）、[[code-analysis-reverse-unpacking-upx-manual-esp-breakpoint-scylla]]（x64dbg 栈硬件断点 + Scylla 修复 IAT，PE 场景）；本卡是 ELF + IDA 远程调试 + mprotect 锚点的路线。
- 改版 UPX（`upx -d` 失败）ELF：[[code-analysis-reverse-unpacking-modified-upx-elf-idc-segment-dump]]（到 OEP 后按 program header 用 IDC dump 段并清零节头）、[[code-analysis-reverse-unpacking-modified-upx-pinfo-elf-header-repair]]、[[code-analysis-reverse-unpacking-modified-upx-unicorn-stub-emulation]]。
- 不用跟踪窗口的快速逼近 OEP：[[code-analysis-reverse-unpacking-opcode-search-popad-jmp-call-oep]]（搜 POPAD/JMP 机器码）；与本卡互补——先断 mprotect 缩小范围，再搜 popa/jmp 收尾。
- 其它壳同样可把“改内存权限”系统调用/API（mprotect、VirtualProtect、VirtualAlloc）当断点锚点，见 [[code-analysis-reverse-unpacking-dll-aplib-virtualalloc-protect-dump]]、[[code-analysis-reverse-unpacking-virtualalloc-size-hwbp-pe-dump]]。

## 检测与防御

- 检测：ELF 段名 `UPX0/UPX1`、`UPX!` 特征、入口点落在 stub 段；运行中出现 `sys_mmap` 后紧跟 `sys_mprotect` 创建并改 RWX 区、动态符号/导入异常少。
- 防御：加壳只提高逆向成本，不是安全边界；核心逻辑应服务端化，或辅以完整性校验与反调试（检测 ptrace/调试器、校验自身代码段）。
