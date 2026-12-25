---
id: binary-pwn-rop-vsyscall-fixed-entry-gadget-pie-bypass
title: PIE 下借固定地址 vsyscall 入口当 gadget：0xffffffffff600000/400/800 仅入口可执行，vDSO 可中途进入但地址随机
type: scenario
domain: binary
path: binary/pwn/rop
technique: vsyscall-fixed-entry-gadget-pie-bypass
tags:
- pwn
- pie
- aslr
- vsyscall
- vdso
- gadget
- syscall
- x86-64
- linux
- bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1238
  verified_at: '2026-12-14T09:12:23+08:00'
  notes: 已对照原文与图 06/07/08 核对：vsyscall 固定映射 0xffffffffff600000-601000，三入口 0x...600000/400/800 分别为 gettimeofday/time/getcpu（96/201/309）且均 syscall;ret，跳入 0x...600007 触发 SIGSEGV 证明仅入口可执行，vDSO 可中途进入但地址随机（32 位可爆破）；PoC 片段与原文一致。原文未给版本/CVE，未设 affected_versions。未实际复现。
url: /docs/binary/pwn/rop/binary-pwn-rop-vsyscall-fixed-entry-gadget-pie-bypass/
draft: false
kb_aliases:
- vsyscall gadget
- 固定地址 vsyscall
- 18446744073699065856
- PIE 绕过用 vsyscall
- vdso 地址随机爆破
- syscall;ret 固定 gadget
---

# 一句话结论

x86-64 Linux 的 vsyscall 页固定映射在 `0xffffffffff600000`（不受 PIE/ASLR 影响），其中 gettimeofday/time/getcpu 三个函数入口（`0xffffffffff600000`、`0xffffffffff600400`、`0xffffffffff600800`）各以 `syscall; ret` 结尾，可作为程序开启 PIE 后缺失的固定地址 gadget；但内核模拟执行要求必须从三个函数入口开始，跳到函数中间（如 `0xffffffffff600007` 的 `syscall` 指令）会 SIGSEGV。vDSO 里的指令可以从中途进入但地址随机化（32 位下爆破字节数少），二者是无固定地址 gadget 时的取舍。

# 原理

- **vsyscall 是什么**：内核把少数最常用的系统调用从内核映射到用户态固定地址的加速机制（早期机制）。`cat /proc/self/maps | grep vsyscall` 多次运行都显示 `ffffffffff600000-ffffffffff601000 r-xp ... [vsyscall]`，地址恒定。
- **页内结构**：把 vsyscall 页从内存 dump 后反汇编可见三段函数，每段 0x400 对齐：
  - `dec eax; mov eax, 60h; syscall; ret`（96 = `__NR_gettimeofday`）
  - `dec eax; mov eax, 0C9h; syscall; ret`（201 = `__NR_time`）
  - `dec eax; mov eax, 135h; syscall; ret`（309 = `__NR_getcpu`）
  三段都以 `syscall; ret` 收尾，且 `mov eax, imm` 把系统调用号写死。
- **为什么地址固定**：该页由内核在进程地址空间高端固定位置映射，与 PIE/ASLR 无关。PIE 只随机化程序自身的代码段/数据段，因此程序内没有已知地址 gadget 时，vsyscall 提供了一组固定的可执行指令。
- **入口限制（为什么不能直接跳到 syscall 指令）**：现代内核以 emulate 模式处理 vsyscall 访问，会校验执行流必须从函数入口开始；直接跳转到 `0xffffffffff600007`（`syscall` 指令本身）实测触发 `SIGSEGV`（fault address 0x0）。可用地址只有三个入口。
- **vDSO 对比**：vDSO 页包含更丰富的代码（含 `syscall; ret` 等），可以从任意指令中途进入、没有入口检查；但其基址随机化——64 位下爆破位数多不可行，32 位下需爆破的字节数少，可多次尝试命中。因此 64 位 PIE 场景优先用 vsyscall 入口，vsyscall 被禁用时再考虑泄露/爆破 vDSO。

# 触发条件

- x86-64 Linux 环境，vsyscall 页存在且可执行（现代内核默认 `vsyscall=emulate`，仍映射该页）。
- 程序开启 PIE/ASLR，缺少固定地址的 `syscall; ret` 或普通 `ret` gadget。
- 攻击者能控制返回地址或函数指针，且可写入 `0xffffffffff600000` 这类高位 64 位地址（栈溢出、任意写等）。

# 利用步骤

1. 确认目标 vsyscall 映射：本地同内核环境执行 `cat /proc/self/maps | grep vsyscall`，确认 `ffffffffff600000-ffffffffff601000 r-xp` 存在。
2. 在控制流劫持点写入 `0xffffffffff600000`（gettimeofday 入口），或 `0xffffffffff600400`、`0xffffffffff600800`；执行时依次走 `dec eax; mov eax,<sysno>; syscall; ret`，`ret` 之后继续链上后续地址。
3. 注意入口函数会先执行一次对应系统调用（gettimeofday/time/getcpu），寄存器参数会影响副作用；把它当作"带一次固定系统调用的 `syscall; ret`"使用。
4. 若目标内核禁用了 vsyscall（`vsyscall=none`），改从 vDSO 找 `syscall; ret`：64 位需先泄露 vDSO 基址，32 位可爆破基址。

# PoC

原文在 PIE 程序中用 vsyscall 入口充当固定 gadget，核心片段：

```python
vsyscall_gettimeofday = 0xffffffffff600000
io.send(b'a' * 0x38 + p64(vsyscall_gettimeofday) * 3)
```

入口校验失败的验证：gdb 中跳转到 `0xffffffffff600007`（`syscall` 指令）时触发 `Program received signal SIGSEGV (fault address 0x0)`。

原文只给出涉及 vsyscall 的步骤、未展开完整利用链，上述片段不能单独构成完整利用。

# 变体与关联

- 32 位老内核的 vDSO 固定映射在 `0xffffe000` 附近，含 `int 0x80; ...; ret`，可直接当固定地址系统调用 gadget，思路与 64 位 vsyscall 相同（但属于 vDSO，可从任意指令进入）。
- 64 位 vDSO 地址随机，需先泄露；vsyscall 只有三个固定系统调用，功能有限，不能像 vDSO 那样任意指令进入。
- 与 ret2syscall/ROP 链构造相关：固定地址 `syscall; ret` 可省去 libc 泄露步骤；但系统调用号被 `mov eax, imm` 写死，不能直接执行 execve，只能作为链中的跳板/ret 或触发固定调用。

# 检测与防御

- 内核启动参数设置 `vsyscall=none` 可关闭该页映射（`/proc/self/maps` 中不再出现 `[vsyscall]`），直接消除这组固定地址 gadget；`vsyscall=xonly`/`emulate` 仍保留入口。
- 保持 PIE + ASLR 完整开启，减少程序内固定地址 gadget 面；用 seccomp 限制可执行的系统调用。
- 运行期监控：正常程序极少直接跳入 vsyscall 页，执行流进入 `0xffffffffff600000` 区域可作为攻击迹象。
