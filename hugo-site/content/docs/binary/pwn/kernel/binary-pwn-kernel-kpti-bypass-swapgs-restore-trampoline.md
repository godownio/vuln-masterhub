---
id: binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline
title: KPTI 绕过：ROP 链尾跳 swapgs_restore_regs_and_return_to_usermode+22 trampoline 切页表返回用户态
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kpti-bypass-swapgs-restore-trampoline
tags:
- kernel
- pwn
- kpti
- kernel-rop
- mitigation-bypass
- commit-creds
- privilege-escalation
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V903
  verified_at: '2026-11-17T12:18:16+08:00'
  notes: '已对照原文核对：swapgs_restore_regs_and_return_to_usermode 起始 0xffffffff81200f10、+22 处 mov rdi, rsp、push [rdi+0x30..0x10] 复制 SS/RSP/RFLAGS/CS/RIP、pop rax/pop rdi/call native_swapgs、mov rdi,cr3;or rdi,0x1000;mov cr3,rdi、iretq 均与原文反汇编一致；payload 为 trampoline+2 占位+iret 帧，与原文一致；成功输出 Returned to userland/UID: 0 一致；signal handler 存疑变体保留正确；PoC 未在本机复跑'
url: /docs/binary/pwn/kernel/binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline/
draft: false
kb_aliases:
- 绕过 KPTI
- KPTI bypass
- KPTI trampoline
- swapgs_restore_regs_and_return_to_usermode
- 页表隔离绕过
- 内核 ROP 返回用户态
---

## 一句话结论

KPTI 开启后，内核 ROP 链尾直接用 `swapgs; iretq` 返回用户态会因仍处于内核页表、用户代码页不可执行而让进程收到 SIGSEGV；把链尾改为跳到内核自身的返回路径 `swapgs_restore_regs_and_return_to_usermode`（常取符号 +22，即跳过开头 POP_REGS 的 `mov rdi, rsp` 处），由它切回用户页表（`mov cr3, rdi|0x1000`）、`swapgs`、`iretq`，再按 `user_rip/user_cs/user_rflags/user_sp/user_ss` 布置 iret 帧，即可在 KPTI 下稳定返回用户态拿到 root。

## 原理

- **KPTI（Kernel Page-Table Isolation）**：每个进程有自己的页表（CR3 指定）。无 KPTI 时内核页表长期保留完整映射；开启 KPTI 后，用户态页表只保留极少量内核入口/出口映射，避免内核页表数据暴露给 Meltdown 类攻击。
- **裸 iretq 为什么崩溃**：ROP 链在内核页表下执行，末尾 `swapgs; iretq` 只恢复了特权级与用户寄存器，没有把 CR3 切回用户页表。进程虽然回到了 user mode，但活跃页表仍是内核页表，其中用户代码页不可执行，于是用户态收到 `Segmentation fault`；原文现象为漏洞利用输出到 `Prepared payload` 后直接 `Segmentation fault`。
- **KPTI trampoline 的可行性依据**：任何一个 syscall 从中断/系统调用正常返回用户态，内核里必然存在一段代码负责把页表切回用户态并完成 `swapgs` + `iretq`。这段代码就是 `swapgs_restore_regs_and_return_to_usermode`，地址可由 `/proc/kallsyms` 或泄露获得；ROP 链跳到它即可复用内核自己的正确返回路径。
- **入口偏移**：函数开头先用一长串 `pop` 恢复通用寄存器（POP_REGS），会增加 ROP 负载。样例函数起始为 `0xffffffff81200f10`，在 `+22`（`0xffffffff81200f26`）处是 `mov rdi, rsp`，正好是 POP_REGS 之后：
  - `mov rdi, rsp`：rdi 指向链上后续数据（iret 帧）；
  - `mov rsp, qword ptr gs:...`：切到 CPU 的 trampoline 栈；
  - `push [rdi+0x30]`、`[rdi+0x28]`、`[rdi+0x20]`、`[rdi+0x18]`、`[rdi+0x10]`：把 SS/RSP/RFLAGS/CS/RIP 复制到 trampoline 栈；
  - `pop rax; pop rdi; call native_swapgs`：恢复 rax/rdi 并执行 `swapgs`；
  - `mov rdi, cr3; or rdi, 0x1000; mov cr3, rdi`：翻转 CR3 第 12 位，切回用户页表；
  - `iretq`：回到用户态。
- **payload 布局为什么是两个 0 加 iret 帧**：入口 rdi 指向链上的占位 qword，随后 `[rdi+0x10]` 起才是被复制的 iret 帧（RIP/CS/RFLAGS/RSP/SS），所以 `kpti_trampoline` 之后放两个占位 qword（分别对应被弹出/忽略的槽位），再接 `user_rip/user_cs/user_rflags/user_sp/user_ss`。
- **偏移依内核版本而变**：`+22` 只是本样例（某 4.x/5.x 内核）POP_REGS 长度对应的值；不同内核 POP_REGS 的寄存器数量/指令长度不同，必须对目标 `vmlinux` 反汇编确认 `mov rdi, rsp` 或可直接使用的 `swapgs` 子序列位置（例如有的链直接跳到函数内 `swapgs; iretq` 段）。
- **为什么能成功**：链路仍是纯内核 gadget/函数（SMEP 不受影响），最后交给内核官方返回路径完成页表切换，因此用户态函数在正确的页表下执行。

## 触发条件

- 目标内核开启 KPTI（Meltdown 缓解；`/sys/devices/system/cpu/vulnerabilities/meltdown`、启动参数 `pti=on` 或崩溃现象可判断）。
- 已获得内核态控制流劫持（典型为内核栈溢出 + canary 绕过），并能在链上执行 `commit_creds(prepare_kernel_cred(0))` 或 `commit_creds(init_cred)`。
- 已知内核基址/符号偏移（KASLR 关闭或已泄露），能算出 `swapgs_restore_regs_and_return_to_usermode` 及入口偏移。
- 栈上可布置 `user_rip/user_cs/user_rflags/user_sp/user_ss`（用户态先用汇编保存 cs/ss/rflags/rsp）。

## 利用步骤

1. 确认 KPTI 开启；先在链尾用裸 `swapgs; iretq` 复现，若用户态 `Segmentation fault` 且内核无 oops，即为 KPTI 症状。
2. 从 `/proc/kallsyms`（kptr_restrict 关闭时）或信息泄露中取 `swapgs_restore_regs_and_return_to_usermode` 地址。
3. 反汇编该函数：定位 POP_REGS 之后的 `mov rdi, rsp` 指令地址（样例为符号 +22），作为 trampoline 入口；同时确认其后 `swapgs`、`mov cr3` 与 `iretq` 序列。
4. 用户态保存返回帧并准备 `get_root_shell`。
5. 构造 payload：`... [commit_creds][kpti_trampoline][0][0][user_rip][user_cs][user_rflags][user_sp][user_ss]`，通过溢出入口触发。
6. 若成功，进程返回用户态并执行 `get_root_shell`，验证 `id` 为 `uid=0 gid=0`。

## PoC

```c
// 链尾片段（示例内核；偏移按目标内核重新计算）
payload[offset++] = commit_creds;
payload[offset++] = kpti_trampoline;  // swapgs_restore_regs_and_return_to_usermode + 22
payload[offset++] = 0;                // 占位
payload[offset++] = 0;                // 占位
payload[offset++] = user_rip;         // get_root_shell
payload[offset++] = user_cs;
payload[offset++] = user_rflags;
payload[offset++] = user_sp;
payload[offset++] = user_ss;
```

原文在 QEMU 环境执行后输出 `Returned to userland`、`UID: 0, got root priv`，`id` 为 `uid=0 gid=0`；PoC 未在本机复跑，占位/偏移仅示意。

## 变体与关联

- **直接 gadget 组合**：不用整个 trampoline，也可在链上自行拼出「切 CR3（`mov rdi, cr3; or rdi, 0x1000; mov cr3, rdi` 或等价 gadget）+ `swapgs` + `iretq`」，效果相同，但受可用 gadget 限制。
- **入口偏移差异**：不同内核中该符号的入口形态不同；已有案例从符号 `+9` 直接落到 `swapgs` 段，本卡样例用 `+22` 落到 `mov rdi, rsp` 走完整 trampoline；必须按目标 `vmlinux` 确认。
- **signal handler 思路（存疑）**：原文提到可注册 `signal(SIGSEGV, get_root_shell)` 兜住返回用户态时的崩溃；但作者同时质疑 handler 代码本身仍位于不可执行页面上，原文未演示成功，不应作为可靠方案。
- **与 SMEP 的关系**：KPTI 与 SMEP 常同时开启；链主体照常使用内核 gadget 调 `commit_creds`（见 [[binary-pwn-kernel-smep-bypass-kernel-rop-commit-creds]]），仅链尾替换为本卡的 trampoline。
- **相关卡**：[[binary-pwn-kernel-core-stack-overflow-rop]]、[[binary-pwn-kernel-ioctl-maxbuffer-stack-read-leak-rop-commit-creds]]、[[binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration]] 均以各自漏洞链演示了同类返回路径。
- 边界：trampoline 符号不可得、入口偏移算错、iret 帧布局错位、页表切换失败时仍会崩溃。

## 检测与防御

- 检测：内核栈回溯出现 `swapgs_restore_regs_and_return_to_usermode` 附近地址作为 ROP 目标；进程从内核态直接转入 SIGSEGV；异常 CR3 切换序列。
- 防御：保持 KPTI 开启（`pti=on`），不暴露内核符号地址（kptr_restrict、限制 dmesg/kallsyms），及时修复栈溢出与信息泄露漏洞，配合 SMEP/SMAP/KASLR。
