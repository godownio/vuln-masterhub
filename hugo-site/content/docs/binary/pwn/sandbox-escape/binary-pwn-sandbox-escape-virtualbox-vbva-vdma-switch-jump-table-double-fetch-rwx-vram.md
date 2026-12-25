---
id: binary-pwn-sandbox-escape-virtualbox-vbva-vdma-switch-jump-table-double-fetch-rwx-vram
title: VirtualBox VBVA/VDMA 共享 VRAM Double Fetch（CVE-2018-2844）：vboxVDMACmdExec 的 switch 被编译器优化成跳转表，非 volatile 的 enmType 二次读取，guest 多 vCPU 竞态改值致跳转表越界，相对偏移直接跳到客户机可控 RWX VRAM 的 shellcode
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-vbva-vdma-switch-jump-table-double-fetch-rwx-vram
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- double-fetch
- toctou
- race-condition
- jump-table
- shared-memory
- hgsmi
- vbva
- compiler-optimization
cve:
- CVE-2018-2844
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:32:28+08:00'
  notes: 已对照原文核对：VBVA/HGSMI 0xE0000000 16MB VRAM、0x3d0 端口、vboxVDMACmdExec switch 跳转表二次读取、RWX VRAM 落点、VirtualBox 5.2.6.r120293 测试环境、Linux 宿主限定均与原文一致；CVE-2018-2844 保留；未实际复现
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-vbva-vdma-switch-jump-table-double-fetch-rwx-vram/
draft: false
kb_aliases:
- CVE-2018-2844
- VirtualBox VBVA 逃逸
- vboxVDMACmdExec Double Fetch
- HGSMI 共享内存 TOCTOU
- 编译器优化 switch 跳转表二次读取
- 跳转表越界 相对偏移 RWX VRAM
- VGA_PORT_HGSMI_GUEST 0x3d0
---

## 一句话结论

VirtualBox 视频加速（VBVA）的 VDMA 命令缓冲区位于宿主机-客户机共享的 VRAM（HGSMI，BAR 物理地址 0xE0000000，16MB），宿主机 `vboxVDMACmdExec()` 用 `switch (pCmd->enmType)` 分发命令。`pCmd` 指向共享内存却未加 volatile，GCC 把 switch 优化成跳转表后从共享内存**二次读取** `enmType`（先 `cmp dword ptr [r12], 0Ah` 范围检查，再 `mov eax, [r12]` 取索引）。多 vCPU 的 guest 在两次读取之间改值即可越界查跳转表（`movsxd rax, [rbx+rax*4]; add rax, rbx; jmp rax`），让相对偏移直接落到被映射为 RWX 的 VRAM 中的 shellcode，实现 guest→host 逃逸（CVE-2018-2844，仅 Linux 宿主受影响）。

## 原理

- **攻击面**：VBVA 建立在 VirtualBox 宿主机-客户机共享内存接口 HGSMI 上，HGSMI 缓冲在 VRAM（guest `lspci -vvv` 可见 InnoTek/VirtualBox Graphics Adapter，Region 0 = 0xE0000000，16M，内核模块 vboxvideo）。guest 按 `HGSMIBUFFERHEADER header; uint8_t data[header.u32BufferSize]; HGSMIBUFFERTAIL tail;` 组织命令缓冲区，并把 VRAM 中的偏移写入 IO 端口 `VGA_PORT_HGSMI_GUEST (0x3d0)` 通知宿主。
- **分发函数**：`vboxVDMACmdExec(PVBOXVDMAHOST pVdma, const uint8_t *pvBuffer, uint32_t cbBuffer)` 中 `PVBOXVDMACMD pCmd = (PVBOXVDMACMD)pvBuffer; switch (pCmd->enmType)`，case 有 `VBOXVDMACMD_TYPE_CHROMIUM_CMD`、`DMA_PRESENT_BLT`、`DMA_BPB_TRANSFER`、`DMA_NOP`、`CHILD_STATUS_IRQ` 与 default。
- **编译器优化引入 TOCTOU**：`enmType` 未 volatile，GCC 为 switch 生成跳转表并重读共享内存：
  ```asm
  cmp     dword ptr [r12], 0Ah   ; 第一次读取：switch 11 cases，范围检查
  ja      VBOXVDMACMD_TYPE_DEFAULT
  mov     eax, [r12]             ; 第二次读取共享内存（可被 guest 改）
  lea     rbx, vboxVDMACmdExec_JMPS
  movsxd  rax, dword ptr [rbx+rax*4]
  add     rax, rbx
  jmp     rax
  ```
  两次读取之间共享内存可被多 vCPU 的 guest 改写 → Double Fetch / TOCTOU；Windows 与 OSX 版 VirtualBox 无此优化，故只影响 Linux 宿主（同类问题见 Xen XSA-155 / Xenpwn 报告）。
- **越界跳转**：RAX（索引）由 guest 控制；跳转表项形如 `dd offset X - 185538h`（32 位相对偏移），越界索引读到的 dword 被加到 rbx 上作为目标地址——相对寻址不需要绕过 ASLR。
- **落点选择**：作者先想找“能把受控值写进 VBoxDD.so 的功能”做伪跳转表，未找到；最终让越界索引在 VBoxDD.so 中读到的既存值（相对偏移）直接指向 VRAM 缓冲区。VRAM 映射为 RWX（`0x7fff88d21000-0x7fff89d21000 rwxp 1000000`，16MB）；用 NOP 填满 VRAM、shellcode 放最后内存页即可（原文崩点：RAX=0xdeadbeef 由 guest 控制）。
- **稳定性**：竞争窗口很小，但多 vCPU 的 guest 可以稳定利用；在 guest 中把 vboxvideo 加入 `/etc/modprobe.d/blacklist.conf` 可减少 VRAM 活动、保证 payload 完整。

## 触发条件

- Linux 宿主上的 VirtualBox（受影响版本；原文测试环境：Ubuntu Desktop 宿主 + Ubuntu Server 客户机，VirtualBox 5.2.6.r120293）。
- guest 能通过 VBVA/HGSMI 提交 VDMA 命令（可自定义 HGSMI 客户端与 VRAM 分配器）。
- guest 有多个 vCPU，可在两次读取之间竞态改写共享 VRAM 中的 `enmType`。
- 已定位 VBoxDD.so 中可作为“伪跳转表”的相对偏移数据（或可直接算出的越界索引）。

## 利用步骤

1. guest 内 `lspci -vvv` 确认 VirtualBox 显卡与 VRAM BAR（0xE0000000，16MB），了解 HGSMI header/data/tail 布局与 0x3d0 通知端口。
2. 反汇编 VBoxDD.so 的 `vboxVDMACmdExec`，确认 switch 被优化为跳转表且 `enmType` 二次读取（Double Fetch）。
3. 准备 payload：VRAM 填 NOP，末尾页放 shellcode；相对寻址无需泄露 ASLR 基址。
4. guest 内实现 HGSMI 客户端和自定义 VRAM 分配器；将 `vboxvideo` 加入 `/etc/modprobe.d/blacklist.conf` 减少 VRAM 活动。
5. 多 vCPU race：一个 vCPU 提交合法命令让宿主进入 `vboxVDMACmdExec`，另一 vCPU 在两次读取之间把 `enmType` 改为越界值，使 `[vboxVDMACmdExec_JMPS + idx*4]` 的相对偏移 + rbx 落到 VRAM 的 shellcode。
6. 命中后宿主 VBoxDD 跳到 shellcode 执行（原文 PoC 含进程延续与网络连接功能）。

## PoC

```c
// 共享 VRAM 中的 HGSMI 命令缓冲区（guest 可写）
HGSMIBUFFERHEADER header;
uint8_t data[header.u32BufferSize];   // PVBOXVDMACMD；pCmd->enmType 位于此处
HGSMIBUFFERTAIL tail;
// 通知宿主机：out 0x3d0, <VRAM 偏移>（VGA_PORT_HGSMI_GUEST）
```

```asm
; GCC 优化后的 Double Fetch（VBoxDD.so）
cmp     dword ptr [r12], 0Ah       ; 第一次读：范围检查
ja      VBOXVDMACMD_TYPE_DEFAULT
mov     eax, [r12]                 ; 第二次读：guest 可竞态改写
lea     rbx, vboxVDMACmdExec_JMPS
movsxd  rax, dword ptr [rbx+rax*4]
add     rax, rbx
jmp     rax
```

```text
崩点上下文（原文）：RAX=0xdeadbeef（guest 控制）、R12 指向命令缓冲、RIP=movsxd rax,[rbx+rax*4]
VRAM 映射：0x7fff88d21000-0x7fff89d21000 rwxp 1000000（16MB，NOP + 末尾页 shellcode）
VBoxDD.so：0x7fff8aa6d000 r-xp 392000（跳转表 vboxVDMACmdExec_JMPS 在其 .rodata）
```

## 变体与关联

- 变体：任何共享内存中被用于 switch/索引的字段未 volatile、未先拷到本地，在 -O2 下都可能产生同类 Double Fetch（Xen XSA-155、Xenpwn 报告亦有同类问题）。
- 变体：若目标模块有可写入受控数据的通道，可把越界读变成完整伪跳转表；本例退而用既存相对偏移直接跳 VRAM。
- 关联：[[binary-pwn-sandbox-mailbox-toctou-jump-table-parent-rop]]（共享 mailbox 命令二次读取导致跳转表越界的另一实例）；[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow]]（同系列 VirtualBox 逃逸，整数溢出路线）。
- 边界：Windows/OSX 宿主无该编译器优化；单 vCPU/调度不可控时 race 不稳定；VRAM 不可执行或无法布置 payload 时需另找落点。

## 检测与防御

- 修复：Oracle 2018 年 4 月 CPU 已修复 CVE-2018-2844。
- 编码：共享内存中的字段先复制到本地变量（或加锁/原子快照）再做判断与索引；对可能被并发修改的共享指针加 volatile/内存屏障；switch 只使用本地副本。
- 检测：guest 高频写 0x3d0 端口/VRAM 命令头；宿主 VBoxDD 跳转表越界崩溃（RIP 落在 `movsxd rax,[rbx+rax*4]; add rax,rbx; jmp rax`）；多 vCPU 并发改 VRAM。
