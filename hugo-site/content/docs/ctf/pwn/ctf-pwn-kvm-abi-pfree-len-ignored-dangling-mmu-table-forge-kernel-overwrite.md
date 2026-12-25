---
id: ctf-pwn-kvm-abi-pfree-len-ignored-dangling-mmu-table-forge-kernel-overwrite
title: 三级 pwn 的内核阶段：内核 munmap 逐页 pfree(paddr,0x1000) 但模拟器 pfree(void*) 忽略 len → 跨页 munmap 后用户残留页别名新 mmap 的 MMU 表项 → 伪造 MMU 表把 0x217000 映射到物理 0（内核代码）→ read 覆写内核 → vmmcall 超级调用读 flag 文件
type: scenario
domain: ctf
path: ctf/pwn
technique: kvm-pfree-len-abi-inconsistency-mmu-table-forge-kernel-overwrite
tags:
- ctf
- pwn
- kvm
- hypervisor
- mmu
- palloc
- pfree
- abi-inconsistency
- uaf
- kernel-overwrite
- vmmcall
- hypercall
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:03:13+08:00'
  notes: 已对照原文内核阶段核对：内核逐页 pfree(paddr,0x1000) 与模拟器 pfree(void*) 忽略 len 的 ABI 不一致、悬垂页别名 MMU 表项、vmmcall 读文件 shellcode 均与原文一致；MMU 表伪造字节原文未给出，未复现
url: /docs/ctf/pwn/ctf-pwn-kvm-abi-pfree-len-ignored-dangling-mmu-table-forge-kernel-overwrite/
draft: false
kb_aliases:
- pfree 忽略 len
- 内核与模拟器 ABI 不一致
- munmap 一页释放两页
- 残留用户页别名 MMU 表项
- 伪造 MMU 表映射物理 0
- vmmcall 超级调用
- 内核 pwn 阶段
---

## 一句话结论

自写迷你内核对模拟器超调用 `palloc/pfree` 的用法与模拟器的原型不一致：内核 `munmap` 按页循环调用 `pfree(paddr + (i<<12), 0x1000)`，可模拟器的 `pfree(void*)` **根本不看 len**、把整段分配释放；于是对 0x2000 长的 mmap 只 `munmap(addr, 0x1000)` 时，内核只取消第一页映射，模拟器却释放了两页——残留的第二页用户映射在随后 `mmap(0x217000, 0x1000)` 时，指向了这次 mmap 新 palloc 出来的 MMU 表项。用户由此可以**伪造 MMU 表**，把 0x217000 映射到物理地址 0（内核代码），再用 `read(0, 0x217000+off, len)` 覆写内核，最后用 `vmmcall` 超级调用（eax=0x30 读文件 / eax=0x11 写）读出 flag 文件。

## 原理

- **迷你内核（kernel.bin）三部分**：① 简单 execve：解析并加载用户二进制；② 实现 MMU 表，把虚拟内存映射到物理内存；③ 实现系统调用 read、write、mmap、munmap、mprotect、brk、exit 和 get_flag。
- **防直写内核**：如果某虚拟地址可被用户空间访问，自实现的 MMU 表就会标记一个比特位，所以不能通过用户空间 shellcode 直接覆盖内核代码。
- **ABI 不一致（漏洞根因）**：模拟器里有一个自实现的内存分配器 palloc / pfree，内核误用了 pfree：
  - `mmap(vaddr, len, perm)`：① 超调用 `palloc(0, len)` 取得长度 len 的物理地址 paddr；② 设置 MMU 表把 vaddr 映射到 paddr 并标权限位——设置期间可能多次调用 `palloc(0, 0x1000)`（取决于 vaddr 是否建立了相应条目）；③ 返回 vaddr。
  - `munmap(vaddr, len)`：取 vaddr 对应的 paddr，超调用 `for(i = 0 ~ len >> 12) pfree(paddr + (i << 12), 0x1000);`。
  - 模拟器中 `pfree(addr, len)` 根本不关心参数 len（函数原型是 `pfree(void*)`）。
- **后果**：若一段内存 addr 长度 0x2000，调 `munmap(addr, 0x1000)`，内核只取消映射第一页，模拟器却把所有（两页）内存都释放。
- **原文示例**：依次执行下面 3 个调用后，用户仍可访问 `0x7fff1ffc000 + 0x1000`，但它现在指向映射 0x217000 期间由 palloc 处理的 **MMU 表项**（新分配的页表项落在了悬垂页的物理页上）：

  ```python
  shellcode = asm(
          mmap(0x7fff1ffc000, 0x2000) +
          munmap(0x7fff1ffc000, 0x1000) +
          mmap(0x217000, 0x1000)
  )
  ```

- **伪造 MMU 表 → 覆写内核**：设置好后，把 0x217000 映射到物理地址 0x0（内核代码所在），此时只需 `read(0, 0x217000+off, len)` 就能覆写内核代码。
- **超级调用读 flag**：模拟器有一个把文件读入缓冲区的超调用（vmmcall：eax=0x30 = sys_load_file，ebx=2 即 flag2.txt 的 index，rcx=addr，esi=100 长度，rdx=0 偏移），以及写出的超调用（vmmcall：eax=0x11 = sys_write，rbx=缓冲区，rcx=长度，rdx=0）。

## 触发条件

- 题目提供自写内核 + 模拟器（KVM 风格的 hypercall 接口 palloc/pfree、vmmcall）。
- 内核 munmap 按页调用 `pfree(paddr + i<<12, len_per_page)`，而模拟器 pfree 忽略 len（按整块释放）。
- 用户能发出 mmap/munmap 系统调用并控制 vaddr/len；分配器会复用刚释放的物理页（含用作 MMU 表项的 palloc(0, 0x1000)）。

## 利用步骤

1. 触发悬垂页：`mmap(0x7fff1ffc000, 0x2000)` → `munmap(0x7fff1ffc000, 0x1000)` → `mmap(0x217000, 0x1000)`。
2. 此时 `0x7fff1ffc000 + 0x1000` 仍可访问且指向 0x217000 的 MMU 表项（悬垂页物理页被当作页表项复用）。
3. 通过该映射伪造 MMU 表：把 0x217000 映射到物理地址 0x0（内核代码）。
4. `read(0, 0x217000 + off, len)` 写入（覆写内核）。
5. 执行 vmmcall 超级调用：eax=0x30 读 index 2 的文件到缓冲区，eax=0x11 写出到 stdout，得到 flag2.txt。

## PoC

原文内核阶段 shellcode（照抄）：

```python
kernel_sc = asm('''
        mov rdi, 0
        call sys_load_file
        movabs rdi, 0x8040000000
        add rdi, rax
        mov rsi, 100
        call sys_write
        ret
    sys_write:
        mov eax, 0x11
        mov rbx, rdi
        mov rcx, rsi
        mov rdx, 0
        vmmcall
        ret
    sys_load_file:
        mov eax, 0x30
        mov ebx, 2 /* index 2, the flag2.txt */
        mov rcx, rdi /* addr */
        mov esi, 100 /* len */
        movabs rdx, 0x0
        vmmcall
        ret
        ''')
```

说明：以上为原文 exp2 的片段；MMU 表伪造的具体字节写入原文只作文字描述（“经过一些正确的设置后，我的 0x217000 映射到了物理地址 0x0”），未在本机复现。

## 变体与关联

- [[ctf-pwn-custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode]]：同一题的第一阶段（用户空间堆：strlen 溢出 → unlink → top_chunk 指针挪到栈 → shellcode）。
- [[ctf-pwn-kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode]]：同一题的模拟器逃逸阶段（复用伪造的 MMU 表访问紧邻 libc 的 mmap 页）。
- [[ctf-pwn-seccomp-arg0-low-byte-lt7-allow-all-open-getdents-ls-shellcode]]：同一题的 seccomp args[0]&0xff<7 漏洞与 ls shellcode。
- [[ctf-pwn-lc3-vm-escape-register-pair-oob-mmap-libc-adjacent]]、[[ctf-pwn-yoloos-vm-escape-mmio-cache-instruction-limit]]：其他自写 VM/OS 题目的逃逸路线（分别靠越界访存拼地址与 MMIO cache 映射宿主栈），机制不同。
- 变体：把 `pfree(void*)` 参数忽略与内核逐页调用 `pfree(paddr+i<<12, 0x1000)` 组合成“跨页 munmap 整段释放”；同类 ABI 不一致也可出现在 palloc 长度/对齐上。

## 检测与防御

- 出题/协议设计：内核↔模拟器的超调用 ABI 必须写清长度语义——pfree 必须接收并校验 len（按页释放）；内核 munmap 只释放与 len 对应的页并**失效所有指向该物理页的 PTE**，不能留下仍可访问的悬垂映射。
- 分配器：刚释放的物理页不应立即被用于特权数据结构（MMU 表）且仍允许用户态写入；用户映射页与页表数据结构应隔离（不同池/不可同时别名）。
- 分析：关注对 mmap/munmap 传入非页对齐/不匹配长度的调用，以及“munmap 之后仍访问残留页”的行为。
