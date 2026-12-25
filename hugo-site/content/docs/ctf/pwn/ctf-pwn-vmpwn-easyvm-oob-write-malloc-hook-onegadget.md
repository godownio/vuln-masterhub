---
id: ctf-pwn-vmpwn-easyvm-oob-write-malloc-hook-onegadget
title: VMPwn EasyVm：VM 指令可控索引堆越界写 + double free，借单字节打印/输入拼出 PIE/libc/heap 泄露与 __malloc_hook one_gadget
type: scenario
domain: ctf
path: ctf/pwn
technique: vmpwn-easyvm-oob-write-malloc-hook-onegadget
tags:
- ctf
- pwn
- vmpwn
- vm
- heap
- oob-write
- malloc-hook
- one-gadget
- i386
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-23'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1012
  verified_at: '2026-12-09T22:06:48+08:00'
  notes: 已对照原文核对：node 结构、0x80 Magic 可控下标写、0x53 putchar 单字节读、0x76 从 chunk1 装载、0x54 getchar 单字节写、菜单4 gift+0x9+0x11 泄露 PIE、puts@got 逐字节泄 libc、main_arena smallbin 泄 heap、0x80+0x76+0x54 写 __malloc_hook one_gadget 与原文 exp 片段一致；dedup 候选自定义 VM GOT/exit 重启链与 VM opcode 堆 UAF 卡均非同链；原文无版本未设 affected_versions；未执行 PoC
url: /docs/ctf/pwn/ctf-pwn-vmpwn-easyvm-oob-write-malloc-hook-onegadget/
draft: false
kb_aliases:
- EasyVM pwn
- VM 指令越界写
- VM 单字节读写 __malloc_hook
- 自定义 VM one_gadget
---

## 一句话结论

面对“自定义 VM 按字节码解释执行”的 32 位堆题，如果某条指令用可控寄存器值做数组下标写 `ptr_chunk[idx] = 可控值`，就能拿它当任意/越界写原语，配合另一条“单字节打印 `reg[3]` 指向内容”、一条“把堆内指针读进 reg[3]”和一条“向 `reg[3]` 指向地址读入一个字节”的指令，先泄露 PIE/libc/heap，再分四次把 `__malloc_hook` 写成 one_gadget，最后触发一次 malloc 拿 shell。

## 原理

- **VM 结构**：`node` 结构体包含 `reg[6]` 寄存器、`chunk1`（堆内指针游标）、`mem_chunk`（当前指令指针）等；`main` 把用户输入（指令+数据）放进 0x300 堆块交给 `MainMethod` 解释执行，菜单 3 会 `free(ptr->chunk_addr)` 再 `free(ptr)`，存在 double free 可利用点。
- **越界写原语（0x80）**：`ptr_chunk->reg[Magic(ptr_chunk,1)] = *(DWORD*)(mem_chunk+2)`，其中下标由 `Magic` 从寄存器/结构体内存读出，值来自指令立即数——下标与值都可控，等价于 `((uint32_t*)ptr_chunk)[idx] = val`，可越过 `reg[6]` 写到结构体其他字段甚至堆外。
- **单字节读（0x53）**：`putchar(*(char*)reg[3])`，把 `reg[3]` 当指针输出一个字节，配合 0x80 修改 `reg[3]` 即可逐字节泄露任意地址（分 4 次读 GOT 得到函数地址）。
- **堆内指针装载（0x76）**：`reg[3] = *(DWORD*)chunk1; *(DWORD*)chunk1 = 0; chunk1 += 4;`，可从堆上的数据区取指针（例如预置的 `__malloc_hook` 地址）到 `reg[3]`。
- **单字节写（0x54）**：`*(BYTE*)reg[3] = getchar()`，向 `reg[3]` 指向地址写一个字节，分 4 次即可写入任意 32 位值。
- **泄露链**：菜单 4（gift）把 bss 地址写入 `some_bss_val`，指令 9 把它放进 `reg[1]`、指令 0x11 打印，得到 PIE 基址；0x80 把 `reg[3]` 设为 `puts@got`，0x53 逐字节读 4 次得 puts 地址 → libc 基址；把 `reg[3]` 指向 `main_arena` 的 smallbin 指针，同样 4 次读得 heap 基址。
- **写 hook 拿 shell**：在堆上布置指向 `__malloc_hook` 的字段，0x80 把 `chunk1` 指向该堆地址，0x76 把 `__malloc_hook` 地址装进 `reg[3]`，0x54 分 4 次写入 one_gadget；随后任意一次 malloc（菜单 1 的 `malloc(0x300)`，或菜单/puts 首次分配输出缓冲区等）都会触发 hook 执行。
- **为什么成立**：VM 只把输入当“指令数据”解释，但 0x80 的写目标按 `node` 结构体基址+可控下标计算，0x53/0x54 的读写目标直接取自 `reg[3]`，没有对宿主地址空间做任何范围限制；double free 则让堆布局可被进一步操纵。

## 触发条件

- 32 位 i386 Linux 程序（原文 PoC 用 glibc 2.23），VM 指令集包含：可控下标写结构体/堆、按寄存器指针单字节读写、以及从堆数据区装载指针的指令。
- 菜单存在可重复 `free` 同一指针的清理逻辑（double free）或等价的堆布局扰动能力。
- 程序提供一处把 bss 地址/已知地址写入 VM 寄存器并回显的“gift”指令（原文为菜单 4 + 指令 9/0x11），用来先泄露 PIE。
- 需要 one_gadget 与目标 libc 版本匹配；无输出保护时可用同样的单字节读打 GOT/栈。

## 利用步骤

1. 逆向 VM 指令格式，确认 0x80（写）、0x53（单字节打印）、0x76（从堆取指针）、0x54（单字节读入）的语义与字节编码。
2. `gift` 后执行 `0x9 + 0x11` 打印 bss 地址，减去已知偏移得到 PIE/code_base。
3. 用 `0x80` 把 `reg[3]` 改成 `puts@got`，用 4 条 `0x53` 逐字节打印，拼出 puts 地址并计算 libc_base。
4. 用 `0x80` 把 `reg[3]` 指向 `main_arena` 中 smallbin 指针，再 4 条 `0x53` 泄露 heap 基址。
5. 在堆数据区布置 `__malloc_hook` 地址；用 `0x80` 把 `chunk1` 指向该字段，`0x76` 装载到 `reg[3]`，4 条 `0x54` 写入 one_gadget。
6. 触发一次 malloc（菜单 1 的 malloc，或菜单/puts 首次分配缓冲区）进入 one_gadget 拿 shell；原文 exp 在写完 4 字节后走菜单 3 的 free/清理流程，由后续输出函数的 malloc 触发 hook。

## PoC

原文 exp 关键片段（指令编码 + 分字节写 hook）：

```python
# 泄露 PIE：gift(bss) -> reg1 -> print
data  = p8(0x9)+p8(0x11)+p8(0x99)
# 泄露 libc：reg3 = puts@got+i，逐字节 putchar
data  = p8(0x80)+p8(0x3)+p32(code_base+0x2fd0)+p8(0x53)+'\x00'
data += p8(0x80)+p8(0x3)+p32(code_base+0x2fd1)+p8(0x53)+'\x00'
data += p8(0x80)+p8(0x3)+p32(code_base+0x2fd2)+p8(0x53)+'\x00'
data += p8(0x80)+p8(0x3)+p32(code_base+0x2fd3)+p8(0x53)+'\x00'
# 写 __malloc_hook：chunk1 指向堆上保存 malloc_hook 地址的字段，0x76+0x54 分 4 字节写入
data  = p8(0x80)+p8(0x6)+p32(fake_heap)+p8(0x76)+p32(malloc)+p8(0x54)+'\x00'
data += p8(0x80)+p8(0x6)+p32(fake_heap1)+p8(0x76)+p32(malloc+1)+p8(0x54)+'\x00'
data += p8(0x80)+p8(0x6)+p32(fake_heap2)+p8(0x76)+p32(malloc+2)+p8(0x54)+'\x00'
data += p8(0x80)+p8(0x6)+p32(fake_heap3)+p8(0x76)+p32(malloc+3)+p8(0x54)+'\x00'
```

完整脚本见原文；原文在某远程环境验证 get shell。

## 变体与关联

- 变体：若目标无 gift 指令，可改用 double free 后 unsorted bin/fastbin 残留在堆上的 libc 指针做泄露。
- 变体：单字节写可换成任意长度的 VM 内存写指令；本卡的关键不是具体字节编码，而是“VM 指令集中把可控下标/寄存器当宿主地址”这条攻击面。
- 关联：[[ctf-pwn-custom-vm-opcode-native-memory-got-restart-onegadget]]（同为自定义 VM 以指令集原语改 GOT/hook 拿 one_gadget，但那条链靠 VM 内存读写包装 + exit GOT 重启，本题靠可控索引数组写与单字节读写拼原语）；[[ctf-pwn-vm-heap-uaf-largebin-environ-stack-rop]]（VM opcode 直接调用宿主 add_heap/free_heap 的堆利用）。

## 检测与防御

- 出题/防御视角：VM 的数组下标、寄存器值、`mem_chunk` 游标都必须限制在 VM 自己的数据区范围内；对 `reg[3]` 这类“将会被当作宿主指针使用”的寄存器值做白名单校验。
- 禁止对同一指针重复 `free`；释放后置空，避免 double free 放大布局控制。
- 不要把 bss/已知地址通过“gift”类接口写入可回显的寄存器；泄露原语会直接瓦解 PIE/ASLR。
- 现代 glibc 已移除 `__malloc_hook`，迁移到 `__free_hook`/FSOP 或 IO 利用时思路不变。
