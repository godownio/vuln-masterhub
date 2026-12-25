---
id: ctf-pwn-vm-signed-index-negative-oob-freehook
title: 自定义 VM 访存指令的有符号 dword 下标：负索引越界读写 bss 中 GOT/全局指针，把堆指针改到 free_hook-8 借 free 触发 system
type: scenario
domain: ctf
path: ctf/pwn
technique: vm-signed-negative-index-oob-freehook
tags:
- ctf
- pwn
- vmpwn
- out-of-bounds
- signed-index
- free-hook
- libc-leak
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:49:19+08:00'
  notes: 已对照原文与6张截图核对；图01 checksec为Full RELRO/PIE/NX无canary，图02 movsxd有符号扩展，图03 GOT中stdin_ptr在0x201F80，图04 memory在0x202060为DWORD数组，图05偏移38，图06显示free_hook改写后system已调用仅宿主libc不匹配报错；机制一致未本地复跑属未验证点；与操作数栈下溢GOT卡及指针数组负下标卡触发与链路均不同判并列
url: /docs/ctf/pwn/ctf-pwn-vm-signed-index-negative-oob-freehook/
draft: false
kb_aliases:
- vmpwn 负索引越界
- movsxd 越界读写
- VM 内存指令越界
- free_hook-8 触发 system
- 全局堆指针劫持
---

## 一句话结论

自定义 VM 的 load/store 指令若用「可正可负的寄存器值」做宿主数组的 dword 下标（编译为 `movsxd` 有符号扩展），就能用负数索引访问 `memory[]` 数组之前的 bss 区域：读出 GOT 中的 libc 地址完成泄漏，再把 bss 中保存堆块指针的全局变量改写成 `free_hook - 8`；程序随后对「该指针」执行的 `read` 会写入 `/bin/sh\0` 与 `system` 地址，最终 `free(comment)` 调用 `system("/bin/sh")`。

## 原理

- **opcode 布局**：高 8 位为操作码，次高 4 位目标寄存器，次低 4 位源寄存器 1，最低 4 位源寄存器 2/立即数；`MOV reg, imm`、`MOV reg, mem`、`MOV mem, reg`、ADD/SUB/AND/OR/XOR/SHL/SHR、PUSH/POP、EXIT/HALT 构成指令集。
- **有符号下标**：宿主的访存指令写成 `reg[dest] = memory[reg[src2]]` 与 `memory[reg[src2]] = reg[dest]`，反汇编里对下标是 `movsxd rdx, ecx; mov [rax+rdx*4], esi`——32 位寄存器值按**有符号**扩展到 64 位。虚拟机寄存器可以经 SUB/位构造出负值，于是 `memory[负数]` 直接越界到 `memory` 数组之前。
- **越界方向恰好是敏感区**：`memory[]` 位于 bss，其前面紧邻 GOT（示例中 `memory` 在 0x202060，GOT 项在 0x201F80 一带，偏移 (0x202060-0x201F80)/4 = 0x38 个 dword），负索引 −0x38 即 stdin GOT；再往前的全局变量（如保存 `comment` 堆块指针的变量）也可被负索引读写。
- **泄漏**：GOT 里存的是 8 字节 libc 地址，而 VM 一次只能搬 4 字节，所以用 −0x38（低 4 字节）与 −0x37（高 4 字节）两次 load 拼出完整地址，`libc_base = leaked - libc.sym['stdin']`。
- **改写与触发**：程序结尾执行 `read(0, comment, 0x8C)` 后再 `free(comment)`。用 STORE 把全局变量 `comment` 的值改成 `free_hook - 8`：随后 `read` 从标准输入把 `/bin/sh\0` + `p64(system)` 写到 `free_hook - 8`——前 8 字节成为 free 参数指向的字符串，后 8 字节覆盖 `__free_hook` 为 system；`free(comment)` 等价于 `system("/bin/sh")`。
- **为什么 `free_hook - 8`**：free 的参数是 `comment` 指针本身（已被改成 `free_hook-8`），`free` 内部调用 `free_hook(ptr)`，即 `system(free_hook-8)`；把命令字符串放在 `free_hook-8` 处正好让 system 的参数字节串以 `/bin/sh` 开头。

## 触发条件

- 目标为自定义 VM 解释器，load/store 类指令的数组下标来自 VM 寄存器且未做无符号边界检查（存在符号扩展/负值）。
- 宿主数组（`memory[]`/`reg[]`/栈）位于 bss，相邻位置有 GOT、函数指针或保存堆指针的全局变量等可读/可写敏感数据。
- VM 能构造任意 32 位值（立即数+移位+加减即可），足以组合出负索引与目标偏移。
- 程序后续存在可利用的触发点：对可被改写的指针做 `read`/`free`、调用函数指针等。

## 利用步骤

1. 逆向 opcode 编码与指令语义，确认 load/store 的下标取自哪个寄存器、宿主数组类型（示例为 `_DWORD memory[65536]`）与 `movsxd` 有符号扩展。
2. 计算目标偏移：用 IDA 查看 `memory` 与 GOT/全局变量的地址差，除以 4 得到 dword 索引（示例 0x38 与负值 −0x38）。
3. 用 VM 字节码构造负索引（如立即数 0xff 逐次左移 8 位并相加凑出 0xffffffc8 = −56）。
4. 用 load 读 GOT 两个 dword 拼出 libc 地址，计算 `libc_base` 与 `system`。
5. 用 store 把保存堆块指针的全局变量（示例 `comment`）改成 `free_hook - 8`。
6. 以 `EXIT/HALT` 结束 VM 执行，让程序进入 `read(0, comment, ...)`，发送 `/bin/sh\0 + p64(system)`；随后 `free(comment)` 触发 `system("/bin/sh")`。

## PoC

VM 字节码关键片段（编码 `code(op, dest, src1, src2)`；数值为示例偏移）：

```text
# 构造 -56 = 0xffffffc8 到 reg2
mov  reg0, 8 / mov reg1,0xff / shl reg2,reg2,reg0 ...
# 读 GOT 两个 dword
mov  reg3, mem[reg2]      # mem[-56] 低 4 字节
add  reg2, reg2, 1
mov  reg4, mem[reg2]      # mem[-55] 高 4 字节
# reg3 += (libc 基差 + free_hook 偏移) 得到 free_hook-8，写入 comment 指针
mov  mem[reg2], reg3
```

Python 侧泄漏与触发：

```python
io.recvuntil(b'R3: '); low  = int(io.recv(8), 16)
io.recvuntil(b'R4: '); high = int(io.recv(4), 16)
free_hook = (high << 32) + low
libc_base = free_hook + 8 - libc.sym['__free_hook']
io.sendline(b'/bin/sh\x00' + p64(libc_base + libc.sym['system']))
io.interactive()
```

原文在 libc 2.23 环境完成；最终截图显示 free_hook 已被改写、system 被调用（作者的宿主机因 libc 版本不匹配导致 `sh` 加载失败，属环境问题，劫持本身已生效）。

## 变体与关联

- 变体：同样的负索引可用于读/写 `reg[]` 相邻的函数指针、`stack[]`、`chunk` 指针等；`free_hook-8` 写法可换成 `malloc_hook`/`exit@GOT` 等目标。
- 变体：正索引越界（数组上界不校验）同样是 VM 常见漏洞，见 [[ctf-pwn-vmpwn-easyvm-oob-write-malloc-hook-onegadget]]；寄存器索引越界见 [[ctf-pwn-custom-vm-oob-register-index-handle-syscall-hijack]]；偏移位宽不一致见 [[ctf-pwn-custom-risc-vm-offset-width-mismatch-oob-rw]]；GOT 直读直写 + one_gadget 见 [[ctf-pwn-custom-vm-opcode-native-memory-got-restart-onegadget]]。
- 关联：`free_hook - 8` 放 `/bin/sh` 再 free 指定指针是通用堆利用技巧，同类 freehook 链见 [[binary-pwn-heap-freehook-setcontext61-bridge-orw]]、[[ctf-pwn-menu-uaf-heap-overflow-tcache-poison-freehook-system]]。
- 边界：VM 对下标做过 `(unsigned)` 比较或掩码则越界失效；宿主数组不在 bss 或敏感数据不可达时只能做有限泄露；`memory` 为 64 位元素时偏移与拼接方式需相应调整。

## 检测与防御

- 检测：VM 指令实现中出现 `movsxd`/符号扩展的数组下标、对 `reg[...]` 无上界检查的 load/store；字节码中出现大量移位+加法构造 0xffffffXX 的序列。
- 防御：对 VM 内存访问统一做无符号边界检查（`if ((unsigned)idx >= array_len) halt/异常`）；寄存器索引与数据索引都掩码到合法范围；敏感全局变量与 GOT 不放 VM 数组相邻位置；启用 Full RELRO 之外再考虑指针保护与 hook 移除（glibc 2.34+ 移除 free_hook/malloc_hook）。
