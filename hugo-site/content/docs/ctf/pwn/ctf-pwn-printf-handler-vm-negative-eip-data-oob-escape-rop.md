---
id: ctf-pwn-printf-handler-vm-negative-eip-data-oob-escape-rop
title: register_printf_function 虚拟机逃逸：负 eip 执行 vm_data 字节码、负索引越界改结构体指针后栈迁移进沙箱 ORW ROP
type: scenario
domain: ctf
path: ctf/pwn
technique: printf-handler-vm-negative-eip-data-oob-escape-rop
tags:
- ctf
- pwn
- vm
- printf
- register-printf-function
- negative-index
- out-of-bounds
- ret-overwrite
- stack-migration
- rop
- sandbox
- orw
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1128
  verified_at: '2026-12-13T07:08:47+08:00'
  notes: 已通读原文与35张图核对：struct Memory/codes/vm_data/registers、五处漏洞（加密循环NUL越界异或、read_s不补0、负eip、负下标、寄存器残留）与利用链一致；exp仅为结构压缩未复跑
url: /docs/ctf/pwn/ctf-pwn-printf-handler-vm-negative-eip-data-oob-escape-rop/
draft: false
kb_aliases:
- printf 虚拟机
- 自定义格式符 VM
- register_printf_function VM
- 负 eip 越界执行
- vm_data 负索引越界读写
- 加密循环越界异或返回地址
- 寄存器残留越界写 ret
- VM 逃逸栈迁移
---

## 一句话结论

用 `register_printf_function` 注册自定义格式符、把格式化字符串数组当字节码执行的“printf 虚拟机”，解释器循环不校验负 eip、data 访存不校验偏移正负、加密指令只以 NUL 判断字符串结尾且输入通道可以不补 NUL：先用 or 加密函数把一级 vm_data 填满非零值，再让 xor 加密循环越界改写相邻 ret 字段的 eip 字节跳到 `call fun60` 指令，借 fun60 的寄存器残留越界写得到完整 eip 控制，跳到预先铺在二级 data 的 VM shellcode；VM shellcode 用未注册的 `%p` 回退原生 printf 泄露栈/libc、用负偏移越界读写篡改 Memory 的 registers 指针与 code_size，把 run_vm 的返回地址改成 leave_ret 完成栈迁移，最终在主程序 ROP 中 mprotect 后 ORW 读 flag。

## 原理

- **printf 虚拟机框架**：主函数只调用 `printf_chk("%Q%W%B")`；`set_vm_code` 用 glibc 的 `register_printf_function` 把 `Q/W/B/P/O/A/C/E/F/G/H/i/J/K/r/M/N/S/T/U/V/k/X/Y` 等格式符注册为 welcome/init/start_vm/create_vm_memory/dele_vm_memory/add/and/or/xor/… 等处理函数。text 段是 250 个 `struct code { char code[8]; int arg; }`，每一项的 8 字节字符串即一条“VM 指令”，执行一条指令就是对该字符串做一次格式化输出。`run_vm` 从 `*args` 取初始 eip（调用方 `start_vm` 用 ecx 传入 71），循环 `for (i = t; i < code_size; i = eip_)`，每轮 `__printf_chk(1, text[i].code, text[i].arg)`；未注册的格式符回退 glibc 原生语义。
- **Memory 布局**：`struct Memory { struct text *text; int code_size; struct registers *registers; int register_size; int stack[1066]; struct vm_data vm_data[100]; }`（0x7658 字节）；`struct registers { int r[7]; }`；`struct vm_data { char str[256]; int ret; }`。vm_data 按函数调用层级分配（menu 0 级、fun2 1 级、fun60 2 级），str 之后的 int ret 保存该层 VM 调用的返回 eip，与受控字符串缓冲区相邻。
- **缺陷一：加密循环以 NUL 结束、不校验长度**。and/or/xor 三个 `*_encode_data` 处理函数对 str 做 `for (...; str[0]; ...)` 式的遍历，直到遇到 0 字节才停止，并在遍历中把 key 异或到所经过的 vm_data 条目的 ret 字段上；字符串没有 NUL 时循环会越过 256 字节的 str 边界继续执行，把异或作用到相邻的返回 eip 上。
- **缺陷二：read_s 不补充 NUL 截断**。`read_s` 逐字节 `read(0, c, 1)`，只有读到 `\n`（0x0a）才把它替换为 0 并返回；攻击者直接用 `send()` 发送不带换行的数据时，缓冲区不会被 0 终止，恰好让缺陷一的循环穿出缓冲区。
- **缺陷三：负 eip 未校验**。`run_vm` 的有符号循环条件 `i < code_size` 不检查初始 eip 的符号，eip 可以被写成负数，指向 text 之前的 Memory/vm_data 内存，把 data 中铺设的字节当成 code 数组解释执行。
- **缺陷四：data 下标负偏移未校验**。`store_num_to_data` / `get_num_form_data` 在“下标来自栈”的参数分支里直接取 `memory->stack[esp_+1]` 作为 vm_data 下标，只对另一分支的立即数做 `> 63` 的检查；传入负下标即可访问 `vm_data[data_index]` 之前的字段——registers 指针、code_size、stack 等，形成相对 Memory 结构体的越界读（泄堆）与越界写（改指针/长度）。
- **缺陷五：寄存器残留**。fun60 通过 r5 传 data 内偏移（`push_r 5` + store/get_num_to_data）；fun2/4/6 把 r5 当加密循环变量，循环 63 次后自增为 64 且不在结束时清零。再调用 fun60 时 `4*64` 恰好越过 256 字节 str，把用户输入的一个 32 位整数直接写进该级 vm_data 的 ret，即返回 eip。
- **为什么能逃逸到主程序**：Memory 结构与 registers 都是主程序堆上的对象，VM 指令一旦拿到越界读写，就能改 `registers` 指针指向主程序栈，再用 VM 的 pop_r 指令改写 run_vm 保存的 rbp/返回地址，并把 `code_size` 改成负值让解释循环退出；run_vm 返回时 leave/ret 即把栈迁移到零级 vm_data 上的 ROP 链。沙箱只允许 ORW 与 mprotect，因此先用 ROP 调 mprotect 把堆改为可执行，再跳 ORW shellcode 读 flag。

## 触发条件

- 目标以 `register_printf_function` 自定义格式符 + 格式化字符串数组实现 VM，并把用户输入当作 VM 指令/参数执行。
- 加密类指令按 NUL 判断结尾且不校验长度，同时输入通道允许不发送换行（read 不补 NUL）。
- vm_data 的 str 与其返回 eip 相邻，且 VM 层返回 eip 由该 int 字段直接恢复。
- 解释器 eip 使用有符号比较、可以为负；data 访存指令存在负偏移/符号校验缺口，能触达 Memory 的指针与长度字段。
- VM 寄存器在函数调用间不清零，存在可被下一次调用继承的残留值。

## 利用步骤

1. **逆向 printf 分发**：从 main 的 `printf_chk("%Q%W%B")` 找到 `set_vm_code` 的 `register_printf_function` 注册表，把每个格式符映射到处理函数；用 `struct code { char code[8]; int arg; }` 重新定义 text 数组并导出（IDA shift+E），还原 VM 指令集以及 Memory/registers/vm_data 布局。
2. **填满一级 data**：进入 fun6（or 加密数字，key=0），输入 63 次（循环按 <= 实际处理 64 个 int），用 0xf1f1f1f1 填满一级 vm_data 的 256 字节，保证后续 xor 流不会提前遇到 NUL。
3. **铺二级 data 并制造寄存器残留**：进入 fun2（不占用一级 data，因此不破坏上一步的填充），同样输入 63 个 int，经 fun60 把 VM shellcode 的格式化字符串项写进二级 vm_data，同时把 r5 残留为 64。
4. **越界异或改 eip**：进入 fun3（xor 加密字符串），输入异或 key 和一段用 `send()` 发送、不带换行的短数据，xor 循环越过 str 边界，把一级 data 的返回 eip 字节改到 text 段内 `call 60` 指令所在地址（低字节可达范围内）。
5. **fun60 gadget 写 ret**：程序顺序执行到 `call 60` 进入 fun60，r5 残留 64 使 store_num_to_data 把攻击者输入的一个 int 写入一级 data 的 ret；fun60 返回该 eip 时输入一个负数（示例 -2150），指向二级 vm_data 上铺设的 VM shellcode，VM 逃逸开始。
6. **VM shellcode 泄露与越界改指针**：用未注册的 `%p`（回退原生 printf）从变参槽泄露栈/libc 指针；用 `get_num_form_data` 传负偏移（示例 -1003/-1004）把 Memory->registers 堆指针分两次 32 位读出得到 heap 基址；再用 `store_num_to_data` 传同样的负偏移把这个指针改到主程序栈附近。
7. **栈迁移与 ROP**：用 pop_r（`%Y`）通过被改到主程序栈的寄存器指针改写 run_vm 的 saved rbp（指向零级 vm_data）和返回地址（libc 的 leave_ret）；用 read_str_to_data/read_s 在空的零级 data 中写入 ROP 链与 ORW shellcode；用 store_num_to_data 负偏移把 code_size 改成 -3000，使 `i < code_size` 失败、run_vm 退出。
8. **主程序 ROP**：run_vm 返回时 leave/ret 把栈迁移到零级 data，ROP 调用 `mprotect(heap_base, 0x8000, 7)` 把堆改为可执行，再跳入堆上的 ORW shellcode（open ./flag、read、write）拿 flag。

## PoC

```python
from pwn import *

# 阶段 1：fun6 用 or(key=0) 把一级 vm_data 填满非零值，64 个 int = 256 字节
sl("6"); sl("0"); sl("63")
for _ in range(64):
    sl(str(0xf1f1f1f1))

# 阶段 2：fun2 在二级 data 铺 VM shellcode（每个 int 是 4 字节字符串片），并把 r5 残留为 64
sl("2"); sl("0"); sl("63")
for dword in vm_shellcode_dwords:
    sl(str(dword))

# 阶段 3：fun3 无换行 xor，异或流越过 str 边界改写返回 eip 到 call fun60 指令
sl("3"); sl(str(xor_key)); sl("1"); sd(b"b" * 4)

# 阶段 4：fun60 借残留 r5=64 把用户 int 直接写进一级 data 的 ret，负值跳到二级 vm_data 的 shellcode
sl("-2150")

# 之后的 VM shellcode：%p 泄露栈/libc -> 负偏移读堆指针 -> 负偏移改 registers 指针到栈
# -> pop_r 改 run_vm 的 rbp/ret 为 leave_ret -> read_s 写 ROP -> 改 code_size 退出 -> mprotect + ORW
```

说明：PoC 按原文 exp 压缩为结构示意，省略了具体负偏移、寄存器指令编码与 ROP 偏移计算，未复跑；仅用于授权测试环境。

## 变体与关联

- 变体：若加密循环补了长度校验，可寻找其他“按 NUL 结尾扫描”的输出/比较函数，用 read_s 不补 NUL 的输入穿过 str 边界；若 eip 采用无符号比较，可尝试用 code_size 的回绕值把 eip 拉进 data。
- 关联：其他自定义 VM 越界/逃逸场景见 [[ctf-pwn-bytecode-sandbox-header-memsize-stack-oob-rop]]、[[ctf-pwn-custom-vm-opcode-native-memory-got-restart-onegadget]]、[[ctf-pwn-custom-risc-vm-offset-width-mismatch-oob-rw]]、[[ctf-pwn-custom-vm-oob-register-index-handle-syscall-hijack]]、[[ctf-pwn-vm-index-only-check-raw-address-realloc-residue-leak-freehook]]。
- 关联：原生格式化字符串利用见 [[binary-pwn-format-string-got-hijack]]；自定义 printf 格式注册机制见 [[binary-pwn-format-string-teegris-stst-driver-arbitrary-rw-custom-printf-rce]]。
- 边界：该链依赖宿主为 64 位而 VM 单元是 32 位 int（64 位指针需分两次泄露）、text 低字节可达、glibc 仍提供 register_printf_function、结构体字段相对布局固定等条件；换实现需重新计算 data 负偏移、残留寄存器值与 text 中 gadget 的低字节位置。

## 检测与防御

- VM 解释器：eip 与 data 偏移同时做符号和范围校验；加密/字符串处理循环用显式长度而不是 NUL 终止；read 类输入强制在末尾补 NUL；寄存器在跨函数调用时清零或改为显式栈传参。
- 结构布局：把 code_size、registers 指针、返回 eip 等控制字段与用户可写 data 隔离，敏感字段前加边界/哨兵检查。
- 主程序：对基于函数指针/返回地址的控制流保持 canary 与 full RELRO；对自定义 printf 格式符采用白名单，未注册字符不落入原生格式语义。
- 沙箱：仅放行 ORW+mprotect 时仍需考虑 mprotect 被用于改写代码页的风险；审计侧重点检查寄存器残留、负偏移与有符号循环条件。
