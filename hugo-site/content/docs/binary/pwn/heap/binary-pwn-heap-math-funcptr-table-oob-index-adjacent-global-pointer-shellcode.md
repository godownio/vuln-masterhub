---
id: binary-pwn-heap-math-funcptr-table-oob-index-adjacent-global-pointer-shellcode
title: 菜单题 math 函数指针表下标无界检查：用户输入 v1 越界读 &funcs+12 命中相邻全局 name/power 堆指针，NX 关闭直接 ret2shellcode
type: scenario
domain: binary
path: binary/pwn/heap
technique: funcptr-table-oob-index-adjacent-global-pointer-shellcode
tags:
- pwn
- amd64
- menu
- function-pointer
- oob-index
- shellcode
- nx-disabled
- no-pie
- heap
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1386
  verified_at: '2026-12-19T12:44:10+08:00'
  notes: 已对照原文与图片01-07核对：math() 的 *( &funcs + (v1-1) ) 无界下标、v1=13→funcs[12]命中相邻 name[0]/power[0] 堆指针、add() name malloc(0x68)/power malloc(0xF8) 并 read、checksec NX disabled/No PIE/Partial RELRO/Canary/Has RWX、原exp 27字节execve shellcode 与 do?'13' with'1 2' 均与原文/图片一致；off-by-null 路线原文称未采用，卡内仅备注；dedup仅自身命中，其余候选非同链；原文未给受影响版本，未设affected_versions。
url: /docs/binary/pwn/heap/binary-pwn-heap-math-funcptr-table-oob-index-adjacent-global-pointer-shellcode/
draft: false
kb_aliases:
- 函数指针表越界下标
- funcs 表 OOB 索引
- + (v1-1)
- 菜单题函数指针表越界
- 整数下标读相邻全局指针数组
- ret2shellcode 堆上 shellcode
---

## 一句话结论

菜单程序有一个按用户输入编号调用函数指针的分发函数 `math()`：`v5 = *(&funcs + (signed int)(v1 - 1)); v4 = v5(v2, v3);`，`v1` 没有任何范围检查。把 `v1` 取 13（即下标 12）会越界读到函数指针表后面的全局指针数组元素 `name[0]`/`power[0]`——那是 `add()` 时 `malloc` 并写入 shellcode 的堆缓冲区地址；程序随后把该堆指针当函数调用，而目标 NX disabled、无 PIE、含 RWX 段，于是跳进堆上 shellcode 拿到 shell（ret2shellcode）。

## 原理

- **菜单结构**：6 个选项（add/show/edit/del/bye/math）。全局 `name[10]`、`power[10]` 是指针数组；`add()` 对每个槽 `name[i]=malloc(0x68)`、`power[i]=malloc(0xF8)` 后 `read` 用户内容；`show()` 按下标打印 `%s`；`edit()` free 后重 malloc 并 `read`（`v0[read(0,name[v2],0x68)]=0`，read 填满时存在 off-by-null，文章认为利用更麻烦而未走）；`del()` free 并置 0。
- **漏洞点**：`math()` 打印加减乘除菜单后，`v1`（用户选的操作编号）、`v2`、`v3` 都来自请求输入；随后
  `v5 = (__int64 (__fastcall *)(_QWORD, _QWORD))*(&funcs + (signed int)(v1 - 1));`
  `v4 = v5(v2, v3);`
  合法的 `funcs` 表只有 4 个运算函数指针，代码没有 `1 <= v1 <= 4` 的判断。`&funcs + (v1 - 1)` 以 8 字节为步长做指针算术，`v1=13` 即读 `funcs[12]`（超出表尾 8 个槽）。
- **越界落点什么**：`funcs` 在 .data/.bss，紧跟着的是全局 `name[]`/`power[]` 指针数组。IDA 中把两个符号地址相减除以 8 得 12，即 `funcs[12]` 正是 `name[0]` 或 `power[0]`——它保存的是 `add()` 里 malloc 出来的堆地址。
- **为什么能执行**：`v5(v2, v3)` 直接 `call` 该堆地址。`checksec` 显示 amd64-64-little、Partial RELRO、Canary found、**NX disabled**、No PIE (0x400000)、**Has RWX segments**：堆/数据段可执行；`add()` 已把 shellcode 同时写进 `name[0]` 与 `power[0]`，控制流落入 shellcode（原 exp 为 27 字节 `execve("/bin/sh")`）。
- **下标换算**：`v1 = (addr(name[0]) - addr(funcs)) / 8 + 1`；文章强调 IDA 里是地址相减再除以 8（指针大小）得到 12，再加 1 得 13。
- **同类思路**：本质是「整数下标 × 指针表基址 无上界校验」，越界读到的任意已存指针都会被当函数调用；若表后是可控指针数组（指向可控数据），就是一条直接的控制流劫持。

## 触发条件

- 程序把用户输入的整数直接作为函数指针表数组下标（`*(&table + idx)` / `table[idx]`）且无范围校验。
- 指针表在 .data/.bss 中与其它全局对象（尤其是指向用户可控数据的指针数组）相邻，使某个越界下标正好落到这种指针上。
- 用户可控的数据区可执行（NX 关闭）/存在 RWX 段；无 PIE 时地址可直接静态计算（有 PIE 需先泄露）。
- 能在触发前把 shellcode 写入该指针指向的缓冲区（本例 `add()` 的 `read`）。

## 利用步骤

1. `checksec` 确认：NX disabled、No PIE（0x400000）、Has RWX segments。
2. `add`：在 `name` 与 `power` 中各写入一份 shellcode（27 字节 `execve("/bin/sh")`；注意避免 `read` 截断的换行字节）。
3. IDA 中算下标：`(addr(name) - addr(funcs)) / 8`，本例 12；菜单里填 `v1 = 12 + 1 = 13`。
4. 选 `math`（菜单 6），在 “do?” 后输入 `13`，在 “with” 后输入任意两个数（`1 2`）。
5. 程序执行 `funcs[12](1, 2)` → 调用 `name[0]`/`power[0]` 堆指针 → 执行 shellcode → `sh`。

## PoC

```python
from pwn import *
context.arch = 'amd64'
io = remote('<host>', <port>)
sc = asm(shellcraft.amd64.sh())      # 或 27 字节无换行 execve("/bin/sh") shellcode
io.sendlineafter(b'choice:', b'1')
io.sendlineafter(b'name:', sc)
io.sendlineafter(b'power:', sc)
io.sendlineafter(b'choice', b'6')
io.sendlineafter(b'do?', b'13')      # v1 = 偏移 12 + 1
io.sendlineafter(b'with', b'1 2')
io.interactive()
```

关键代码（IDA 还原）：

```c
v5 = (__int64 (__fastcall *)(_QWORD, _QWORD))*(&funcs + (signed int)(v1 - 1));
v4 = v5(v2, v3);
```

## 变体与关联

- **负下标变体**：只有上界检查、无下界检查时，`v1<=0` 可读表前的内存（同表后越界对称），例如 [[binary-pwn-heap-funcptr-prefix-chunk-negative-menu-index-printf-leak-system]] 用负菜单下标越界调用堆块头里的函数指针。
- **UAF 改表指针变体**：[[binary-pwn-heap-upx-uaf-func-table-heap-shellcode]]（free 不置空 + func_table 指向堆上假表 → shellcode）。
- **NX 开启时**：同一越界调用若命中 GOT/PLT 指针或可写指针 → 转 ROP/one_gadget（按有无泄露选）；若命中 `name[]` 这类本身指向数据区的指针，则需先 mprotect 或改用 ROP。
- **攻击面泛化**：任何 `table[user_int]` 分发（运算表、命令表、回调表）都应视为潜在任意调用；相邻全局变量布局（指针数组紧邻表尾）让 OOB 下标恰好命中已存指针。
- **边界**：funcs 后无可用指针、NX 开启且堆不可执行、PIE 开启无泄露、或有范围校验时不成立。

## 检测与防御

- **防御**：用户输入的编号做闭区间校验/白名单；用 `switch` 分发而非函数指针表下标；编译开启 NX（不要 `-z execstack`）、PIE/ASLR、Full RELRO；避免把存放用户指针的全局数组紧邻函数表。
- **审计**：搜索 `*(&table + user_index)`、`table[user_input]` 等无界索引用法；检查 .data/.bss 中函数指针表附近的全局布局。
- **检测**：菜单输入超出选项范围的大整数/负数后立即出现异常调用；EDR/沙箱观测从堆/数据段执行代码（RWX 堆执行 shellcode）或直接 `execve("/bin/sh")`。
