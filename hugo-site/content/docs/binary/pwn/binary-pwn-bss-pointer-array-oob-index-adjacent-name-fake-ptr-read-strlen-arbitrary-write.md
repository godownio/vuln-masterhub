---
id: binary-pwn-bss-pointer-array-oob-index-adjacent-name-fake-ptr-read-strlen-arbitrary-write
title: 无界 index 读取 BSS 指针数组越过数组尾：users[12] 取相邻可控 name 缓冲前 8 字节当 obj 指针，read(0, obj, strlen(obj)) 得到任意地址写，strlen 限长恰好可做 libc 指针 6 字节部分覆写
type: scenario
domain: binary
path: binary/pwn
technique: bss-pointer-array-oob-index-adjacent-name-fake-ptr-strlen-arbitrary-write
tags:
- pwn
- bss
- oob-index
- arbitrary-write
- strlen
- partial-overwrite
- pointer
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1461
  verified_at: '2026-12-21T07:17:15+08:00'
  notes: 已对照原文与截图核对；users[12] 无界索引取相邻可控 name 缓冲前 8 字节当指针、strlen 限长 6 字节部分覆写、read(0,obj,len) 任意地址写与原文/IDA 布局一致。
url: /docs/binary/pwn/binary-pwn-bss-pointer-array-oob-index-adjacent-name-fake-ptr-read-strlen-arbitrary-write/
draft: false
kb_aliases:
- users 数组越界 index 任意写
- BSS 数组越界读指针
- name 缓冲伪造指针
- strlen 限长 部分覆写
- read(0, obj, strlen(obj)) 任意地址写
---

# 一句话结论

程序的 `edit` 把用户输入的 index 直接用于 `users[read_num()]`（无边界检查），而 `users[12]` 数组（bss 0x602040）后面紧跟内容可控的 `name` 缓冲（0x6020a0）——输入 index=12 就会把 `name` 的前 8 字节当作 `obj` 指针；随后 `len = strlen(obj); read(0, obj, len)` 往该指针处写数据，于是「在 name 里写好目标地址 → edit index=12」即得任意地址写；写入长度由目标处 strlen 决定（libc 指针低 6 字节非零 → 恰好 6 字节，够做指针部分覆写）。

# 原理

- **越界索引的成因**：`edit()` 中 `puts("index: "); obj = users[read_num()]; if (obj) { len = strlen(obj); ... read(0, obj, len); }`——`read_num()` 的结果没有做 `< 12` 的上界检查。`users` 是 `char *users[12]`（bss:0x602040），紧跟其后的是 `char name[48]`（bss:0x6020a0）。`(0x6020a0 - 0x602040) / 8 = 12`，所以 index=12 取到的 8 字节正是 `name[0:8]`。
- **相邻可控缓冲当指针**：`name` 通过 changename 功能可任意改写。把 `name[0:8]` 布置成任意目标地址 A，再走一次 edit(12)，`obj` 就是 A。
- **写入能力 = 任意地址写**：`read(0, obj, strlen(obj))` 从标准输入读最多 `strlen(A)` 字节写到 A。目标数据无 `\x00` 时长度就是其字符串长度；对 libc 地址（如 `_IO_2_1_stdout_->vtable` 处 0x7f... 指针）低 6 字节非零、高 2 字节为 `\x00`，`strlen` 返回 6 —— 发 `p64(new_value)[:6]` 正好把该指针低 6 字节改成新地址（高 2 字节的 0 不变），实现 **6 字节部分覆写**；要把指针改成 `name - 0x18` 这类 bss 地址同样只发 6 字节。
- **配套 leak**：程序另有选项打印 `&read` 的地址（`printf("%lu\n", &read)`），可由此算 libc 基址/各符号；bss 地址在无 PIE 下固定（原文程序 No PIE，Full RELRO/Canary/NX）。
- **边界**：index 计算依赖「指针数组元素 8 字节、下一变量紧邻数组尾」的布局；若目标地址处首字节为 `\x00`，`strlen` 为 0 无法写入（需换目标或换一种写入路径）；负索引可读数组前方（如其它全局变量/函数指针）。

# 触发条件

- 程序存在无边界检查的「按 index 取全局指针数组元素」操作，且用户可控输入可作 index。
- 数组之后紧邻可被攻击者控制内容的全局缓冲区（或数组前方有可用指针）。
- 程序提供向取出指针写数据的路径（此处为 `read(0, obj, strlen(obj))`），且长度按目标内容的 strlen 计算。
- 有 libc 泄露与固定（或无 PIE）bss 地址，便于指定目标。

# 利用步骤

1. 泄露 libc：走泄漏洞（原文选项 5：`printf("%lu\n", &read)`）→ 减 `read` 符号偏移得基址，算出目标地址（例：`_IO_2_1_stdout_ + 0xd8`）。
2. 通过 changename 在 `name[0:8]` 放入目标地址 A。
3. `edit` 输入 index=12（`(name - users) / 8`）→ `obj = A`。
4. 向 `new username` 发送要写的数据（长度 ≤ strlen(A)；写指针时发 `p64(new)[:6]`），即完成对 A 的写入。

# PoC

```python
# users = 0x602040, name = 0x6020a0 → index = (0x6020a0 - 0x602040) // 8 = 12
# 1) changename: name[0:8] = 目标地址（例: _IO_2_1_stdout_ + 0xd8）
payload  = p64(stdout_vtable_addr)
payload += cyclic(0x28 - len(payload))
# send to "enter new name:"

# 2) edit: index=12 → obj = users[12] = *(name[0:8]) = stdout_vtable_addr
# 3) strlen(stdout_vtable_addr 处指针) = 6 → 只能/只需写 6 字节
new_value = p64(bss_name)          # 或 p64(bss_name - 0x18) 等
# send new_value[:6] 到 "new username: "
```

# 变体与关联

- [[binary-pwn-heap-glibc223-stdout-vtable-hijack-libc-gadget-gets-stack-rop]]：同文把该任意写用于劫持 `_IO_2_1_stdout_->vtable` 的 FSOP→ROP 卡。
- [[binary-pwn-learnx-cmpgetwordscore-index-oob-read-leak]]、[[binary-pwn-signed-index-scale-wrap-adjacent-fd]]、[[binary-pwn-heap-bitmap-negative-index-backward-arbitrary-bit-write]]：其他「无界索引/负索引」OOB 读写原语。
- 变体：index 取数组下标乘步长（指针 8 字节）越过数组尾落到任意相邻全局变量；若数组前有全局指针（如 stdout/stderr、函数指针）可用负 index 取用；写入长度受限时改打「只需部分覆写」的目标（GOT/虚表指针/结构体内指针）或换另一个len 更长的目标。

# 检测与防御

- 检测：`edit`/下标访问处缺少 `0 <= idx < N` 检查（编译期 `-fsanitize=bounds`、静态分析）；输入中出现远超数组长度的 index；进程在 `strlen`/`read` 写入异常地址处崩溃。
- 防御：对用户输入的下标做严格上下界检查（含负数）；开启 PIE 让 bss 地址不固定；全局指针数组与可控缓冲之间加隔离/不共享 bss；用 `_FORTIFY_SOURCE`/编译期检查；把任意写面的长度改成固定/受限并配合 sanity check。
