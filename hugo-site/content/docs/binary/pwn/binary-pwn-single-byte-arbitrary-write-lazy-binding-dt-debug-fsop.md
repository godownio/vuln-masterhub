---
id: binary-pwn-single-byte-arbitrary-write-lazy-binding-dt-debug-fsop
title: 单字节任意写放大器：改 link_map->l_addr 让 write 永不绑定形成可重复一字节写，再经 DT_DEBUG 伪造符号解析泄 libc 并 FSOP 拿 shell
type: scenario
domain: binary
path: binary/pwn
technique: single-byte-write-lazy-binding-laddr-dt-debug-fsop
tags:
- pwn
- glibc
- link-map
- lazy-binding
- dl-fixup
- dt-debug
- r-debug
- one-byte-write
- arbitrary-write
- fsop
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1043
  verified_at: '2026-12-10T14:51:53+08:00'
  notes: 已对照原文全文及30张图核对：改link_map->l_addr低字节把write解析回填到_Exit@got形成重复一字节写、l_info低字节改指DT_DEBUG借_r_debug伪造symtab/字符串、stdout flags刷新泄libc(偏移0x21B6A0)、_IO_2_1_stdout_伪造FILE/宽字符vtable收尾均与img12-30一致；glibc 2.35演示与2.31题目原始环境已如实标注；无来源泄漏。
url: /docs/binary/pwn/binary-pwn-single-byte-arbitrary-write-lazy-binding-dt-debug-fsop/
draft: false
kb_aliases:
- 单字节延迟绑定
- 一字节任意写放大
- l_addr 低字节改回填目标
- link_map l_addr 延迟绑定
- DT_DEBUG 伪造符号表
- l_info[DT_SYMTAB] 低字节
- _r_debug 伪造 dynstr
- House of Blindness 变体
---

## 一句话结论

程序只给"输入偏移 + 一字节"的任意写、没有 libc 泄露（无 free、init 阶段循环调用漏洞函数、结束时 `_Exit`）时，可以先把这一字节用于改写主程序 `link_map->l_addr` 的最低字节：`_dl_fixup` 的回填地址 `rel_addr = l_addr + reloc->r_offset` 随之平移，`write` 的解析结果被写到 `_Exit@got` 而不是 `write@got`，`write@got` 永远保持未解析、每次调用都重新走 `_dl_runtime_resolve`——配合程序循环即得到无限次一字节任意写。随后再用一字节把 `l_info[DT_SYMTAB]` 指针低字节改指 `DT_DEBUG` 条目，使解析器从 ld.so 可写的 `_r_debug` 区读取伪造的符号表/字符串，把下一次 `write` 解析成 `_IO_flush_all`；配合 stdout 的 flags/write_ptr 刷新泄露 libc，最后在 `_IO_2_1_stdout_` 上伪造 FILE/宽字符 vtable 调 `system` 拿 shell。

## 原理

- **延迟绑定的关键计算**：PLT 桩先 `jmp *got`，未解析时 GOT 指向 `push reloc_index; jmp PLT0`，进入 `_dl_runtime_resolve(link_map, reloc_arg)` → `_dl_fixup(l, reloc_arg)`。`_dl_fixup` 里：
  - `symtab = D_PTR(l, l_info[DT_SYMTAB])`、`strtab = D_PTR(l, l_info[DT_STRTAB])`、`reloc = D_PTR(l, l_info[DT_JMPREL]) + reloc_arg*sizeof(PLTREL)`；
  - `sym = &symtab[ELFW(R_SYM)(reloc->r_info)]`，`rel_addr = l->l_addr + reloc->r_offset`；
  - 若 `ST_VISIBILITY(sym->st_other)==0` 则 `_dl_lookup_symbol_x(strtab + sym->st_name, ...)` 解析出 libc 地址，否则直接用 `l->l_addr + sym->st_value`；
  - 最后 `elf_machine_fixup_plt` 把结果写回 `rel_addr`，`_dl_runtime_resolve` 再调用解析出的函数。
- **改 `l_addr` 为什么能放大写原语**：`l_addr` 位于可写的 ld 数据区（主程序 `link_map`），且只需改最低字节（页对齐基址的低字节）。把 `l_addr` 平移 `(_Exit@got - write@got)` 后，解析 `write` 时结果不再写回 `write@got` 而是写进 `_Exit@got`。这样：
  - `write` 调用仍然正常（解析出的就是 libc 的 write）；
  - `write@got` 仍是未解析桩，下次调用继续走 `_dl_fixup`；
  - `_Exit@got` 被写成 write 的地址，漏洞函数末尾的 `_Exit(0)` 变成又一次 write，程序不退出、回到循环再次调用漏洞函数。
  于是一次性的一字节写被放大成"每次调用可写一字节"的循环原语。`l_info` 指向的 symtab/strtab/jmprel 不受 `l_addr` 影响，符号解析依旧正确，这是该手法成立的关键。
- **用 `l_info[DT_SYMTAB]` 低字节伪造解析目标（House of Blindness 思路）**：`l_info[]` 是 `link_map` 里的指针数组，每项指向主程序 `.dynamic` 中对应的 `Elf64_Dyn`。`DT_SYMTAB`（索引 5）与 `DT_DEBUG` 两个 `Elf64_Dyn` 相邻（同一 0x100 窗口内），只改 `l_info[DT_SYMTAB]` 指针的最低字节就能让它指向 `DT_DEBUG` 条目；而 `DT_DEBUG` 的 `d_ptr` 是 `_r_debug`，位于 ld.so **可写**数据区。此时 `D_PTR(l, l_info[DT_SYMTAB])` 变成 `_r_debug`，`_dl_fixup` 把 `_r_debug` 当成符号表：`sym = &symtab[reloc_sym_index]`，随后 `strtab + sym->st_name` 落到 `_r_debug+0x3e` 附近。事先在该偏移写入 `"_IO_flush_all\0"`，下一次解析 `write` 就会查找 `_IO_flush_all`，把 GOT 回填成它的 libc 地址并调用它。
- **为什么解析名会是 `_IO_flush_all`**：`reloc_arg` 由 PLT 桩压栈决定（本例是 write 的重定位索引），`_r_debug` 里对应的"假 Sym"字段与真实 libc/ld 布局组合后，计算出的 `st_name` 偏移正好指向 `_r_debug+0x3e`；这是用 gdb 在目标 libc/ld 上实测出来的常量，不同版本要重新量。
- **泄露 libc**：`_IO_flush_all` 会遍历 `_IO_list_all` 刷新 FILE。预先用一字节写把 stdout 的 `_flags` 改成 `0xfbad3887`（含 `_IO_CURRENTLY_PUTTING` 等位，全缓冲刷新）、`_IO_write_ptr` 改成 `0xff`、`_IO_write_base` 保持 0，刷新时就会把 stdout 结构里的 libc 指针（如 `_IO_stdfile_1_lock`、vtable 等）写进输出，读回后减去已知偏移即得 libc 基址。
- **收尾 FSOP**：得到 libc 后，把 `l_info[DT_SYMTAB]` 低字节改回真值恢复解析；用重复一字节写在 `_IO_2_1_stdout_` 上伪造 FILE（`/bin/sh` 参数、`_mode` 为负、`write_ptr>write_base`）并把 vtable 指向按版本选好的合法跳板/宽字符 vtable 区，把 `system` 布置到对应调用槽；最后再把 `l_info[DT_SYMTAB]` 指回 `DT_DEBUG`，让下一次 `write` 解析成 `_IO_flush_all` 触发 `_IO_flush_all_lockp` → 伪造 FILE 的 overflow 槽 → `system("/bin/sh")`。具体 vtable/宽数据偏移（本例 glibc 2.35 用 `libc+0x2173C0+0x20`、`stdout+0x30` 一类常量）必须按目标 libc 量取，可参考既有 FSOP/宽字符 house-of-apple 卡。

## 触发条件

- 程序提供一个"任意地址 + 单字节"的写原语，且写地址可用相对偏移表达（示例为大块 `malloc` 紧邻 libc/ld 映射，偏移在同环境下固定）。
- 程序在漏洞触发后不立刻死亡：有循环反复调用漏洞点，或把退出函数（如 `_Exit`）改成别的函数后能回到循环。
- 二进制有可写 GOT 且 lazy binding 开启（Partial RELRO / 未 `-z now`），存在可被解析的 PLT 函数（示例 `write`）与一个会被反复调用的退出函数（示例 `_Exit`）。
- 攻击者能本地量取目标 libc/ld 的 `link_map`、`l_info`、`_r_debug`、stdout 字段偏移（同版本环境）。
- glibc 的 `_dl_fixup` 实现与 `link_map` 布局和本地一致；Full RELRO/BIND_NOW 会让该链失效。

## 利用步骤

1. 在本地同版本环境用 gdb 量出：`link_map` 相对映射基准的偏移、`l_addr` 地址、`l_info[DT_SYMTAB]` 地址与 `DT_DEBUG` 条目地址、`_r_debug` 地址、`_r_debug+0x3e`、stdout 各字段偏移。
2. 用一字节写把 `l_addr` 最低字节改成 `(原低字节 + _Exit@got - write@got)` 截断后的值；验证：调用 write 后 `write@got` 仍是 PLT+6、`_Exit@got` 变成 write 地址，程序不再退出。
3. 用重复一字节写把 `_r_debug+0x3e` 附近写成 `"_IO_flush_all\0"`。
4. 把 `l_info[DT_SYMTAB]` 指针最低字节改成 `DT_DEBUG` 条目的低字节；触发一次 write，确认 `_dl_fixup` 的 `rdi`（待查符号名）为 `_r_debug+0x3e`、解析结果为 `_IO_flush_all`。
5. 用一字节写布置 stdout 的 `_flags=0xfbad3887`、`_IO_write_ptr=0xff`；再次触发刷新，从输出读取 libc 指针并计算 libc 基址。
6. 恢复 `l_info[DT_SYMTAB]` 低字节，用重复一字节写伪造 `_IO_2_1_stdout_` 的 FILE/FSOP 布局（`system` 槽、`/bin/sh`、vtable/宽数据按目标版本布置）。
7. 再指回 `DT_DEBUG` 触发 `_IO_flush_all`，执行 `system("/bin/sh")`；或按需改为 ORW。

## PoC

一字节写原语的封装与第一阶段（偏移为原文 glibc 2.35 复现环境实测值，跨版本不可直接复用）：

```python
def write(off, byte):          # 向 基准+off 写一个字节
    io.send(p64(off)); io.send(p8(byte))

def write_all(off, data):      # 逐字节写
    for i, b in enumerate(data):
        write(off + i, b)

# 1) 改 l_addr 低字节：write 的解析结果改写到 _Exit@got，write 永不绑定
write(link_map_py, (elf.got['_Exit'] - elf.got['write']) & 0xff)

# 2) 布置 stdout 与伪造符号名
write_all(stdout, p32(0xFBAD3887))
write(stdout + 0x28, 0xFF)                    # _IO_write_ptr
write_all(r_debug + 0x3E, b"_IO_flush_all\x00")

# 3) l_info[DT_SYMTAB] 低字节 -> DT_DEBUG，下一次 write 解析为 _IO_flush_all
write(l_info_symtab, 0xB8)

# 4) 刷新后读回 libc 指针
io.recv(0x60)
libc.address = u64(io.recvuntil(b"\x7f")[-6:].ljust(8, b"\x00")) - 0x21B6A0
```

```text
# 验证点（gdb）：
# - _dl_fixup 中 rel_addr = l_addr + r_offset 落在 _Exit@got
# - 改写后 _Exit@got.plt == write 的真实地址，write@got.plt 仍为 PLT 桩
# - l_info[5] 指向 DT_DEBUG 后，_dl_fixup 调用 _dl_lookup_symbol_x 的 rdi == _r_debug+0x3e
```

## 变体与关联

- **变体：回填目标任意化**。改 `l_addr` 可把任意 PLT 符号的解析结果写到任意 `r_offset` 位置；也可让某个函数永远保持未绑定，用于反复触发解析。若目标是 `_Exit`，效果是"程序不退出"；换成其它函数可延长或重排执行流。
- **变体：伪造的符号名任意化**。`_r_debug+0x3e` 处的字符串可换成 `system`、其它 libc 函数或任意已导出符号，等价于"一次延迟绑定解析劫持"。
- **关联**：[[binary-pwn-heap-house-of-blindless-link-map-dt-fini-low-byte]]（同属改 `link_map` 低字节，但那边改 `l_info[DT_FINI]`/`l_addr` 在 `exit→_dl_fini` 阶段调 `system@plt`，本卡改的是延迟绑定阶段的 `l_info[DT_SYMTAB]` 与回填地址）；[[binary-pwn-stack-gets-only-ret2dlresolve-fake-linkmap-ret2gets]] 等 ret2dlresolve 家族（伪造 reloc/dynstr 并控制 `reloc_arg`，需要栈控制；本卡借 `DT_DEBUG→_r_debug` 可写区当假 symtab，不需要栈）；[[binary-pwn-heap-house-of-banana-link-map-dl-fini]]（link_map/`_dl_fini` 链）；[[binary-pwn-setuid-got-plt-lazy-binding-hijack]]（直接 8 字节覆写 GOT 的惰性绑定利用）。FSOP 收尾见 house-of-apple / 宽字符 vtable 系列卡。
- **边界**：`link_map`/`_r_debug`/stdout 字段偏移随 glibc 版本变化（原文演示 2.35，题目原始环境 2.31），必须按目标版本重新量取；Full RELRO + `-z now` 关闭延迟绑定后 `_dl_fixup` 不再被调用，链失效；`l_addr` 平移量需能用一字节表达（否则要多写几次）；`DT_DEBUG` 条目在部分链接方式/静态二进制中可能不存在。

## 检测与防御

- **加固**：用 `-Wl,-z,relro,-z,now`（Full RELRO/BIND_NOW）关闭延迟绑定与 GOT 可写；启用 PIE；消除单字节越界写入口（本示例为 `read` 长度/偏移校验缺失）。
- **检测**：运行期 `link_map->l_addr`、`l_info`、`_r_debug` 被改写属于强异常（正常业务不会写 ld.so 数据区）；监控对 ld.so 可写段的写、`_dl_fixup` 中 `rel_addr` 落在预期 GOT 之外、`_dl_lookup_symbol_x` 的符号名指针落在 `_r_debug` 等异常区域；FSOP 收尾可结合 `_IO_list_all`/vtable 校验（glibc 2.35 起对 vtable 有范围检查，需用合法跳板）观测。
- **分析**：CTF/样本场景可先在 gdb 中核对 `_dl_fixup` 的 `l`、`reloc_arg`、`rel_addr` 与 `link_map->l_info`，确认低字节改写点；跨版本偏移差异是复现失败的首要原因。
