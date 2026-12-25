---
id: binary-pwn-stack-ret2dlresolve-st-other-libc-gadget-onegadget
title: ret2dlresolve 不泄露 libc 基址执行任意 libc gadget/one_gadget：st_other 非 0 走 l_addr+st_value 分支，以已解析 GOT 槽当假 link_map（32/64 位）
type: scenario
domain: binary
path: binary/pwn/stack
technique: ret2dlresolve-st-other-libc-gadget
tags:
- pwn
- stack
- rop
- ret2dlresolve
- dl-fixup
- one-gadget
- libc-gadget
- st-other
- link-map
- elf32
- elf64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1297
  verified_at: '2026-12-15T08:03:58+08:00'
  notes: 已对照原文核对：_dl_fixup st_other 非 0 走 l_addr+st_value 分支、用 __libc_start_main@got 当假 link_map、32 位 0x8fa05-0x18540=0x774C5 与 64 位 0x8eb46-0x20740=0x6E406、link_map+0x34/0x38/0x7c 与 0x68/0x70/0xf8、64 位清 link_map+0x1c8、r_offset 取 libc .bss 差、one_gadget 0xf1147 及 5 张图（含图 04 EIP=0xf75aea05、图 05 RIP=0x7fa097b57b46）均与原文一致；原文为 libc-2.23 环境示例，未设版本；未实测
url: /docs/binary/pwn/stack/binary-pwn-stack-ret2dlresolve-st-other-libc-gadget-onegadget/
draft: false
kb_aliases:
- dl_resolve 执行 one_gadget
- ret2dlresolve 不泄露地址
- st_other 非 0 分支
- DL_FIXUP_MAKE_VALUE l_addr+st_value
- 以 __libc_start_main GOT 当假 link_map
- link_map 0x34 0x38 0x7c
- link_map 0x68 0x70 0xf8
- dl_resolve 任意 libc gadget
---

## 一句话结论

`_dl_fixup` 在按符号名解析之前有一个分支：若 `Elf_Sym.st_other` 非 0（visibility 非默认），就直接 `value = DL_FIXUP_MAKE_VALUE(l, l->l_addr + sym->st_value)`，跳过符号名查找。利用这一点，把假 `Elf_Sym` 的 `st_other` 置非 0（32 位 `p32(0x112)` → st_info=0x12、st_other=1；64 位 `p32(0)+p32(0x112)+p64(fake_st_value)+p64(0)`），令 `st_value = gadget_offset − __libc_start_main_offset`，再把 `link_map` 指针指向 `__libc_start_main@got`（GOT 槽内容正好是已解析的 libc 运行时地址，即假 `l_addr`）—— `l_addr + st_value` 中的 libc 基址相互抵消，得到 `libc_base + gadget_offset`，从而在不泄露 libc 基址的情况下跳到 libc-2.23 内任意 gadget（如 32 位 0x8fa05 / 64 位 0x8eb46），把偏移换成 one_gadget（如 64 位 0xf1147）即可 get shell。

## 原理

- **st_other 分支**（glibc-2.23 `elf/dl-runtime.c::_dl_fixup`）：
  ```c
  if (__builtin_expect (ELFW(ST_VISIBILITY) (sym->st_other), 0) == 0) {
      /* 正常：用 strtab + sym->st_name 调 _dl_lookup_symbol_x 查符号名 */
      result = _dl_lookup_symbol_x (strtab + sym->st_name, l, &sym, l->l_scope, ...);
      value = DL_FIXUP_MAKE_VALUE (result, SYMBOL_ADDRESS (result, sym, false));
  } else {
      /* 分支：不查符号，直接用 link_map 的 l_addr + sym->st_value */
      value = DL_FIXUP_MAKE_VALUE (l, l->l_addr + sym->st_value);
      result = l;
  }
  ```
  `_dl_fixup(struct link_map *l, ElfW(Word) reloc_arg)` 先由 `reloc_arg` 定位 `reloc`、再由 `reloc->r_info` 取 `sym`；`st_other` 非 0 时不查 dynstr/libc 符号表，地址直接由 `l_addr + st_value` 算。
- **用 GOT 槽当 l_addr**：`struct link_map` 第一个成员就是 `l_addr`（main 的 link_map 中为 0，图 01 可见 `l_addr = 0`）。把假 `link_map` 地址取为 `elf.got['__libc_start_main']`，该 GOT 槽已被动态链接器填成 `__libc_start_main` 的运行时地址，于是 `l_addr = libc_base + offset(__libc_start_main)`；再令 `st_value = gadget_offset − offset(__libc_start_main)`（如 32 位 `0x8fa05 - 0x18540 = 0x774C5`，64 位 `0x8eb46 - 0x20740 = 0x6E406`），相加即 `libc_base + gadget_offset` —— 基址对消，不需要泄露 libc。
- **伪造 sym 结构**：
  - 32 位：正常 read 的 `Elf32_Sym` 为 `p32(st_name)+p32(st_value)+p32(st_size)+p32(st_info|st_other|st_shndx)`；正常项末 4 字节是 `p32(0x12)`（st_other=0）。gadget 版写成 `fake_sym = p32(0) + p32(fake_st_value) + p32(0) + p32(0x112)`（st_other=1，图 02/03 对比结构字段）。
  - 64 位：`Elf64_Sym` 为 `{st_name(4), st_info(1), st_other(1), st_shndx(2), st_value(8), st_size(8)}`，写成 `fake_sym = p32(0) + p32(0x112) + p64(fake_st_value) + p64(0)`。
- **怎么伪造 link_map 引用的 3 个表指针**：`_dl_fixup` 从 `link_map` 的 `l_info[]` 取 `DT_STRTAB/DT_SYMTAB/DT_JMPREL`：
  - 32 位偏移 **+0x34 / +0x38 / +0x7c**；64 位偏移 **+0x68 / +0x70 / +0xf8**（原文追踪结论：`[val_0x34+4]==STRTAB`、`[val_0x38+4]==SYMTAB`、`[val_0x7c+4]==JMPREL`，64 位同理 `val_0x68/val_0x70/val_0xf8`）。
  - **方法 1（3 个值不变）**：`x/100xw` 真实 link_map（32 位 `GOT[4]` / 64 位 `GOT[8]`，原文按 .got.plt 字节偏移记法，即 .got.plt+4 / +8 的 link_map 槽）看这 3 个偏移处的原值，用 `read` 把这些值复制写到假 link_map 的对应偏移。
  - **方法 2（3 个值构造）**：令 `val_0x34=val_0x38=val_0x7c=base_stage+80-4` 且 `[base_stage+80]=base_stage`（64 位 `val_0x68=val_0x70=val_0xf8=base_stage+0xc0-8`，`[0xc0]=base_stage`），让 3 处 D_PTR 读出的表基址都等于 `base_stage`，bss 布局更省。
- **64 位特有**：`_dl_fixup` 会读 `l->l_info[VERSYMIDX (DT_VERSYM)]` 做版本数组 `vernum[R_SYM(reloc->r_info)]` 查找；假符号索引过大会越界读版本表而崩，所以先把 **`link_map+0x1c8` 置 NULL**（先泄露 link_map 地址/`GOT[8]`，再 `*(link_map+0x1c8)=0`）。另外 64 位 `reloc_arg` 是**数组下标**（`Elf64_Rela` 24 字节，`r_info = (sym_index<<32)|7`）而不是 32 位的字节偏移；`_dl_runtime_resolve` 的两个参数仍由栈传入（寄存器留给被解析函数的参数）。
- **r_offset 必须可写**：`_dl_fixup` 最后 `rel_addr = l->l_addr + reloc->r_offset`，再把 value 写回该地址（`elf_machine_fixup_plt`）。`l_addr` 在此是 `libc_start_main` 地址，所以取 `r_offset = libc['.bss'] − libc.symbols['__libc_start_main']`，让写回落在 libc 可写的 `.bss`。
- **执行 one_gadget**：把 `0x8fa05`（32 位）/`0x8eb46`（64 位）换成同 libc 的 one_gadget 偏移（原文用 libc-2.23 x64 的 `0xf1147`）即可；GDB 命中 gadget 时寄存器状态如图 04（32 位，`EIP=0xf75aea05`，`EDI/ECX=0x804a840` 指向 payload）与图 05（64 位，`RIP=0x7fa097b57b46`，`RDI=0x601910` 指向 `/bin/sh`，`R10=link_map` 为 `__libc_start_main@got`）。

## 触发条件

- 32/64 位 ELF、存在栈溢出可控返回地址与写入已知可写段（`.bss`）的能力；Partial RELRO 或 No RELRO（需要能走 PLT0/`_dl_runtime_resolve` 并控制 `reloc_arg`）。
- 程序不泄露 libc、也无需输出：利用已知目标 libc 中 `gadget 与 __libc_start_main 的偏移差` 计算 `st_value`（需知道目标 libc 版本，如 libc-2.23）。
- `__libc_start_main@got` 在触发前已被解析（通常 main 返回路径启动时已解析）；假结构所需 bss 空间足够。
- 选用的 one_gadget 约束（寄存器/栈）在跳转时满足；否则先跳普通 gadget 或调整 ROP。

## 利用步骤

1. 常规 32/64 位 ret2dlresolve 第一阶段：ROP `read(0, bss_stage, ...)` 把伪造结构读到 bss 并栈迁移过去。
2. 构造假 reloc + 假 sym（`st_other` 非 0）：
   - 32 位：`r_info=(sym_index<<8)|7`；`fake_sym=p32(0)+p32(fake_st_value)+p32(0)+p32(0x112)`；`fake_st_value=gadget−__libc_start_main`。
   - 64 位：`r_info=(sym_index<<32)|7`；`fake_sym=p32(0)+p32(0x112)+p64(fake_st_value)+p64(0)`。
3. 令 `link_map` 指向 `__libc_start_main@got`，并修补该 link_map 的 3 个 l_info 槽：32 位 +0x34/+0x38/+0x7c，64 位 +0x68/+0x70/+0xf8（方法1 复制真实 link_map 原值；方法2 全部指向 base_stage 的共享 D_PTR）。
4. 64 位：先把 `link_map+0x1c8` 写 0（泄露 link_map 地址/`GOT[8]` 后），避免 VERSYM 越界；并设 `r_offset = libc['.bss'] − libc.symbols['__libc_start_main']` 保证可写。
5. 以伪造的 `reloc_arg` 调 PLT0（或 `_dl_runtime_resolve`），`_dl_fixup` 在 st_other 分支算出 `l_addr+st_value = gadget` 并跳过去；GDB 验证 EIP/RIP 落点。
6. 把 gadget 偏移换成 one_gadget 偏移（满足约束）get shell，或换成 `system` 偏移配合 rdi 指向 `/bin/sh`；也可继续 ROP 读 flag。

## PoC

```python
# 32 位（原文 stage6_libc1.py / stage6_libc2.py 的 fake_sym 部分，libc-2.23）
fake_st_value = 0x8fa05 - libc.symbols['__libc_start_main']   # 0x774C5
fake_sym = p32(0) + p32(fake_st_value) + p32(0) + p32(0x112)   # st_other=1（正常项是 p32(0x12)）
fake_link_map = elf.got['__libc_start_main']                   # 0x0804A018
# link_map+0x34/0x38/0x7c 三处指向 STRTAB/SYMTAB/JMPREL
# 方法2: val_0x34=val_0x38=val_0x7c=base_stage+80-4; [base_stage+80]=base_stage
```

```python
# 64 位（原文 stage6_libc1_64.py / stage6_libc2_64.py，libc-2.23）
fake_st_value = 0x8eb46 - libc.symbols['__libc_start_main']   # 0x6E406
fake_sym = p32(0) + p32(0x112) + p64(fake_st_value) + p64(0)   # Elf64_Sym: st_name, st_info|st_other|st_shndx, st_value, st_size
fake_link_map = elf.got['__libc_start_main']                   # 0x601038
# link_map+0x68/0x70/0xf8 三处指向 STRTAB/SYMTAB/JMPREL
# 方法2: val_0x68=val_0x70=val_0xf8=base_stage+0xc0-8; [0xc0]=base_stage
# 64 位还需: *(link_map+0x1c8)=0（VERSYM 置空）
#          r_offset = libc['.bss'] - libc.symbols['__libc_start_main']（写回地址可写）
# one_gadget 版: 把 0x8eb46 换成 libc-2.23 x64 one_gadget 0xf1147（需满足其约束）
```

```python
# 32/64 标准阶段结构（原文 stage6_original.py 模板要点）
# 32 位: Elf32_Rel{r_offset, r_info=sym_index<<8|7};  Elf32_Sym 16 字节
# 64 位: Elf64_Rela{r_offset, r_info=sym_index<<32|7, r_addend=0}; Elf64_Sym 24 字节
# 调用 _dl_runtime_resolve 时参数经栈传（栈顶 reloc_arg），寄存器留作被调函数参数
```

## 变体与关联

- 同族既有卡：[[binary-pwn-stack-ret2dlresolve-partial-relro-32-fake-reloc]]（32 位假 reloc/sym 解析 system）、[[binary-pwn-stack-ret2dlresolve-partial-relro-64-fake-reloc]]（64 位假 Rela/Sym 解析 system）、[[binary-pwn-stack-ret2dlresolve-partial-relro-64-fake-linkmap]]（64 位假 link_map，亦提 st_other 分支求 system，但布局是 bss 假 link_map + DT_SYMTAB 指到 GOT-8；本卡是以 `__libc_start_main@got` 自身当 link_map 并在原地补 l_info 指针，目标换成任意 libc gadget/one_gadget，且给出 32 位对应做法）、[[binary-pwn-stack-ret2dlresolve-fake-rela-dynsym-dynstr-versym-bypass]]（x64 先清 link_map+0x1c8）。
- 变体：st_value 换成 `system − __libc_start_main` 并让 rdi 指 `/bin/sh`；换成 one_gadget（注意约束）；`l_addr` 也可换成其它已解析 GOT 槽（如 write/read）做基点；用 roputils 的 `dl_resolve_call/dl_resolve_data` 生成标准结构后再改 `st_other/st_value`。
- 关联：[[binary-pwn-rop-magic-gadget-csu-bss-write-orw-no-libc-leak]]（不泄露 libc 的另一种路线）；[[binary-pwn-rop-brop-blind-stop-gadget-plt-dump-libc]]（无回显时的替代泄露路线）。

## 检测与防御

- 防御：Full RELRO + `-Wl,-z,now` 直接关闭延迟绑定/只读 GOT，让 ret2dlresolve 失效；PIE 隐藏 bss/GOT 地址提高伪造结构落点难度；seccomp 限制 execve。
- 检测：`.got.plt` 中 link_map 槽被改、`.bss` 出现伪造 `Elf32_Sym/Elf64_Sym`（st_other 非 0 且 st_value 为 libc 内偏移差）与 `Elf_Rel(a)` 结构、`_dl_fixup` 的 link_map 参数指向 GOT 区等运行期异常；canary/NX/栈保护减少栈溢出入口。
- 边界：依赖目标 libc 版本（偏移差与 gadget/one_gadget 偏移需一致）；one_gadget 约束不满足时跳转会失败，需换 gadget 或先摆好寄存器；glibc 更高版本 `_dl_fixup` 细节可能变化。
