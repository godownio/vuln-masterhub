---
id: binary-pwn-stack-ret2dlresolve-fake-rela-dynsym-dynstr-versym-bypass
title: ret2dl-resolve：伪造 rela/dynsym/dynstr 假链让动态链接器把 system 解析进 GOT，x64 需先清 link_map+0x1c8 绕过 VERSYM
type: scenario
domain: binary
path: binary/pwn/stack
technique: ret2dlresolve-fake-rela-dynsym-dynstr-versym-bypass
tags:
- pwn
- rop
- ret2dlresolve
- plt
- got
- dynamic-linker
- dl-runtime-resolve
- x86
- x64
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:54:49+08:00'
  notes: 已对照原文与图01-09核对：PLT[0] push GOT[1]/jmp GOT[2]（图01）、.rela.plt Elf64_Rela r_info=0x100000007（图02）、.dynsym st_name=0x12（图03-04）、.dynstr puts@0x4003f8（图05）、三次跳跃（图06）、x64 0x620798 fake 链布局（图07）、x86 .rel.plt/.dynsym（图08-09）均与原文一致；VERSYM vernum 按 uint16 步进访问不可读区、泄露 GOT[1] 后清 link_map+0x1c8 的绕过、x86 r_info=(sym<<8)|7 与 leave;ret 栈迁移、两套 exp 偏移均一致。原文未标注 glibc/ELF 版本，未设 affected_versions。未验证点：未复现 exp。
url: /docs/binary/pwn/stack/binary-pwn-stack-ret2dlresolve-fake-rela-dynsym-dynstr-versym-bypass/
draft: false
kb_aliases:
- ret2dlresolve
- 三次跳跃
- fake reloc_arg
- link_map+0x1c8
- DT_VERSYM 绕过
- 无 libc 泄露 getshell
- dl_runtime_resolve 利用
---

## 一句话结论

当程序有栈溢出、Partial RELRO/延迟绑定可用、但没有 libc 泄露（或泄露后找不到对应 libc 版本）时，可以伪造一条 `.rela.plt → .dynsym → .dynstr` 假链：把 `reloc_arg` 指向可控内存中的假 `Elf64_Rela`（r_offset=目标 GOT 槽、r_info 指向假 `Elf64_Sym`），假符号的 `st_name` 指向假字符串表里的 `system`，再跳 PLT[0]；`dl_runtime_resolve`/`_dl_fixup` 会按假链解析并把 `system` 的真实地址写进目标 GOT，随后以 `/bin/sh` 为参数调用即 getshell。x64 上还需泄露 `link_map` 并把 `link_map+0x1c8`（`l_info[DT_VERSYM]`）清零，否则版本检查会访问不可读区间崩溃。

## 原理

- **PLT[0] 与解析入口**：调用某个未解析函数的 PLT 桩会 `push reloc_offset; jmp PLT[0]`；PLT[0] 再 `push [GOT+8]`（link_map）并 `jmp [GOT+16]`（`_dl_runtime_resolve`），最终进入 `_dl_fixup(link_map, reloc_arg)`。
- **_dl_fixup 的"三次跳跃"**：
  1. `reloc = JMPREL + reloc_offset(reloc_arg)`——按 reloc_arg 在 `.rela.plt`（DT_JMPREL）中定位 `Elf64_Rela`；
  2. `sym = symtab[R_SYM(reloc->r_info)]`——用 r_info 的高 32 位作索引在 `.dynsym`（DT_SYMTAB）中取 `Elf64_Sym`；
  3. `name = strtab + sym->st_name`——用符号的 `st_name` 在 `.dynstr`（DT_STRTAB）中取符号名字符串，交给 `_dl_lookup_symbol_x` 查地址。
  解析结果写入 `l_addr + reloc->r_offset`（即目标 GOT 槽），再 `elf_machine_fixup_plt` 填表并跳转执行。
- **伪造思路**：reloc_arg 只要使 `JMPREL + reloc_arg` 落在攻击者可控的 `.bss`/`.data` 即可（x64 上 reloc_arg 是 `Elf64_Rela` 索引，需按 0x18 对齐；x86 上 `.rel.plt` 条目 0x10 字节、reloc_arg 用字节偏移）。假 Rela 的 `r_offset` 选任意可写 GOT 槽（原文选 read@got），`r_info = (假符号索引<<32) | 7`（R_X86_64_JUMP_SLOT）；假 Sym 的 `st_name` 指向假字符串表中的 `system`，`st_info=0x12`（GLOBAL|FUNC）。
- **x64 的 VERSYM 坑**：`_dl_fixup` 会执行 `vernum[R_SYM(r_info)] & 0x7fff` 再取 `l_versions[ndx]`。假链在 .bss/.data 时符号索引很大，而 `vernum` 是 uint16 数组、索引按 2 字节步进（symtab 按 0x18 步进），会访问 0x400000–0x600000 的不可读区间导致崩溃。解决办法：泄露 `link_map`（GOT[1] 即 `0x620008` 处可读），把 `link_map+0x1c8`（`l_info[VERSYMIDX(DT_VERSYM)]`）清零，使 `l_info[DT_VERSYM] == NULL` 跳过版本检查。
- **x86 差异**：JMPREL 对应 `.rel.plt`（`Elf32_Rel`，0x10 字节，无 addend），`r_info = (sym_off<<8) | 7`；reloc_arg 用字节偏移。原文 x86 用例通过 `leave; ret` 栈迁移到 bss 上的假栈，再跳 PLT[0]。
- **为什么成立**：动态链接器完全信任 link_map 里的节表指针与 reloc_arg 指定的重定位数据，没有来源校验；只要这些数据可被攻击者写入，符号解析结果就由攻击者决定。

## 触发条件

- 存在栈溢出可控返回地址（或任意栈迁移能力）。
- Partial RELRO（GOT 可写）且延迟绑定开启（未 BIND_NOW/Full RELRO）；目标函数 GOT 槽尚未解析或可被重新解析。
- 有一段可写且可读的可控内存（.bss/.data）用于放假链，并能通过 read/输入写入。
- x64 需要能泄露 `link_map`（读 GOT[1]）以清零 `+0x1c8`；x86 通常无此步骤。

## 利用步骤

1. 泄露 `link_map`：用 pop rdi 把 `GOT[1]`（如 0x620008）作为参数调用 puts_plt，读回 link_map 地址。
2. 计算假链布局：在 .data/.bss 选对齐地址 base，`reloc_arg=(base-rel_plt)/0x18`、`dynsym_off=(base+0x18-dynsym)/0x18`、`system_off=base+0x30-dynstr`、`bin_sh=base+0x38`。
3. 构造假 Rela（r_offset=目标 GOT 槽、r_info=(dynsym_off<<32)|7、addend=0）、假 Sym（st_name=system_off、st_info=0x12）、字符串 `"system\0"` 与 `"/bin/sh\0"`，通过 read 写到 base。
4. 用 read 向 `link_map+0x1c0` 写 0x20 字节 0（覆盖 +0x1c8 的 DT_VERSYM 指针）。
5. 布置调用：`pop rdi; bin_sh; plt0; reloc_arg`（plt0 后栈上紧跟的 reloc_arg 被解析器当作参数），解析出的 system 被写入目标 GOT 并以 `/bin/sh` 调用。
6. x86 版：按 `.rel.plt`/`Elf32_Rel` 调整结构，必要时用 `leave;ret` 把栈迁到 bss 假栈。

## PoC

```python
# 精简自原文 x64 exp（pwntools），关键计算与调用顺序
base_addr = 0x620789
align = 0x18 - (base_addr - rel_plt_addr) % 0x18
base_addr += align                              # 0x620798，按 Elf64_Rela 0x18 对齐
reloc_arg  = (base_addr - rel_plt_addr) / 0x18  # fake Rela 索引
dynsym_off = (base_addr + 0x18 - dynsym_addr) / 0x18
system_off = base_addr + 0x30 - dynstr_addr
bin_sh_addr = base_addr + 0x38

# 1) 泄露 link_map：puts(GOT[1])
payload = p64(0) + p64(pop_rdi) + p64(link_map_ptr) + p64(puts_plt) + p64(start)
# 2) 清零 link_map+0x1c8 并读入 fake 链到 .data
payload2 = ... + p64(pop_rdi) + p64(link_map_addr + 0x1c0) + p64(read_func)   # 写 0x20 个 0
payload2 += ... + p64(pop_rdi) + p64(base_addr - 0x8) + p64(read_func)        # 读 fake 链
payload2 += p64(pop_rdi) + p64(bin_sh_addr) + p64(plt_addr) + p64(reloc_arg)  # 调 PLT[0]
# 3) fake 链内容：Rela + Sym + "system" + "/bin/sh"
payload3 = p64(read_got) + p32(0x7) + p32(dynsym_off)   # r_offset + r_info
payload3 += p64(0)                                      # r_addend
payload3 += p32(system_off) + p32(0x12) + p64(0)*2      # st_name + st_info + st_value/st_size
payload3 += b'system\x00\x00' + b'/bin/sh\x00'
```

## 变体与关联

- pwntools 的 `Ret2dlresolvePayload` 可自动生成假链与对齐计算，原理相同；本例手工计算便于理解偏移。
- 与库内 `binary-pwn-libc-got-dl-runtime-resolve-onegadget-dlopen`（改 libc 内 `_dl_runtime_resolve` 槽）不同：本卡伪造的是重定位数据结构，不依赖 libc 地址。
- Full RELRO/BIND_NOW 下所有 PLT 已解析、GOT 只读，该手法失效；glibc 新版本对符号表/重定位的校验增强时也需重新核对 `_dl_fixup` 实现。

## 检测与防御

- 编译时启用 Full RELRO（`-Wl,-z,relro,-z,now`），使 GOT 只读且无延迟绑定。
- 开启 PIE/ASLR，降低 .bss/.data 地址可预测性；栈保护/CFI 限制返回地址劫持。
- 监控异常：PLT[0] 被直接调用、reloc_arg 指向非 .rela.plt 区域、link_map 被写入等（可在调试器/沙箱中检测）。
