---
id: binary-pwn-static-elf-relro-aslr-missing-got-plt-writable
title: 静态链接 ELF 的缓解缺口：无动态链接器使 GNU_RELRO 不生效、ET_EXEC 无 ASLR，.got.plt 仍可写可劫持（checksec 误报 Partial RELRO）
type: scenario
domain: binary
path: binary/pwn
technique: static-elf-no-relro-no-aslr-got-plt-writable
tags:
- pwn
- elf
- static-linking
- relro
- aslr
- got
- pt-interp
- mitigation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:48:46+08:00'
  notes: 已对照原文核对：readelf 程序头/段映射、gdb watchpoint 数值（0x6d0018→0x43f600、0x6d0020→0x436da0）、checksec 误报 Partial RELRO、binfmt_elf.c 行 916/941（仅 ET_DYN 加 load_bias）、-static -pie 报错均与原文一致；domain/path 为 binary；原文未写受影响版本，无 CVE；未执行 PoC（原文为研究+缓解原型，无完整利用链）。
url: /docs/binary/pwn/binary-pwn-static-elf-relro-aslr-missing-got-plt-writable/
draft: false
kb_aliases:
- 静态链接无 RELRO
- 静态链接无 ASLR
- static binary got.plt 可写
- checksec 误报 Partial RELRO
- 静态 ELF 攻击面
- GNU_RELRO 不生效
---

## 一句话结论

`gcc -static` 出来的 ELF 看似有 `PT_GNU_RELRO` 段（checksec 会报 Partial RELRO），但静态链接没有 `PT_INTERP`/动态链接器，没人按 RELRO 去 `mprotect` 数据段 → RELRO 实际不生效；同时静态链接只能产出 `ET_EXEC`（内核只对 `ET_DYN` 加随机 load_bias）→ ASLR 也不生效。两重“保护缺失”之外，静态 glibc 仍保留 `.got.plt` 并在启动时（`generic_start_main`）把它改写成最优 libc IFUNC 例程的指针表——它是**可写且被实际调用**的函数指针表，静态二进制的攻击面（GOT 劫持等）与动态链接几乎相同。

## 原理

- **RELRO 由谁落实**：动态链接器（ld.so）加载时按 `PT_GNU_RELRO` 段把 `.init_array`、`.fini_array`、`.jcr`、`.dynamic`、`.got`、`.got.plt` 所在页 `mprotect(PROT_READ)`。静态链接 ELF 没有 `PT_INTERP`（`readelf -l` 无 INTERP 行）、没有 `.dynamic` 段，链接脚本虽生成 `GNU_RELRO` 程序头（与数据段同 `p_vaddr`/`p_offset`，`p_memsz` 约 0x148 起），但运行时无人消费 → 数据段整体仍是 RW。
- **checksec 误报**：checksec.sh 以“存在 GNU_RELRO 段 + 找不到 `DT_BIND_NOW`（静态二进制没有 dynamic 段）”判为 Partial RELRO——对静态链接而言这个结果没有意义。
- **.got.plt 在静态 glibc 里仍活跃**：glibc 初始化 `generic_start_main()`（`__libc_start_main` 内部）在 main 之前会重定位 `.got`/`.got.plt` 中的 libc 例程条目，按 CPU 特性把它们改写为最优 IFUNC 实现（gdb hardware watchpoint 可见：`.got.plt` 的 strcpy 槽 0x6d0018 从 4195062（0x4002f6）被改成 `__strcpy_sse2_unaligned` 0x43f600，memmove 槽 0x6d0020 从 4195078（0x400306）被改成 `__memmove_avx_unaligned` 0x436da0）。因此 `.got.plt` 是静态二进制里**被实际调用、可被改写**的函数指针表：拿到任意写后可直接 GOT 覆写（改成 system / one_gadget 等），与动态链接时代的老打法一致。
- **.init_array/.fini_array 在 glibc 静态链接中不被使用**（原文引 @ulexec 指出）；`.ctors/.dtors` 旧称、`SHT_INIT_ARRAY/SHT_FINI_ARRAY`。静态链接里真正活跃的是 `.got.plt`。
- **ASLR 为什么也不生效**：内核 `fs/binfmt_elf.c` 仅在 `e_type == ET_DYN` 时计算 `load_bias = ELF_ET_DYN_BASE - vaddr` 并加 `arch_mmap_rnd()` 随机化；`-static` 只能产 `ET_EXEC`（`gcc -static -pie` 报错：`crtbeginT.o: relocation R_X86_64_32 against __TMC_END__ can not be used when making a shared object`）→ 代码/数据地址固定（0x400000 起）。
- **附带事实**：静态 ELF 数据段开头是 `.tdata`（TLS），即便在启动后想把数据段前 4KB mprotect 成只读，也会把 TLS 一起打挂（多线程程序）；这也是“原生 RELRO 不可用”的结构性原因之一。
- **结论（攻击者视角）**：静态链接二进制 = 无 PIE（地址固定，无需泄基址）+ 无 RELRO（.got.plt 可写，可做 GOT 劫持）+ 仍存在 .got.plt/IFUNC 指针表与（部分样本的）`.fini_array` 等可中毒点；与动态链接二进制的攻击面（共享库注入、Dtors 中毒、GOT.PLT 中毒）基本相同。

## 触发条件

- 目标为静态链接 ELF：`readelf -h` 为 `EXEC`、`readelf -l` 无 `PT_INTERP`、`readelf -d` 无 dynamic 段。
- 出现 `.got.plt` 段（静态 glibc 的 libc 例程指针表）或在数据段内可寻址（固定的绝对地址）。
- 存在任意写/溢出等原语可覆盖 `.got.plt` 条目（或在 main 之后可写）。
- 注意写入时机：`generic_start_main` 会在 main 之前重写 `.got.plt` 的 IFUNC 槽，过早写入会被覆盖，应在 main 之后触发劫持。

## 利用步骤

1. `readelf -h ./bin | grep Type`（EXEC）、`readelf -l ./bin | grep -E "INTERP|GNU_RELRO"`（无 INTERP 说明无动态链接器）、`readelf -S ./bin | grep -E "\.got|\.fini_array"` 确认 `.got.plt` 存在。
2. 因为 ET_EXEC，代码与数据地址固定：直接按 0x400000 基址计算 `.got.plt`/函数地址，不用先泄 PIE 基址。
3. 用任意写原语覆写 `.got.plt` 中被调用的 libc 例程槽（如 strcpy/memmove 等 IFUNC 例程）为目标函数（system/one_gadget），再触发该例程调用。
4. 若同时想动 `.fini_array`：静态 glibc 默认不使用 init/fini_array，但原文提到部分静态二进制仍受 Dtors 中毒影响——先用 gdb/readelf 确认实际是否被调用。
5. 若需判断“有多少保护没了”：别信 checksec 的 Partial RELRO 结论，以 `PT_INTERP`/`ET_DYN` 是否存在为准。

## PoC

无完整 PoC（原文为研究与缓解原型）。验证命令：

```bash
# 静态 ELF：ET_EXEC、无 PT_INTERP、有 GNU_RELRO 段（但无动态链接器落实）
readelf -h ./test | grep Type          # EXEC (Executable file)
readelf -l ./test | grep -E "INTERP|GNU_RELRO|LOAD"
readelf -d ./test | head -3            # There is no dynamic section in this file.
readelf -S ./test | grep -E "\.got|init_array|fini_array"

# 启动后数据段整体 RW（RELRO 未生效），.got.plt 在可写段
./test & cat /proc/$(pidof test)/maps | grep test
# 00400000-004cc000 r-xp  test
# 006cc000-006cf000 rw-p  test   ← 数据段全 RW（无 r--p 的 RELRO 页）
```

gdb 验证启动时 `.got.plt` 被 IFUNC 重写：`x/gx 0x6d0018` 后 `watch *0x6d0018`，run 后见 `generic_start_main` 写入 `__strcpy_sse2_unaligned`。

## 变体与关联

- 关联：[[binary-pwn-libc-got-plt-hijack-full-relro-bypass]]（Full RELRO 下改写 libc 自身 .got.plt 绕过；本卡是静态链接下 RELRO 根本未生效）。
- 关联：[[binary-pwn-setuid-got-plt-lazy-binding-hijack]]（动态链接 setuid 的 GOT/PLT 惰性绑定劫持）、[[binary-pwn-fini-array-hijack-bss-shellcode]]（fini_array 劫持）。
- 关联：[[binary-pwn-elf-copy-relocation-writable-security-state]]（ELF 重定位/RELRO 边界相关）、[[code-analysis-reverse-linux-elf-note-ifunc-policy-tamper]]、[[code-analysis-reverse-linux-ifunc-symbol-hijack-resolver]]（IFUNC 指针表相关）。
- 变体/防御原型：原文的 RelroS（注入 enable_relro，在 generic_start_main 完成重定位后、main 前 mprotect RELRO 区）与 static_to_dyn（把 ET_EXEC 改为 ET_DYN + -fPIC 重新编译以吃 ASLR）；或 `-static-pie` 新工具链 / dietlibc。
- 边界：要真正让静态二进制有 RELRO，需 mprotect 数据段前 PAGE 对齐部分，但 `.tdata`（TLS）在数据段开头会造成多线程程序异常——需要改链接脚本或 glibc 修复（`_dl_protect_relro` 在静态链接下从未被调用）。

## 检测与防御

- 分析/审计：不要用 checksec 的 Partial RELRO 结果判断静态二进制；用 `readelf -l` 看 `PT_INTERP` 是否存在、`readelf -h` 看 `EXEC/ET_DYN`。
- 防御（构建侧）：敏感程序（如 sshd 等以 root 运行）不要 `-static`，应编译为 PIE 并开全保护；需要静态时用 `-static-pie`（新工具链）或 -fPIC + dietlibc + static_to_dyn 方案。
- 防御（加固原型）：RelroS 类注入在 main 前 mprotect RELRO 区；或等 glibc 调用 `_dl_protect_relro`。
- 检测：静态 ELF 的 `.got.plt` 被改写成非 IFUNC 目标地址（如 system/one_gadget）；启动脚本/运行期对 ELF 数据段写入异常的监控。
