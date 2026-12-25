---
id: code-analysis-reverse-linux-elf-parasite-position-independent-syscall-design
title: ELF 病毒寄生代码独立化：IP 相对自定位（get_eip 取址）与 -nostdlib 编译、int 0x80 系统调用宏替代 libc、字符串放栈上避免 .rodata 引用，入口指向寄生代码后 push imm32;ret 回跳原入口
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: elf-parasite-position-independent-syscall-design
tags:
- code-analysis
- reverse
- linux
- elf
- virus
- position-independent
- nostdlib
- syscall
- shellcode
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:41:30+08:00'
  notes: 已对照原文（第 2 章 2.2 独立寄生代码/字符串存储/控制流转交、第 4 章 syscall0-6 宏、第 5 章病毒源码的 get_eip/-nostdlib/_start 包装/push imm32;ret 回跳）核对：IP 相对 / call-pop 自定位、-nostdlib 或 -fpic -pie、栈数组或 -N 合并段、int 0x80 宏（6 参经栈）、.ctors/.init_array 转交、address_of_main=get_eip()-((char*)&foobar-(char*)&real_start)、parasite_size 加 7、jmp_code=68 old_e_entry LE32 c3、_start pusha/call do_main/popa/jmp myend 均与原文一致；3 张 readelf 截图复核无误。grep 确认卡内无作者名/书名/站点名（原文作者与书名仅存 staging notes）。dedup 仅自身自比，余为 related（既有 3 张 ELF 感染算法卡，非同链）。skipped 的 LPV 实现草稿按 text 填充同算法 merge 拒绝合理（与既有 Silvio 卡同链，其自定位/-nostdlib/回跳已并入本卡），草稿在 ingest/rejected/drafts/20261221-083612-… 中。cve []、无 affected_versions 正确。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-elf-parasite-position-independent-syscall-design/
draft: false
kb_aliases:
- ELF 寄生虫代码 位置无关
- 病毒寄生代码 -nostdlib
- int 0x80 系统调用宏 syscall0-6
- get_eip 自定位
- 寄生代码 回跳原入口 push imm32 ret
- .ctors init_array 控制流转交
---

## 一句话结论

编写/分析 ELF 病毒寄生代码时，因为它会被注入到每次不同的地址且不能依赖动态链接器：用 IP 相对代码或 call/pop 自定位取运行地址、用 `-nostdlib`（或 `-fpic -pie`）编译，字符串存栈上或 `-N` 合并段，用 `int 0x80` 系统调用宏替代 libc 调用；控制流可改 e_entry 指向寄生代码（易暴露），或借 `.ctors`/`.init_array` 的函数指针更隐蔽地转入，寄生代码执行完用 `push imm32(old_e_entry); ret` 跳回原入口。

## 原理

- **地址会变，绝对地址失效**：感染位置每次不同，编译器为 `const char *name = "elfvirus"` 生成的 .rodata 地址引用注入后不再有效 → 寄生代码必须能动态算出自身地址（IP 相对寻址；call/pop 取 EIP 后按相对偏移换算）。
- **不能依赖 libc**：寄生代码要独立于宿主和外部库 → 用内联汇编 `int 0x80` 系统调用封装（syscall0~syscall6，按传入参数个数选用 eax 系统调用号 + ebx/ecx/edx/esi/edi；6 个参数时经栈传），覆盖 open/getdents/read/write/lseek/stat/rename/exit 等；GCC 用 `-nostdlib`（或 `-fpic -pie`）编译成位置无关、无外部依赖的代码。
- **字符串存储**：除了栈数组（`char name[] = {'e',...}`）外，也可用 `gcc -N` 把 text 与 data 合并为同一 RWX 段，让 .rodata 字符串随整段注入（代价是体积变大）。
- **控制流转交**：直接改 ELF 入口点最直接但位置容易暴露；更谨慎的是在 `.ctors`/`.init_array`（存放构造函数指针的节）上插分支或改写函数指针，让程序在 main 之前进入寄生代码。
- **回跳与寄存器保全**：典型形态 `_start: pusha; call do_main; popa; jmp myend`，寄生虫尾部放 `68 <old_e_entry 4 字节> c3`（push imm32; ret）跳回原入口，宿主继续正常执行（对应感染算法见关联卡）。

## 触发条件

- 需要向 ELF 可执行文件注入寄生代码并让其独立运行（病毒/后门/感染样本分析）；
- 注入地址不确定、宿主为 32 位 Linux（int 0x80 约定）或相应系统调用 ABI 的架构；
- 编译期可用 gcc 的 `-nostdlib`/`-fpic`/`-pie`/`-N` 选项。

## 利用步骤

1. 用 `-nostdlib` 编译寄生代码，避免 libc 符号引用与重定位。
2. 自定位：`call foobar; foobar: pop eax` 取 EIP，配合符号相对偏移算出入口与函数地址（如 `address_of_main = get_eip() - (&foobar - &real_start)`），寄生体大小用尾符号减首符号得到。
3. 需要字符串时用栈数组而非 `char *` 常量指针。
4. 系统调用用 `int 0x80` 宏（`__NR_xxx` + eax，参数 ebx/ecx/edx…）。
5. 转交控制流：把 e_entry 指向寄生代码（感染算法见关联卡），或在 `.ctors`/`.init_array` 写函数指针。
6. 寄生虫末尾放 `push imm32(old_e_entry); ret` 跳回原入口，宿主照常运行。

## PoC

```c
// 自定位取 EIP（x86）
unsigned long get_eip(void) {
  __asm__("call foobar\n" ".globl foobar\n" "foobar:\n" "pop %eax");
}
// address_of_main = get_eip() - ((char *)&foobar - (char *)&real_start);
// parasite_size   = (char *)&myend - (char *)&real_start + 7;  // 7 字节回跳代码

// 无 libc 系统调用宏（以 syscall1 为例）
#define __syscall1(type,name,type1,arg1) \
type name(type1 arg1) { long __res; \
__asm__ volatile ("int $0x80" : "=a"(__res) : "0"(__NR_##name),"b"((long)(arg1))); \
return (type)__res; }

// 入口包装
_start() { __asm__(".globl real_start\nreal_start:\npusha\ncall do_main\npopa\njmp myend\n"); }
```

回跳代码（写入寄生代码尾部，旧入口 patch 在 imm32 处）：`\x68 <old_e_entry LE32> \xc3`。

## 变体与关联

- 注入与布局算法：[[code-analysis-reverse-linux-elf-text-padding-silvio-page-shift-parasite-infection]]（text 段尾填充）、[[code-analysis-reverse-linux-elf-reverse-text-segment-parasite-infection]]、[[code-analysis-reverse-linux-elf-data-segment-parasite-infection]]。
- 自传播实现在这些设计上加了 getdents 目录扫描、magic 感染标记等（见同类样本分析）。
- 变体：字符串也可 `gcc -N` 合并段随整段注入；控制流可用 `.ctors`/`.init_array` 指针而非 e_entry。
- 关联：[[binary-pwn-fini-array-hijack-bss-shellcode]]（fini_array 函数指针劫持同类）。

## 检测与防御

- 检测：ELF 入口落在非 .text 首部、`.init_array`/`.ctors` 出现非预期指针、段权限 RWX 化（-N 产物）；文件内出现 int 0x80 系统调用桩与自定位 call/pop 序列。
- 防御：代码签名/完整性校验（IMA/EVM）、W^X 与 NX、只读挂载、检查 ELF 段/节/入口一致性。
