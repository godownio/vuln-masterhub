---
id: code-analysis-reverse-linux-elf-data-segment-parasite-infection
title: ELF data 段感染寄生：寄生代码追加到 DATA 段尾（.bss 前），e_entry 指过去、DATA 的 p_filesz/p_memsz 增长、e_shoff 与 .bss 及后续节 sh_offset 顺移，NX 下给 DATA 加 PF_X，伪节头防 strip
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: elf-data-segment-parasite-infection
tags:
- linux
- elf
- binary-infection
- virus
- data-segment
- parasite
- e-entry
- nx
- strip
- section-header
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1311
  verified_at: '2026-12-15T22:00:58+08:00'
  notes: 已对照原文全文与3张图核对：01 data段感染示意图(Entry Point 0x8048ff0→TEXT/DATA→PARASITE CODE 0x804b00→jmp to original entry point)、02 010 Editor ELFTemplate 新增 section_table_element[31](.text/SHT_PROGBITS/0x1044/7) 伪节头、03 strip test2 仅报 .bss lma 0x601044→0x60104b 且 ./test2 先输出 [+]$Beginning! 再回原入口输出 slep 5 seconds，均与卡片一致；7步感染算法、e_shoff/sh_offset 顺移、PF_X、push imm32;ret 回跳与原文源码一致；path=code-analysis/reverse/linux、domain=code-analysis 合法；无 sources/source_url；无比赛名；原文无 CVE、通用 ELF 技术无受影响版本，未 set-versions；注意原文 parasite[] 字符串含结尾 NUL 故 sizeof=7（图03 lma +7 可证），卡内『6 字节』指指令序列长度；未验证点：未复跑感染器
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-elf-data-segment-parasite-infection/
draft: false
kb_aliases:
- data 段感染
- ELF data segment infection
- data 段寄生
- .bss 前注入寄生代码
- ELF 病毒技术
- 伪造节头防 strip
- push ret 回跳原入口
---

## 一句话结论

ELF data 段感染把寄生代码（shellcode）直接追加到最后一个 PT_LOAD 段（DATA 段）的尾部——`.bss` 节之前，并把 `e_entry` 改到 `DATA.p_vaddr + DATA.p_filesz`（寄生代码的虚拟地址）；因为文件和节表尾部被撑开，还要把 `e_shoff`、DATA 段的 `p_filesz/p_memsz`、`.bss` 及后续节的 `sh_offset` 统统加上寄生代码长度。寄生代码末尾 `push <原始入口>; ret`（`\x68` + imm32 + `\xc3`，6 字节）跳回 OEP 保持宿主正常。开启 NX 的 Linux 程序需给 DATA 段加 `PF_X`（`p_flags |= PF_X`）才能执行；为防 `strip` 把「不属于任何节」的寄生代码删掉，可追加一个伪节头把它包进取（原文 010 Editor 手工加节并 `e_shnum += 1`）。

## 原理

- **与 text 段感染同理念**：把寄生代码作为段的一部分注入，入口点指向它；执行完再跳回原入口。DATA 段通常位于最后一个段，后面只有 `.bss`（在磁盘上不占空间）等，所以没有别的段需要改偏移。
- **ELF 结构要点**：`Ehdr->e_phoff` 指 program header；`Ehdr->e_shoff` 指节头表（在文件尾部）；`Ehdr->e_entry` 是内核 execve 后首条指令地址。`PT_LOAD` 的 `p_offset/p_vaddr/p_filesz/p_memsz` 描述段在文件与内存中的范围。DATA 段尾的文件偏移 = `p_offset + p_filesz`（原文变量 `bss_addr`，即 `.bss` 起点），对应虚拟地址 = `p_vaddr + p_filesz`。
- **感染算法（原文 7 步）**：
  1. `ehdr->e_entry = p_hdr[i].p_vaddr + p_hdr[i].p_filesz`（入口指向 DATA 段尾的寄生代码）；
  2. `ehdr->e_shoff += parasite_size`（节头表在文件末尾，被后移）；
  3. `p_filesz += parasite_size; p_memsz += parasite_size`（DATA 段变长）；
  4. 把 `.bss` 以及所有位于寄生代码之后的节 `sh_offset += parasite_size`（`s_hdr[i].sh_offset >= bss_addr`）；
  5. （可选，NX 下必需）`p_flags |= PF_X` 给 DATA 段可执行权限——不加会段错误；32 位未开 NX 系统即使段权限 R+W 也能执行，可省；
  6. （可选，防 strip）为寄生代码伪造一个节头把它包住，否则 strip 会删掉不在任何节中的寄生代码；
  7. 注入寄生代码并写回新文件：先写原文件 `[0, bss_addr)`，再写寄生代码（把 imm32 换成原入口），再把 `bss_addr` 之后的原内容后移 `parasite_size` 写出。
- **寄生代码**：原文 6 字节 `\x68\x00\x00\x00\x00\xc3`（`push imm32; ret`），写入前 `*(unsigned int *)&parasite[1] = entry_point` 把 imm32 patch 成原入口——`push 原入口; ret` 等价于跳回 OEP；可换任意 shellcode。
- **伪造节头**：010 Editor 打开节头表，在末尾（`section_table_element[30]` 后）加一个条目（照 `.text` 节头复制后改偏移与大小，把寄生代码包进去：`sh_flags` Write|Alloc、type SHT_PROGBITS 等），`e_shnum += 1`；此后 `strip` 保留寄生代码（原文 `strip test2` 仅报 `.bss lma 0x601044 adjusted to 0x60104b`，运行仍打印寄生代码输出）。
- **原文对抗要点**：入口点不在代码段（查 `e_entry` 是否落在 `.text`）、检测运行时程序代码段权限（DATA 段被加 `PF_X` 后出现可执行可写映射）。

## 触发条件

- 能改写目标 ELF 文件（供应链/分发站/镜像/制品库/本地可写）并有执行权限；目标未做 IMA/EVM/代码签名等完整性校验。
- 目标为 Linux ELF（原文用 ELF64）；DATA 段可追加内容（`.bss` 在磁盘不占空间，节表可后移）。
- 目标开 NX 时需设 DATA 段 `PF_X`（会让特征更明显）；要防 strip 需加伪节头。
- 32 位/无 NX 或宽松环境可省 PF_X。

## 利用步骤

1. `mmap` 宿主 ELF（PROT_READ|PROT_WRITE, MAP_PRIVATE）读入内存。
2. 遍历 program header：找 `PT_LOAD` 且 `p_offset != 0` 的 DATA 段——记 `bss_addr = p_offset + p_filesz`、`entry_point = e_entry`；`e_entry = p_vaddr + p_filesz`；`p_filesz += parasite_size; p_memsz += parasite_size; p_flags |= PF_X`。
3. `e_shoff += parasite_size`；遍历节头，`s_hdr[i].sh_offset >= bss_addr` 的节 `sh_offset += parasite_size`。
4. 写新文件：原文件 `[0, bss_addr)`（已含改过的 ELF 头/phdr/节头）→ 寄生代码（imm32 patch 为 `entry_point`）→ 原文件 `[bss_addr, eof)`（`.bss` 与节表内容，物理后移 `parasite_size`）。
5. 可选：010 Editor/脚本追加伪节头（含寄生代码、`e_shnum += 1`）防 strip。
6. 运行验证：先执行寄生代码（原文打印 `[+]Beginning!`），再跳回 OEP 正常跑宿主逻辑。

## PoC

```c
// 核心感染逻辑（ELF64，原文完整源码略）
parasite_size = sizeof(parasite);
o_shoff = e_hdr->e_shoff;
e_hdr->e_shoff += parasite_size;
p_hdr = (Elf64_Phdr *)(mem + e_hdr->e_phoff);
for (i = 0; i < e_hdr->e_phnum; i++) {
    if (p_hdr[i].p_type == PT_LOAD && p_hdr[i].p_offset != 0) {
        bss_addr = p_hdr[i].p_offset + p_hdr[i].p_filesz;       // DATA 段尾 / .bss 起点
        entry_point = e_hdr->e_entry;
        e_hdr->e_entry = p_hdr[i].p_vaddr + p_hdr[i].p_filesz;   // 入口 -> DATA 段尾
        p_hdr[i].p_filesz += parasite_size;
        p_hdr[i].p_memsz  += parasite_size;
        p_hdr[i].p_flags  |= PF_X;                                // NX 下给 DATA 段可执行
    }
}
s_hdr = (Elf64_Shdr *)(mem + o_shoff);
for (i = 0; i < e_hdr->e_shnum; i++)
    if (s_hdr[i].sh_offset >= bss_addr) s_hdr[i].sh_offset += parasite_size;

// 寄生代码 6 字节：push <原始入口>; ret  —— 等价于 jmp OEP
char parasite[] = "\x68\x00\x00\x00\x00\xc3";
*(unsigned int *)&parasite[1] = entry_point;
// 写回：原文件[0,bss_addr) + parasite + 原文件[bss_addr,eof)
```

```text
$ strip test2
strip: ... section .bss lma 0x601044 adjusted to 0x60104b
$ ./test2
[+]Beginning!                 <- 寄生代码输出（演示用）
slep 5 seconds[pid=21361]!    <- 回到宿主原入口后的原始输出
```

## 变体与关联

- 变体：寄生代码可换任意 shellcode；回跳可换相对 `jmp rel32`（32 位）/绝对 jmp（64 位）或保存寄存器后跳转。
- 变体（对抗检测）：原文两条——入口点不在代码段（`e_entry` 是否在 `.text` 内）、检测运行时程序代码段权限（DATA 段被 `PF_X` 后呈可执行映射）。
- 关联：[[code-analysis-reverse-linux-elf-text-padding-parasite-file-size-invariant]]（TEXT 段填充寄生/代码洞 + PT_NOTE→PT_LOAD，文件大小不变）、[[code-analysis-reverse-linux-elf-pt-note-to-load-injection]]（PT_NOTE 转 PT_LOAD 段劫持）、[[code-analysis-reverse-linux-elf-section-header-zeroing]]（section header 清零的双索引脱节）。

## 检测与防御

- 检测：`e_entry` 不落在可执行 `PT_LOAD`（`.text`）范围而指向 DATA 段尾；DATA/非代码段出现 `PF_X`（运行时 `r-xp` 的可写段）；ELF 大小/哈希与基线比对；`.bss`/节表偏移异常顺移或出现覆盖尾部数据的伪节。
- 防御：对分发与运行的 ELF 做代码签名/IMA/EVM 与逐文件完整性校验；W^X（禁止 DATA 段同时可写可执行）；校验节结构与入口合法性；限制可执行文件本地被篡改。
