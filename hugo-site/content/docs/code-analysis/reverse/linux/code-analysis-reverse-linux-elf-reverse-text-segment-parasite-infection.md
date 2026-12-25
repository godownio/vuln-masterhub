---
id: code-analysis-reverse-linux-elf-reverse-text-segment-parasite-infection
title: ELF 逆向 TEXT 段感染：把可执行 PT_LOAD 的 p_vaddr/p_paddr 向低地址扩一页、p_filesz/p_memsz+0x1000，在段首 Ehdr 后插寄生代码、e_entry 改为新段基址+sizeof(Ehdr)，其余 phdr/节头偏移统一 +0x1000
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: elf-reverse-text-segment-parasite-infection
tags:
- linux
- elf
- binary-infection
- virus
- text-segment
- parasite
- e-entry
- program-header
- section-header
- p-vaddr
- file-infection
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1314
  verified_at: '2026-12-15T23:50:41+08:00'
  notes: 已对照原文全文与1张图片核对：ELF 内存布局示意图（0x00000000–0x8048000 未使用内存）、感染器 C 代码各步（e_shoff/p_vaddr/p_paddr/p_filesz/p_memsz/e_phoff/sh_offset +0x1000、e_entry=新段基址+sizeof(Ehdr)、parasite=68 00 00 00 00 c3 push imm32;ret、mirror 写文件 lseek 到 ehdr_size+PAGE_SIZE）、感染前后 readelf 对比（入口 0x400500→0x3ff040、LOAD 0x400000→0x3ff000、FileSiz 0x824→0x1824、phoff 64→4160）均与卡片一致；与既有 data 段感染、TEXT 填充感染、PT_NOTE 注入等卡为不同机制，非重复。无CTF名，domain与path一致，无sources，无affected_versions/CVE。未验证点：原文未贴运行感染后程序的输出，本方未实机运行；confidence medium 合理。已 verify。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-elf-reverse-text-segment-parasite-infection/
draft: false
kb_aliases:
- 逆向 text 感染
- reverse text infection
- ELF 逆向 text 段感染
- TEXT 段向低地址扩展感染
- p_vaddr 减小一页寄生
- ELF 病毒逆向感染
- push imm32 ret 回跳原入口
---

## 一句话结论

非 PIE 的 ELF 可执行文件默认加载在 0x400000（64 位）/0x8048000（32 位），其下是一片未使用内存。把可执行 `PT_LOAD`（TEXT）的 `p_vaddr`/`p_paddr` 减小一个页大小（0x1000）、`p_filesz`/`p_memsz` 相应加 0x1000，即可让内核把该段映射范围向低地址延伸一页；再把 Ehdr 之后的全部内容（`e_phoff`、所有其它 phdr 的 `p_offset`、全部节头 `sh_offset`）整体后移 0x1000，在新页中 Ehdr 之后（偏移 0x40）插入寄生代码（`push <原入口>; ret`）、`e_entry` 改为新段基址（原 text vaddr−0x1000）+`sizeof(Elf64_Ehdr)`，感染后的程序就会先执行寄生代码再跳回原入口；扩展长度须为 `/proc/sys/vm/mmap_min_addr`（通常 0x1000）的整数倍，寄生代码可用空间为 0x1000−sizeof(Ehdr)。

## 原理

- **ELF 装载**：内核遍历程序头表，按 `p_vaddr` 把可加载段（text/data）映射进内存；32 位默认加载首地址 `0x8048000`、64 位默认 `0x400000`，并非从 0 开始，因此 text 段以下存在未被使用的地址空间（原文示意图 img01：0x00000000–0x8048000 为未使用内存，之后依次文件头、程序头、程序代码、数据段）。
- **为什么叫“逆向”**：把 TEXT 的 `PT_LOAD` 映射起点向**低地址**延伸（`p_vaddr -= PAGE`），利用的是 text 段下方的空闲地址；向高地址追加是正向感染，故称逆向 text 感染。
- **为什么能执行寄生代码**：延伸后的第一页属于 `PF_R|PF_X` 的 TEXT 段映射，可执行；内核按 `e_entry` 从新段内首条指令开始执行。把 `e_entry` 设为新段基址 + `sizeof(Ehdr)`（示例 0x3ff000+0x40=0x3ff040），正好落在紧随 Ehdr 写入的寄生代码上。寄生代码为 `\x68 <imm32> \xc3`（`push 原入口; ret`，6 字节），执行完等价于跳到原入口，宿主程序继续正常运行。
- **文件布局怎么变**：新页 [0x0, 0x1040) 内依次是原 Ehdr（0x0–0x40，被保持在段首）、寄生代码/0 填充；原文件 offset 64 之后的全部内容（phdr 表、interp、.text/.data、节头表等）后移 0x1000 字节，因此原内容 vaddr 不变而磁盘偏移 +0x1000；文件增大 0x1000。
- **偏移同步**：因为 [64, EOF) 整体后移一页，必须同步 `e_phoff += 0x1000`、`e_shoff += 0x1000`、所有非 TEXT 的 phdr `p_offset += 0x1000`、所有节头 `sh_offset += 0x1000`；TEXT phdr 的 `p_offset` 保持 0（段现在从文件开头映射），只改 `p_vaddr/p_paddr/p_filesz/p_memsz`。
- **约束**：向低地址延伸的长度必须是系统 `最小虚拟映射地址`（`/proc/sys/vm/mmap_min_addr`，通常 4096/0x1000）的整数倍；寄生代码紧跟在 Ehdr 后时，单页可用长度为 `0x1000 - sizeof(ElfN_Ehdr)`（64 位为 0xFC0）。

## 触发条件

- 目标为 Linux ELF 可执行文件（原文示例为 ELF64、类型 EXEC 非 PIE），具备可执行 `PT_LOAD` 段（`p_flags == PF_R|PF_X`），且可修改并在本地/目标上执行该文件（供应链、分发站、制品库、本地可写、打包/安装流程等）。
- 目标未启用代码签名/IMA/EVM 等完整性校验，或可一并绕过。
- 需要 `/proc/sys/vm/mmap_min_addr` 允许新 `p_vaddr`（通常 0x3ff000 远高于 0x10000，无碍）；扩展长度为页大小整数倍且不与该段外已有映射冲突。
- 寄生代码长度 ≤ 0x1000 − sizeof(Ehdr)（原文示例 6 字节 + 填充）。

## 利用步骤

1. `mmap`/读入宿主 ELF（PROT_READ|PROT_WRITE，MAP_PRIVATE）并校验 ELF 魔数；记录原 `e_shoff`、`e_phoff`、`e_entry`。
2. `e_shoff += PAGE_SIZE`（保存原 `e_shoff` 后面用于节头遍历）。
3. 遍历 program header，找到 `p_type==PT_LOAD && p_flags==(PF_R|PF_X)` 的 TEXT 段：`p_vaddr -= PAGE_SIZE`、`p_paddr -= PAGE_SIZE`、`p_filesz += PAGE_SIZE`、`p_memsz += PAGE_SIZE`；保存 `entry_point = e_entry`，`e_entry = p_vaddr + sizeof(Elf64_Ehdr)`（即原 text vaddr − PAGE_SIZE + 0x40）；其余所有 phdr 的 `p_offset += PAGE_SIZE`。
4. 按原 `e_shoff` 定位节头表：所有节头 `sh_offset += PAGE_SIZE`。
5. `e_phoff += PAGE_SIZE`。
6. 写新文件：先写改好的 64 字节 Ehdr → 写寄生代码（把 `\x68` 后 4 字节 patch 为原 `entry_point`）→ `lseek` 到 `sizeof(Ehdr) + PAGE_SIZE`（0x1040）→ 写原文件 `[sizeof(Ehdr), EOF]` 的内容（后移一页）。文件大小变为原大小 +0x1000。
7. 验证：`readelf -h/-l` 看入口点前移、TEXT 段 `VirtAddr`/`FileSiz` 变化、程序头偏移 64→4160；运行感染程序应先进寄生代码再回原入口（原文只展示 readelf 感染前后对比，未贴运行输出）。

## PoC

感染器核心逻辑（原文 C，节选整理）：

```c
#define PAGE_SIZE 4096
char parasite[] = "\x68\x00\x00\x00\x00\xc3";   // push imm32; ret
...
o_shoff = e_hdr->e_shoff;
e_hdr->e_shoff += PAGE_SIZE;                    // 1. 节头表后移一页
p_hdr = (Elf64_Phdr *)(mem + e_hdr->e_phoff);
for (i = 0; i < e_hdr->e_phnum; i++) {
    if (p_hdr[i].p_type == PT_LOAD) {
        if (p_hdr[i].p_flags == (PF_R | PF_X)) {        // TEXT 段
            p_hdr[i].p_vaddr  -= PAGE_SIZE;             // 向低地址扩一页
            p_hdr[i].p_paddr  -= PAGE_SIZE;
            p_hdr[i].p_filesz += PAGE_SIZE;
            p_hdr[i].p_memsz  += PAGE_SIZE;
            entry_point = e_hdr->e_entry;               // 4. 保存原入口
            e_hdr->e_entry = p_hdr[i].p_vaddr + sizeof(*e_hdr);  // 0x3ff000+0x40
        } else {
            p_hdr[i].p_offset += PAGE_SIZE;             // 3. 其余 phdr 偏移后移
        }
    } else {
        p_hdr[i].p_offset += PAGE_SIZE;
    }
}
s_hdr = (Elf64_Shdr *)(mem + o_shoff);
for (i = 0; i < e_hdr->e_shnum; i++) s_hdr[i].sh_offset += PAGE_SIZE;  // 3. 节头偏移后移
e_hdr->e_phoff += PAGE_SIZE;                    // 5. 程序头表偏移后移
// 6. 写新文件：Ehdr(64B) + parasite(patch imm32=原入口) + 0 填充到 0x1040 + 原文件[64,EOF)
```

寄生代码：`push <原入口>; ret`（`68 00 00 00 00 c3`），写入前 `*(unsigned int *)&parasite[1] = entry_point;` 把立即数改成原入口地址。

感染前后 `readelf` 对比（原文）：

```text
寄生前: 入口点 0x400500；程序头开始于偏移量 64
  LOAD  0x0000000000000000 0x0000000000400000 0x0000000000400000  R E
        FileSiz 0x824  MemSiz 0x824
寄生后: 入口点 0x3ff040；程序头开始于偏移量 4160 (0x1040)
  LOAD  0x0000000000000000 0x00000000003ff000 0x00000000003ff000  R E
        FileSiz 0x1824 MemSiz 0x1824
  其它 phdr p_offset 均 +0x1000（INTERP 0x238→0x1238、DYNAMIC 0xe28→0x1e28 等）
```

说明：原文未贴运行感染后程序的输出；本卡未在实机复现，故 confidence 标 medium。

## 变体与关联

- **对比同族 ELF 感染卡**：
  - [[code-analysis-reverse-linux-elf-data-segment-parasite-infection]]（寄生代码追加到 DATA 段尾/`.bss` 前，`e_entry` 指向 DATA 段尾，文件增大 parasite 大小，NX 下要给 DATA 加 PF_X、伪节头防 strip）；
  - [[code-analysis-reverse-linux-elf-text-padding-parasite-file-size-invariant]]（写进 TEXT 段尾已有零填充 + `PT_NOTE` 改 `PT_LOAD`，文件大小不变）；
  - 本卡：把 TEXT 段向**低地址**扩一页，在段首 Ehdr 后插寄生代码，所有后续偏移统一 +0x1000，文件变大 0x1000，不需要改 PT_NOTE/加 PF_X。
- **关联**：[[code-analysis-reverse-linux-elf-pt-note-to-load-injection]]（PT_NOTE→PT_LOAD 注入）、[[code-analysis-reverse-linux-elf-section-header-zeroing]]（节头清零双视图脱节）。
- **变体**：可一次扩展 n×0x1000 页放入更长载荷；32 位 ELF 用 Elf32 结构（默认 0x8048000）；寄生代码可换任意 shellcode，末尾用 `push imm32; ret`/绝对 jmp 回原入口；也可不把 `e_entry` 设为 +sizeof(Ehdr) 而按实际寄生代码偏移设置。
- **边界**：原文示例为 ET_EXEC 非 PIE；PIE（ET_DYN）与高版本加固加载器行为未在原文测试；`mmap_min_addr` 限制扩展后基址不能低于下限；入口点异常/段 vaddr 低于常规基址是明显特征；完整性校验（IMA/EVM、签名、哈希基线）可检出任何字节改动。

## 检测与防御

- **静态检测**：
  - `readelf -h/-l`：`e_entry` 落在常规加载基址（0x400000/0x8048000）之下的 TEXT 段首（如 0x3ff040）；可执行 `PT_LOAD` 的 `p_vaddr`/`p_paddr` 比正常基址低 0x1000 的整数倍、`p_offset==0` 而 `p_filesz/p_memsz` 比同型正常文件大 0x1000；`e_phoff`/`e_shoff`/其它 `p_offset`/`sh_offset` 整体比基线大 0x1000。
  - 文件头特征：偏移 0x40 附近出现 `68 ?? ?? ?? ?? c3`（`push imm32; ret`）跳转桩，其后一整页多为 0 填充，而原 phdr 表/内容被推到 0x1040 之后。
  - 节头 `.text` 的 `sh_addr`/`sh_offset` 与 TEXT 段 `p_vaddr`/`p_offset` 不一致。
- **运行时检测**：`/proc/<pid>/maps` 中可执行映射的起始地址低于该二进制常规基址且不可解释为 PIE；入口点不在 `.text` 节范围；ELF 文件哈希与发布基线不符。
- **防御**：代码签名、IMA/EVM、包管理器校验（`dpkg --verify`/`rpm -Va`）、发布物 SHA256 基线与可复现构建；限制制品库/下载站/构建机写权限；检测节表与程序头、入口点的一致性，不要只看 section 视图。
