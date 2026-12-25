---
id: code-analysis-reverse-unpacking-modified-upx-elf-idc-segment-dump
title: 改标志位 UPX 的 ELF 手工脱壳：IDA 远程调试到 OEP 后按 program header 用 IDC dump PT_LOAD/PT_DYNAMIC 段，清零 e_shoff/e_shnum 重建可分析 ELF
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: modified-upx-elf-oep-idc-program-header-dump
tags:
- reverse
- unpacking
- upx
- elf
- ida
- idc
- oep
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T05:00:32+08:00'
  notes: 已对照原文核对：ELF64 头偏移 e_phoff=Qword(+0x20)、e_phnum=Word(+0x38)、program header 0x38 字节、p_offset=+0x8、p_vaddr=+0x10、p_memsz=+0x28、PT_LOAD=1/PT_DYNAMIC=2 与原文 IDC 脚本一致；0x28 清零 8 字节为 e_shoff、0x3c 清零 4 字节为 e_shnum/e_shstrndx 正确；sub_401830 右移 1 字节重复 0xB 次、rotate_left 得 E1A8302CD290D5AC 与原文一致；img/09 为 IDA 调试入口。轻微外推：原文写“估计是改了标志位”，卡中按已改标志位表述，不影响手法。wikilink 目标均存在。未验证点：未在本机复跑 IDC dump。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-modified-upx-elf-idc-segment-dump/
draft: false
kb_aliases:
- UPX 改标志位脱不掉
- ELF 手工脱壳脚本
- IDC dump PT_LOAD
- e_shoff 清零
- find_str UPX
---

## 一句话结论

加了 UPX 但改过标志位（`upx -d`/工具脱壳失败）的 ELF64，不必逆解压 stub：用 IDA 远程 Linux 调试运行到 OEP（stub 解压完成、跳回原入口的时机），再用 IDC 脚本按 ELF program header 遍历，把 `PT_LOAD`/`PT_DYNAMIC` 段按各自 `p_offset` 从内存写回文件，最后把 `e_shoff`（0x28，8 字节）与 `e_shnum/e_shstrndx`（0x3c，4 字节）清零，即可得到一个 IDA 能正常加载分析的脱壳 ELF；随后的校验逻辑只是“数组循环右移 1 字节重复 0xB 次”，逆推即左移 11 位还原密文。

## 原理

- **UPX ELF 的加载/解压过程**：UPX 把原程序各段压缩后放在 `UPX1` 等段，入口指向解压 stub；stub 运行时把原始 `PT_LOAD` 段解压到各自 `p_vaddr`，完成后跳回原始入口（OEP）。因此停在 OEP 时，进程内存里已经是完整的原始镜像。
- **为什么工具脱不掉**：`upx -d` 依赖 UPX 自身的元数据（magic、`l_info`/`p_info`、段名等）判断压缩格式并还原文件布局；标志位/头部被改后工具会报 “not packed” 或产出坏文件。改版 UPX 的处理思路是修文件（让 `upx -d` 能跑）或直接内存 dump；本卡是后者。
- **IDC dump 原理**：脚本读 ELF64 header 的 `e_phoff = Qword(ImageBase+0x20)`、`e_phnum = Word(ImageBase+0x38)`；program header 每项 0x38 字节，字段 `p_type`(+0)、`p_offset`(+0x8)、`p_vaddr`(+0x10)、`p_memsz`(+0x28)。对 `p_type==PT_LOAD(1)` 或 `PT_DYNAMIC(2)` 的项，把内存区间 `[p_vaddr, p_vaddr+p_memsz)` 逐字节写入输出文件的 `p_offset` 位置——即按磁盘偏移复原每个段。
- **清零节头的原因**：dump 出的文件里 `e_shoff` 仍指向原 section header 表位置（该区域没有按 `p_offset` dump 或已被压缩数据覆盖），`e_shnum` 也还是旧值，IDA 解析节头会失败/产生误导；把 `e_shoff` 置 0、`e_shnum`/`e_shstrndx` 置 0 后，ELF 以“无节头、仅 program header”形式仍可加载分析（节信息本来就不参与运行）。
- **本题校验逻辑**：`main` 里 `v17="02CD290D5ACE1A83"` 为密文，`v15=strlen(v17)=16`，输入必须同长；`v14=rand()%v15` 动调得 0xB；`sub_401830` 把输入数组整体右移 1 字节（尾字节搬到首字节）并重复 0xB 次。右移 k 次的逆变换是左移 k 位：`rotate_left("02CD290D5ACE1A83", 0xB)` = `E1A8302CD290D5AC`。

## 触发条件

- ELF64 程序带 UPX 特征（段名/`UPX!`/stub）但 `upx -d` 或自动化工具脱壳失败（多因头部/标志位被改）。
- 可动态调试：IDA + `linux_server` 远程调试，或能在隔离环境执行样本并 dump 内存。
- 目标是恢复出可静态分析的可执行文件（CTF 逆向常见）。

## 利用步骤

1. 确认壳：`file`/查段名/`upx -l`，结合入口反汇编判断是 UPX stub。
2. IDA 远程调试附加/启动程序，单步或下入口断点，跟进解压循环，直到出现跳出 stub 区间的大跳转——该目标即 OEP。
3. 在 OEP 处运行 IDC dump 脚本（下方 PoC），按 ELF 头与 program header 把 `PT_LOAD`/`PT_DYNAMIC` 段写回文件；输出路径与 `ImageBase` 按实际修改。
4. 用十六进制编辑器/脚本把输出文件 0x28 处 8 字节、0x3c 处 4 字节清零。
5. IDA 重新加载 dump 文件，定位并分析主逻辑（如字符串密文、循环移位/异或等变换），写逆变换脚本还原 flag。
6. 必要时重设入口点、验证程序可运行。

## PoC

```c
#include <idc.idc>
#define PT_LOAD    1
#define PT_DYNAMIC 2
static main(void)
{
    auto ImageBase, StartImg, EndImg;
    auto e_phoff;
    auto e_phnum, p_offset;
    auto i, dumpfile;
    ImageBase = 0x400000;            // 按实际 ELF 基址修改
    StartImg = 0x400000;
    EndImg = 0x0;
    if (Dword(ImageBase) == 0x7f454c46 || Dword(ImageBase) == 0x464c457f) {
        if (dumpfile = fopen("E:\\dumpfile", "wb")) {   // 输出路径自行修改
            e_phoff = ImageBase + Qword(ImageBase + 0x20);
            e_phnum = Word(ImageBase + 0x38);
            for (i = 0; i < e_phnum; i++) {
                if (Dword(e_phoff) == PT_LOAD || Dword(e_phoff) == PT_DYNAMIC) {
                    p_offset = Qword(e_phoff + 0x8);
                    StartImg = Qword(e_phoff + 0x10);
                    EndImg   = StartImg + Qword(e_phoff + 0x28);
                    dump(dumpfile, StartImg, EndImg, p_offset);
                    Message("dump segment %d ok.\n", i);
                }
                e_phoff = e_phoff + 0x38;
            }
            fseek(dumpfile, 0x28, 0);      // e_shoff 清零（8 字节）
            for (i = 0; i < 8; i++) fputc(0, dumpfile);
            fseek(dumpfile, 0x3c, 0);      // e_shnum/e_shstrndx 清零（4 字节）
            for (i = 0; i < 4; i++) fputc(0, dumpfile);
            fclose(dumpfile);
        } else Message("dump err.");
    }
}
static dump(dumpfile, startimg, endimg, offset)
{
    auto i, size;
    size = endimg - startimg;
    fseek(dumpfile, offset, 0);
    for (i = 0; i < size; i = i + 1)
        fputc(Byte(startimg + i), dumpfile);
}
```

```python
def rotate_left(s, shift):
    shift %= len(s)
    return s[shift:] + s[:shift]

HARDCODED_STR = "02CD290D5ACE1A83"   # 密文
print(rotate_left(HARDCODED_STR, 0xB))   # E1A8302CD290D5AC
```

说明：IDC 脚本按原文整理（参考自社区 ELF 脱壳脚本），`ImageBase` 与输出路径需按实际目标修改；dump 后建议先用 `readelf -l` 校验段表再进 IDA。未在本机复跑。

## 变体与关联

- 文件修复路线：[[code-analysis-reverse-unpacking-modified-upx-pinfo-elf-header-repair]]（还原 magic/p_info/ELF 头后直接用 `upx -d`）、[[code-analysis-reverse-unpacking-modified-upx-unicorn-stub-emulation]]（只仿真解压 stub、不执行目标）。
- 通用流程：[[code-analysis-reverse-unpacking-upx-manual]]（UPX 手动脱壳概念，PE 向 IAT 修复）；ELF 节头处理另见 [[code-analysis-reverse-linux-elf-section-header-zeroing]]。
- 边界：程序若在 OEP 前做反调试/完整性校验，需先绕过；dump 时机过早会得到未解压数据；PIE/非 0x400000 基址要调整 `ImageBase`；`p_memsz` 大于 `p_filesz` 的 BSS 段会写入零字节以外的内存垃圾，必要时单独截断。

## 检测与防御

- 加壳只是提高分析成本，不是安全边界：内存 dump 可完整恢复原始段，节头清零也不影响运行；敏感逻辑仍需服务端化或强完整性校验/反调试。
- 检测（防御侧视角）：ELF 段名 `UPX0/UPX1`、入口落在非标准段、`upx -l` 异常；运行时对自身内存段做校验、检测调试器（`ptrace`）与 `linux_server` 远程调试连接。
