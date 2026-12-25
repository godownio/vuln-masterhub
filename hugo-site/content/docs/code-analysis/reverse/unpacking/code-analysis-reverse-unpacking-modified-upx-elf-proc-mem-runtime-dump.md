---
id: code-analysis-reverse-unpacking-modified-upx-elf-proc-mem-runtime-dump
title: 改标志位 UPX 的 ELF 运行态脱壳：清零尾部 b_info 的 UPX! 使 upx -d 报 l_info corrupted，改用 /proc/<pid>/mem dd 或 gdb dump memory 转储内存
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: modified-upx-flag-linfo-corrupted-proc-mem-runtime-dump
tags:
- reverse
- unpacking
- upx
- elf
- linux
- memory-dump
- proc-mem
- gdb
- anti-unpacking
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1373
  verified_at: '2026-12-18T18:22:35+08:00'
  notes: '已对照原文全文与 15 张图核对：UPX 3.95 下清零尾部 b_info 标记 UPX!（55 50 58 21→00 00 00 00）后 upx -d 报 CantUnpackException: l_info corrupted 且程序仍可运行，UPX 3.91 仍可直接脱，均与截图一致；pmap -d 映射（0x400000 48K r-x 匿名、0x40c000 2044K 匿名）与 dd /proc/<pid>/mem、gdb dump memory 命令一致；图 15 命令 if= 误写为 /maps 已在卡内注明。dedup 复查：与同目录 modified-upx-elf-idc-segment-dump 等仅 related（不同 dump 工具链），非重复。无来源 URL、无比赛题名。未实测复现。'
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-modified-upx-elf-proc-mem-runtime-dump/
draft: false
kb_aliases:
- UPX 改标志位 l_info corrupted
- UPX! 标志位清零
- upx -d 报 l_info corrupted
- /proc/pid/mem dd dump
- pmap -d 看映射 dump 内存
- gdb dump memory 脱壳
- 运行态进程内存 dump 脱壳
- UPX ELF 运行期内存转储
---

## 一句话结论

UPX 加壳的 ELF 把尾部 `b_info` 加壳标记里的 `UPX!` 字节（`55 50 58 21`）清零后，`upx -d` 会报 `CantUnpackException: l_info corrupted` 拒脱（UPX 3.95 实测；UPX 3.91 实测仍可脱），但程序运行不受影响；此时无需修文件，直接运行程序后从 `/proc/<pid>/mem` 按映射起点 `dd` 出内存（`sudo dd if=/proc/$(pidof <bin>)/mem of=main_dump skip=0x400000 bs=1c count=786432`），或用 gdb `dump memory 0x400000 0x40c000`，即可拿到 stub 自解压完成后的原始镜像做动静结合分析。

## 原理

- **UPX 加壳 ELF 的尾部布局**：文件后半段由「`b_info`（12 字节，描述一个压缩块）+ 压缩数据（`b_info.sz_cpr` 字节）」重复组成：先是压缩后的原 ehdr+phdrs、压缩后的 `PT_LOAD` 段、压缩后的非 `PT_LOAD` 数据；中间夹着 4 字节的 first b_info offset 与 4 字节的 loader offset 及 loader 本体；最后一个 `b_info` 是加壳标记，其 `sz_cpr` 字段写入 `UPX!`（即 `55 50 58 21`），其余字段清零。`upx -d` 就是顺着这些元数据定位每个压缩块并解压复原文件。
- **为什么改标志位能让 upx -d 失败**：把尾部加壳标记的 `55 50 58 21` 改成 `00 00 00 00` 后，`upx -d` 解析 l_info（最后那个 b_info 标记）时校验失败，抛 `CantUnpackException: l_info corrupted` 并输出 0 ok, 1 error。loader 与各压缩数据块本身没动，所以壳仍能自解压运行——修改只打击脱壳工具对元数据的信任，不改运行行为。
- **版本差异**：同样改标志位在 UPX 3.91 下 `upx -d` 仍能直接解压成功（原文实测，未给原因）；UPX 3.95 才报 `l_info corrupted`。说明这一招的防脱效果与 UPX 版本相关（旧版对该校验不敏感或走其他路径）。
- **为什么运行时 dump 有效**：UPX ELF 的 stub 在启动时把原程序 `PT_LOAD` 段解压回各自 `p_vaddr`，之后进程内存里就是完整的原始镜像。`pmap -d <pid>` 可见原程序基址处的可执行匿名映射（例 `0x400000 r-x` 48KB）及其后的大块匿名映射（例 `0x40c000` 2044KB）。因为这些页已按虚拟地址排布，直接按地址区间读 `/proc/<pid>/mem`（或 gdb 读进程内存）即可拿到未压缩代码；dump 文件是按内存地址排列的镜像，不是合法 ELF 文件布局，需按 program header 复原文件偏移后才能当作可执行文件，否则作为 IDA 内存镜像/十六进制分析。

## 触发条件

- Linux ELF 被 UPX 加壳（UPX 3.95 等较新版本）且 `UPX!`/l_info 标记被改，`upx -d` 报 `l_info corrupted` 或类似 l_info 相关错误，一键脱壳失败；
- 能运行样本：有权限读 `/proc/<pid>/mem`（通常 root/同用户）或可 gdb 附加；
- 目标是得到 stub 解压后的内存镜像做动静结合分析。

## 利用步骤

1. `file`/`strings`/`upx -l` 确认是 UPX 加壳的 ELF；`upx -d` 确认失败（如 `l_info corrupted`）。
2. 运行样本，`ps -e | grep <name>` 找 pid；`pmap -d <pid>` 看映射，记下基址处可执行匿名映射及其后匿名映射的起止（例 `0x400000` 起 48K r-x 匿名、`0x40c000` 起 2044K 匿名）。
3. 运行态 dump：
   - `sudo dd if=/proc/$(pidof <name>)/mem of=main_dump skip=0x400000 bs=1c count=786432`（skip 取基址、count 取要覆盖的长度，如 `0xC0000`；`bs=1c` 逐字节读，绕开 /proc/pid/mem 对块读的限制）；
   - 或 gdb 附加：`(gdb) dump memory /root/memory.dump 0x400000 0x40c000`，效果相同。
4. 在 dump 里定位 ELF 头/代码，用 IDA 以 0x400000 为基址加载做静态分析，并与动调结合（断点、单步）分析校验逻辑；能力足够时可按 program header 修复成可运行文件。

## PoC

```bash
# 出题/防护侧（UPX 3.95，ELF）：把文件尾部 b_info 加壳标记处 55 50 58 21 改为 00 00 00 00
# 之后 upx -d 输出：upx: xxx: CantUnpackException: l_info corrupted
# 程序本身仍可正常运行

# 做题侧：运行态内存 dump（地址/长度按 pmap -d 实际结果调整）
ps -e | grep <bin>
pmap -d <pid>

sudo dd if=/proc/$(pidof <bin>)/mem of=main_dump skip=0x400000 bs=1c count=786432

# 等价 gdb 方式
(gdb) dump memory /root/memory.dump 0x400000 0x40c000
```

```c
/* 程序过小导致 UPX 压缩失败时，可加一个可压缩的哑数组凑体积 */
int const dummy_to_make_this_compressible[10000] = {1,2,3};
```

说明：上述命令按原文整理，`<bin>`、基址与 count 需按实际 `pmap` 输出调整；原文 dd 截图里 `if=` 误写为 `/maps`（只读出 1590 字节），正文与原理按 `/mem` 理解。

## 变体与关联

- 同场景不同 dump 手法：[[code-analysis-reverse-unpacking-modified-upx-elf-idc-segment-dump]]（IDA 远程调试到 OEP 后 IDC 按 program header dump `PT_LOAD`/`PT_DYNAMIC` 并清零节头）——本卡不依赖调试器与脚本，运行态直接从 `/proc/<pid>/mem` dd；触发条件一致但 PoC/工具链不同，互补。
- 文件修复路线：[[code-analysis-reverse-unpacking-modified-upx-pinfo-elf-header-repair]]（还原 magic/p_info/ELF 头后 `upx -d`）、[[code-analysis-reverse-unpacking-upx-section-name-restore]]（还原区段名）。
- 无执行仿真路线：[[code-analysis-reverse-unpacking-modified-upx-unicorn-stub-emulation]]（Unicorn 仿真 stub dump）。
- OEP 定位路线：[[code-analysis-reverse-unpacking-upx-elf-ida-trace-mprotect-oep-snapshot]]（IDA 函数跟踪 mprotect 找 OEP 后快照）、[[code-analysis-reverse-unpacking-upx-manual-esp-breakpoint-scylla]]（x64dbg 栈硬件断点 + Scylla）。
- 通用流程：[[code-analysis-reverse-unpacking-upx-manual]]。
- 边界：PIE/ASLR 下基址不固定，按 `pmap -d` 实际值取；dump 时机要在 stub 自解压完成之后；dump 出的是内存镜像，文件偏移≠虚拟地址，静态分析要么用 IDA 内存镜像加载，要么按 program header 复原；`count` 用 `bs=1c` 逐字节读较慢但可靠。

## 检测与防御

- 改 `UPX!` 标记只是让 `upx -d` 的元数据解析失败，挡不住运行期内存 dump；调试/分析侧看到 `upx -d` 报 `l_info corrupted` 可直接转内存 dump 路线。
- 防护侧视角：UPX 加壳仅提高分析成本，非安全边界；敏感校验逻辑应放服务端，或叠加反调试（检测 ptrace/调试器附加）、运行时内存段完整性校验、关键代码加密等。
- 出题/对抗视角：改标志位手法在 UPX 3.91 等旧版本上无效，需按目标 `upx` 版本验证。
