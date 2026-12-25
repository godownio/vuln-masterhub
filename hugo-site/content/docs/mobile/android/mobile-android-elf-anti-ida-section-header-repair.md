---
id: mobile-android-elf-anti-ida-section-header-repair
title: Android SO 壳反 IDA 节头破坏的修复：抹空/非法 section header 让 IDA 报错回退程序头，用 FixElfSection 恢复节头或把 .dynsym s_size 置 0
type: scenario
domain: mobile
path: mobile/android
technique: android-so-anti-ida-elf-section-header-repair
tags:
- android
- so
- elf
- section-header
- anti-ida
- anti-analysis
- unpacking
- reverse
- ida
- fixelfsection
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:20:15+08:00'
  notes: 已对照原文与33张图逐张核对：乐固/StubShell 3.0（libshella-3.0.0.0.so，Android 4.4 Dalvik）脱壳历程，本卡手法/参数/弹窗文本/地址与图文一致；dedup 仅自身 exact 重复，其余为 related(new)；标题别名正文无比赛名；domain=mobile=path 首段；无 sources 字段无 CVE；原文仅描述测试环境未声明受影响版本，affected_versions 省略。
url: /docs/mobile/android/mobile-android-elf-anti-ida-section-header-repair/
draft: false
kb_aliases:
- so 壳 anti-IDA
- IDA 节头破坏修复
- Unexpected attribute section format
- File contains meaningless/illegal section declarations
- FixElfSection 恢复节头
- .dynsym s_size 置 0
- ELF 程序头回退分析
---

## 一句话结论

加固 so 会故意把部分 section header 抹空或填错（`.text`/`.init` 等节头数据被清零、`.dynstr`/`.dynsym` 等节头缺失），IDA 6.8 打开时报 `Unexpected attribute section format` / `File contains meaningless/illegal section declarations, using program sections` 而无法反编译；应对思路是让 IDA 回退用 program header 分析——可以用开源 FixElfSection 从动态段/程序头恢复节头（readelf -S 重新列出 `.dynsym`…`.init_array`），或者手工把 `.dynsym` 节头的 `s_size` 字段置 0 制造“非法节声明”提示直接走 program sections；IDA 7.2 能直接识别修复后的 `init_array`。

## 原理

- **节头 vs 程序头**：ELF 的 section header table 只被链接器/静态分析/调试工具使用；Android linker 装载 so 时只解析 ELF header 与 program header（`PT_LOAD`/`PT_DYNAMIC` 等）。加固方破坏节头不会影响运行，却能显著提高静态分析门槛——IDA 先按节头解析，遇到非法/无意义声明会报错甚至放弃反编译。
- **两组弹窗对应的行为**：`Unexpected attribute section format`（解析节头属性失败）和 `File contains meaningless/illegal section declarations, using program sections`（确认后 IDA 改用 program header 继续分析）说明 IDA 存在“节头失败→程序头回退”的路径；作者据此选择两种做法：修复节头或让节头“明确非法”。
- **把 `.dynsym` s_size 置 0**：在 010 Editor 中定位 `.dynsym` 的节头结构（`struct section_table_entry_t` 的 `s_size` 字段），把大小置 0/非法值，IDA 就会提示节声明无意义并改用 program sections；此时节名（`.text`、`.init_array` 等）不可见，但反汇编和伪代码可正常生成。
- **FixElfSection 修复**：用开源工具从 program header / dynamic 段（`.dynamic` 里 `DT_STRTAB`/`DT_SYMTAB`/`DT_REL` 等）重新推导并写回各节头的偏移、大小、`s_flags`，修复后在 Linux 下 `readelf -S` 可见 `.dynsym`、`.dynstr`、`.hash`、`.rel.dyn`、`.rel.plt`、`.plt`、`.text.ARM.extab`、`.fini_array`、`.init_array`、`.dynamic`、`.got`、`.data`、`.bss` 等完整节表，IDA 6.8 打开时只剩可确认的告警。
- **IDA 6.8 与 7.2 差异**：IDA 6.8 需要手动确认弹窗、伪代码可出（F5 正常）；IDA 7.2 能自动识别 `init_array`（但本文样本上 F5 反编译失败，作者仍用 6.8）。IDA 6.8 中 init_array 表项要按双字 `DCD`（word）读取而不是字节 `DCB`，否则跳转地址解析错。
- **为什么成立**：节头表是可由 program header + dynamic 段重建的冗余元数据；加固方只破坏了节视图，并未破坏真实加载视图，所以分析方只需“修节头”或“让工具走程序头”即可恢复静态分析。

## 触发条件

- 目标为 Android SO（ARM ELF），IDA 6.x 打开时报 `Unexpected attribute section format` 或 `File contains meaningless/illegal section declarations, using program sections`，反编译视图为空。
- 010 Editor / 十六进制查看显示 `.text`、`.init` 等节头数据被抹空、缺失 `.dynstr`/`.dynsym` 等节头，但 ELF header、program header 和程序数据正常（文件能被 linker 加载）。
- 已具备基础 ELF 结构知识与 IDA/readelf 工具；手头有样本文件。

## 利用步骤

1. 用 010 Editor 打开 so，检查 ELF header 与 program header 是否完好、节头表哪些字段被抹空/缺失，确认是“节头破坏型反分析”。
2. 先直接按 IDA 提示确认弹窗（Yes/OK），观察 IDA 是否已回退到 program sections 并通过函数窗口/字符串继续分析。
3. 若需要节名与 init_array 等节信息：
   - 方案 A：在 Linux 下用 FixElfSection 修复 so，再 `readelf -S` 核对各节 Addr/Off/Size/Flags 是否恢复（如 `.init_array` Addr 0x3e84、Off 0x2e84、Size 8）；用 IDA 6.8 重新打开。
   - 方案 B：用十六进制编辑器找到 `.dynsym` 节头，把 `s_size` 字段置 0（或制造非法节声明），IDA 会提示 meaningless/illegal section declarations 并改用 program sections 继续分析。
4. 定位 `init_array`：跳到其地址（如 0x3E84）按 `DCD`（word）读取条目，得到初始化函数地址（如 sub_944），再进入该函数查看解密/初始化逻辑。
5. 若需要进一步解析导入函数，见 [[mobile-android-so-shell-memory-dump-decrypted-segment-repatch]]（把内存解密段回填原 so 让 PLT/GOT 可识别）。

## PoC

无独立脚本（使用开源 FixElfSection 与 010 Editor 手工修复）。验证要点：

```text
# 修复后 readelf -S 输出（节选）
[ 1] .dynsym   DYNSYM   00000401 00401c 001874 10  A 2 1 4
[ 2] .dynstr   STRTAB   00005890 005890 00166a 00  A 0 0 1
[ 9] .fini_array FINI_ARRAY 00003e7c 002e7c 000008 08 WA 0 0 4
[10] .init_array INIT_ARRAY 00003e84 002e84 000008 08 WA 0 0 4
[11] .dynamic  DYNAMIC  00003e8c 002e8c 0000f8 08 WA 2 0 4
```

IDA 中 `init_array` 位置（0x3E84）为 `DCD sub_944`，即 ELF Initialization Function Table。

## 变体与关联

- **通用 ELF 双视图**：[[code-analysis-reverse-linux-elf-section-header-zeroing]]（e_shoff/e_shnum 清零仍可执行，强调程序头/节头双索引脱节；本卡是加固方破坏节头后分析方的修复/回退手法，方向相反）。
- **同一样本的后续解密**：[[mobile-android-so-shell-init-array-jni-onload-decrypt]]、[[mobile-android-so-shell-tail-config-inflate-block-decrypt]]（libshella 3.0.0.0.so 的 init_array 自解密与尾部 inflate 解密静态分析）。
- **内存 dump 过渡**：[[mobile-android-so-shell-memory-dump-decrypted-segment-repatch]]。
- **变体**：不修复节头直接接受 program header 分析；修复 `.dynsym` 的 `s_size`/`s_offset`；用 `readelf`/`objdump` 对节头字段做批量修复脚本；IDA 7.x 对修复后节头识别更好。
- **边界**：若加固方连 program header/dynamic 段也做混淆（如自定义加密导入表），修复节头后仍需动态调试或内存 dump 才能还原导入。

## 检测与防御

- 分析方/检测方：对 so 做节头完整性检查，对比 section header 的 offset/size 与 program header 映射区间是否自洽，异常（抹空、缺失 .dynsym/.dynstr、s_size=0）即标记为“反分析加固”。
- 加固方：节头破坏只是提高静态分析成本，无法阻止动态调试/内存 dump；可叠加入口点混淆、导入表加密与运行时完整性校验。
- 工具侧：IDA 加载 ELF 时应稳健处理非法节头并显式提示回退程序头（新版已默认处理）。
