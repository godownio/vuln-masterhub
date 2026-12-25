---
id: code-analysis-reverse-windows-pe-malformed-header-numberofrvaandysizes-sizeofrawdata-int2d
title: PE 头被故意写坏导致样本跑不起来：NumberOfRvaAndSizes 改回 0x10、SizeOfRawData 为 0 的节改大以映射数据，再 nop 掉 INT 2D 复位错位指令流
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: malformed-pe-header-sizeofrawdata-rvaandsizes-int2d-fix
tags:
- windows
- pe-header
- optional-header
- data-directory
- section-header
- anti-debug
- int2d
- reversing
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:03:25+08:00'
  notes: 已对照原文对应 PE 分析段落核对：NumberOfRvaAndSizes 大于 0x10 时老版 OD 拒载、改回 0x10h；.rdata 节 SizeOfRawData=0 导致节数据不映射、改到略大于 VirtualSize 后程序有输出且 IDA 可识别；INT 2D 忽略下一条指令首字节致指令流错位、nop 后正常；随后 10 个反调试检测各返回一字符（2TVBnx0lnn）及 base64 奇偶字节与 str1/str2 比较式（str1[i]==base64[2i+1] 且 base64[2i]+2==str2[i]^3）、正确输入（3aSy_Ant1_De6ug）均与原文一致；卡内 PoC 为字节补丁示意。卡内无比赛名/题目名/队伍名/作者名/来源 URL/文章 ID/靶机 IP/flag 值；domain=code-analysis 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，related 的 UPack 变形 PE 头卡非同链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pe-malformed-header-numberofrvaandysizes-sizeofrawdata-int2d/
draft: false
kb_aliases:
- PE 头畸形 程序无法运行
- NumberOfRvaAndSizes 大于 0x10 修复
- SizeOfRawData 为 0 修复
- int 2d 忽略下一条指令首字节
- PE 节区头 SizeOfRawData
- 老版 OD 拒绝加载 PE
---

## 一句话结论

PE 样本被故意把可选头/节表字段写得不合规，导致双击“没反应”、IDA 反汇编一团糟、老版 OD 直接拒绝加载：`IMAGE_OPTIONAL_HEADER.NumberOfRvaAndSizes` 写成大于 `0x10`（老版 OD 按规范只认 0x10 项而拒载，改回 `0x10h` 即可）、某节（如 `.rdata`）的 `SizeOfRawData = 0`（加载器按 `min(VirtualSize, SizeOfRawData)` 映射，0 字节 ⇒ 节数据全不载入，改成略大于 `VirtualSize` 后程序才有输出、IDA 才识别代码/字符串）；能跑起来后还会遇到 `INT 2D` 把下一条指令首字节“吃掉”导致实际执行流与线性反汇编错位，把它 nop 掉（`CD 2D` → `90 90`）即可恢复正常运行，再去做后面的反调试校验算法逆推。

## 原理

- **NumberOfRvaAndSizes 异常**：`IMAGE_OPTIONAL_HEADER` 末尾的 `DataDirectory` 固定只容纳 16 项，`NumberOfRvaAndSizes` 正常为 `0x10`。Windows 加载器对大于 16 的值会忽略多出的项（照常按前 16 项处理），但老版（及其他遵循“不得超过 0x10”）的解析器/调试器会认为头非法而加载失败——原文即“老版 OD 会遵循这个规则，程序会无法加载”。把它改回 `0x10h`（字段位置随 PE32/PE32+ 而异）即可让 OD 正常打开。
- **SizeOfRawData = 0 的节**：Windows 加载器映射节时从文件拷贝 `min(VirtualSize, SizeOfRawData)` 字节到内存（`SizeOfRawData > VirtualSize` 时只拷 `VirtualSize` 的部分）。程序有壳时 `SizeOfRawData` 可能小于 `VirtualSize`，但当它等于 0 就属异常：内存中的 `.rdata` 全为 0 ⇒ 字符串、导入/只读数据都读不到，程序静默退出/崩溃。把 `.rdata` 的 `SizeOfRawData` 改成略大于 `VirtualSize`，数据被正常映射，程序开始输出自己的提示语，IDA 也能反出代码与字符串。
- **INT 2D 的“跳字节”特性**：`INT 2D`（机器码 `CD 2D`）在 Windows 上会触发调试异常，其异常返回地址指向 INT 2D 之后的下一条指令再 `+1`（等于越过下一条指令的第一个字节）。因此静态线性反汇编看到的“下一条指令”在运行期被吃掉一字节后，后面的字节流整体错位 → 程序行为异常/运行失败。把 `INT 2D` 两字节 nop 掉（或按跳过 1 字节后的真实入口重新反汇编）即可恢复。
- **组合效果**：三个“小动作”组成入门级反分析与反调试屏障：第一道卡工具加载（PE 头），第二道卡“能不能跑出输出”（节区数据），第三道卡运行期指令错位（INT 2D）。越过之后样本会走 10 个简单反调试检测，每个返回一个字符（得到 10 字符串，如 `2TVBnx0lnn`），输入经 base64 后与 `str1`/`str2` 两串按下标做 `(base64[2i] + 2) == (str2[i] ^ 3)`、`str1[i] == base64[2i+1]` 的双字节交替比较，逆推得正确输入（如 `3aSy_Ant1_De6ug`）后得到 flag。

## 触发条件

- 拿到一个 Windows PE 样本，无壳，但双击无任何输出/闪退，IDA 反汇编不成形，OD 提示无法加载或卡住；
- PE 可选头 `NumberOfRvaAndSizes` 异常（> 0x10）或节表内关键节 `SizeOfRawData` 异常（= 0 或与 `VirtualSize` 不匹配）；
- 运行期在调试器里遇到 `INT 2D` 指令（`CD 2D`）；
- 能改 PE 文件字节（PEView/010Editor/Hex 编辑器）并可反复运行验证。

## 利用步骤

1. 用 PEid/PEView 确认无壳，打开 PE 头逐项看；先尝试在 OD/IDA 中运行，记下“无法加载/无输出/反汇编异常”的现象。
2. 看 `IMAGE_OPTIONAL_HEADER`：若 `NumberOfRvaAndSizes` > `0x10`，改成 `0x10`（保存）——OD 应能正常加载了（字段偏移 PE32 与 PE32+ 不同，用 PEView 定位）。
3. 看节表：若某节（如 `.rdata`）`SizeOfRawData = 0` 或异常小于 `VirtualSize`，把它改成略大于 `VirtualSize`；保存后运行，应能看到程序提示语（如 “first,you need make program run”）并能被 IDA 识别字符串/代码。
4. 重新丢进 OD/IDA：看到 `INT 2D`，把 `CD 2D` 两字节 nop 成 `90 90`（或按“下一条指令跳过 1 字节”后的真实流反汇编），程序即可正常运行、不再错位。
5. 跟进 10 个反调试检测（读注册表/进程/时序等简单校验），取各检测返回的字符拼出 10 字符串；逆推输入变换（base64 后按 `str1`/`str2` 两串对奇偶字节分别做异或+2 与直接比较）得到正确输入。
6. 输入正确串后程序输出 flag。

## PoC

无独立脚本 PoC（手工 PE 编辑 + OD 操作）；最小字节补丁示意：

```text
; 1) IMAGE_OPTIONAL_HEADER.NumberOfRvaAndSizes : > 0x10 -> 0x10
; 2) SECTION_HEADER(.rdata).SizeOfRawData       : 0x00000000 -> 0x00001000（略大于 VirtualSize）
; 3) 代码中 INT 2D（机器码 CD 2D）              : CD 2D -> 90 90   (nop nop)
; 改完保存后依次：OD 可加载 -> 程序有输出 -> 不再错位并跑完 10 个反调试检测
```

```text
; 校验比较（原文形式，逆推输入）：
; for (i = 9; i >= 0; i--)
;     str1[i] == base64[2*i + 1]  &&  (base64[2*i] + 2) == (str2[i] ^ 3);
; base64 来自输入的 base64 编码
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（SEH/INT 2D/TF、RDTSC 时序、0xCC/CRC 校验的反调试家族；本卡讲的是 INT 2D 的“跳过下一条指令首字节”错位特性），[[code-analysis-reverse-anti-debug-seh-int3-handler-debugger-detection]]、[[code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum]]。
- 关联：[[code-analysis-reverse-windows-pe-header-layout-locate]]（PE 头布局定位）、[[code-analysis-reverse-unpacking-upack-overlapped-pe-header-ep]]（变形/重叠 PE 头）、[[code-analysis-reverse-windows-minimal-pe32-manual-construction]]（手工构造 PE）、[[code-analysis-reverse-windows-pe-add-tls-callback-manual-patch]]。
- 变体：`SizeOfRawData` 为 0 也可被恶意样本用来“让静态工具/加载器读不到节数据”；`NumberOfRvaAndSizes` 除老 OD 外也可能打其它解析器；`INT 2D` 还有“调试器里不抛异常”的常规反调试用法（见关联卡）。
- 边界：改字段前要备份；不同 PE（PE32/PE32+/DLL）`NumberOfRvaAndSizes` 偏移不同；若样本还有校验和/数字签名校验，改完头后需同步处理。

## 检测与防御

- 检测（分析侧）：PEView/脚本遍历可选头与节表，标出 `NumberOfRvaAndSizes != 0x10`、`SizeOfRawData == 0` 或 `SizeOfRawData < VirtualSize` 的节；对代码段搜索 `CD 2D`；对反汇编工具“无法识别函数”的区域尝试按 INT 2D 跳 1 字节后的入口重切。
- 防御（脚本处置）：用 pefile 等库自动把 `NumberOfRvaAndSizes` 归一为 0x10、按 `VirtualSize` 修复 `SizeOfRawData`、搜索并 nop `CD 2D` 后重跑；动态分析优先在可控虚拟机中运行，配合内存 dump 绕开这类静态/运行期错位伎俩；启用较新调试器/加载器遵循规范时的兼容处理。
