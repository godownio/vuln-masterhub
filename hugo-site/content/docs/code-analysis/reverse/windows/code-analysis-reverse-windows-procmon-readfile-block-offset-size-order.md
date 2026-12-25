---
id: code-analysis-reverse-windows-procmon-readfile-block-offset-size-order
title: 把闭源程序当 DBMS 逆向私有数据库：打补丁的 Process Monitor 抓 ReadFile 偏移/大小/顺序，定位数据文件并反推表记录结构与索引二分查找
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: procmon-readfile-block-offset-size-order-database-reverse
tags:
- reverse
- windows
- procmon
- readfile
- database
- file-format
- ntvdm
- methodology
- dynamic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:31:59+08:00'
  notes: 已对照原文及图20-24核对：十六进制Detail补丁ProcMon、过滤器 Process Name is ntvdm.exe + Operation is ReadFile、读到的文件集(MCData.idx/MCData.dat/XGROUPS.idx/FEULex.dat/LexInd.idx)、MCData.IDX 0x2c步进递减0x11a0→0x1174、LexInd 0x6c乱序读后FEULex 0x8299a Length 0xff 二分查找、MCData.DAT 0x1351514 Length 0x10 等均与原文/截图一致；已修正示例十进制Offset为原文截图值 400 640(原误写640)；无来源URL/文章ID泄漏；无受影响版本；未复现目标程序
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-procmon-readfile-block-offset-size-order/
draft: false
kb_aliases:
- ProcMon Detail 十六进制补丁
- ProcMon ReadFile 偏移 大小 顺序
- 块偏移量 块大小 读取顺序
- 把程序当 DBMS 逆向
- ntvdm.exe ReadFile 过滤
- LexInd FEULex 二分查找
- Process Monitor 数据库逆向
---

## 一句话结论

不知程序把某功能的数据存在哪个文件、结构如何时，可以把程序当 DBMS：用打过补丁（Detail 列里的十进制偏移/长度改成十六进制显示）的 Process Monitor，设 `Process Name is ntvdm.exe` + `Operation is ReadFile` 过滤，执行一次界面操作（选车、加载数据）后看被读的文件子集，再记录每次 ReadFile 的 Offset/Length 与读取顺序——块大小恒定即记录/索引项大小、偏移步长即记录跨度或二分查找步进、多次“随机”索引读后紧跟数据文件的一次精确读即“二分查找取偏移”，从而定位承载数据的文件并反推表/记录结构与访问算法。

## 原理

- **把程序当 DBMS**：闭源程序访问自己的私有数据文件，本质上是向“数据库”发查询；它不会启动时把所有文件读进内存，而是随用户操作按需读取。因此在界面上触发目标功能（选车、加载车辆数据、展开部件树）时，实际被 ReadFile 的那些文件就是承载该功能数据的子集；对没有可见依赖线索的入口（如“车辆零件”），可以从 UI 交互反推访问路径。
- **十六进制 Detail 补丁**：Process Monitor 默认在 Detail 列用十进制显示 Offset/Length（如 `Offset: 400 640, Length: 394`、`Offset: 92 672, Length: 2 048`），而逆向看的是十六进制块边界（`0x16a00`、`0x800`）。用打过补丁的 ProcMon（或导出后自行换算）把 Detail 列改成十六进制，即可直接与十六进制编辑器里的偏移对照。
- **过滤条件**：本例目标为 16 位 Windows 程序，运行在 NTVDM 下，故按 `Process Name is ntvdm.exe` 且 `Operation is ReadFile` 过滤；先停捕获 → 启动程序并进入初始界面 → 开始捕获 → 执行一次目标操作 → 停止。结果中只需关注少数数据文件（第一级部件树只读到 MCData.idx、MCData.dat、XGROUPS.idx、FEULex.dat、LexInd.idx；`XGROUPS.idx` 无部件树线索即可排除），字体/位图/资源文件等噪声可忽略。
- **块偏移与块大小 → 记录结构**：程序按块读取，一块通常就是一个记录或一条索引项。同一文件出现大量等长读取时，该长度即记录/索引项大小：如 MCData.IDX 以 `Length: 0x2c` 读取、偏移 `0x11a0 → 0x1174 → …` 递减；LexInd.IDX 多次 `Length: 0x6c`（另有 `0x4` 的短读）。偏移步长提示记录跨度或二分查找的步进；不同长度的读取说明命中不同表。由此可推出第一个表记录、记录大小、记录数量与表数量（进而判断文件内的表结构）。
- **读取顺序 → 算法与文件关系**：若索引文件出现一串看似“随机”的偏移读取，紧接着是对数据文件的一次“精确”读取（示例：LexInd.idx 多次 `Length: 0x6c` 后，FEULex.DAT 在 `Offset: 0x8299a` 读 `Length: 0xff`），本质是程序先在索引里二分查找字符串 ID 得到偏移，再按偏移到数据文件取出字符串——两条文件的结构（索引项 = ID + 偏移；数据文件 = 字符串池）由此可推断。读取顺序还给出研究顺序：程序先读的表往往要先弄明白，才看得懂后面的表。
- **边界**：只看到 I/O 行为，字段含义仍需结合 hex 视图与记录切分（见关联卡）；需能运行目标程序（含 NTVDM 16 位程序）；若程序把文件整读入内存缓存，则看不到细粒度块读，需改从内存断点入手。

## 触发条件

- 目标程序可在本地运行（Windows，本例为 NTVDM 下 16 位程序），能通过界面操作触发想研究的功能。
- 可运行 Process Monitor（Sysinternals）并设置进程名 + ReadFile 过滤；如需十六进制偏移则用打过补丁的版本或自行换算。
- 数据文件在本地可读路径（如 `C:\FNA_Data\`、`C:\MCFNA\`），目标进程有读权限。

## 利用步骤

1. 启动打过补丁的 ProcMon（Detail 列的 Offset/Length 显示为十六进制），添加过滤器 `Process Name is ntvdm.exe`、`Operation is ReadFile`，先停止捕获。
2. 启动目标程序完成初始加载；再开始捕获并执行一次目标操作（如选车 → 点“加载车辆数据” → 展开部件树），随后停止。
3. 查看本次被 ReadFile 的文件集合，去掉字体/BMP/资源等噪声，得到候选数据文件（如 MCData.idx、MCData.dat、FEULex.dat、LexInd.idx）。
4. 逐文件看 Offset/Length：找恒定 Length（记录/索引项大小）、偏移步长与递减/跳变序列（二分查找特征）；记录“索引文件多次读后紧跟数据文件一次读”的配对。
5. 用这些偏移/长度到十六进制视图对照切分记录字段（配合 Kaitai Struct 等方法），并按读取顺序决定先研究哪个表。
6. 对照 UI 操作验证字段含义与文件间引用（如选车后按 MCData.idx 的 part_list_offset 去 MCData.dat 取零件清单）。

## PoC

```text
Process Monitor 过滤器：
  Process Name is ntvdm.exe
  Operation is ReadFile
（Detail 列 Offset/Length 十六进制显示；未打补丁时为十进制如 Offset: 92672, Length: 2048）

十六进制观察样例：
  C:\MCFNA\MCFNA.EXE    Offset: 0x16a00, Length: 0x800（后续 0x17200/0x17a00/0x18200 步长 0x800）
  FNA_Data\Lex\LexInd.IDX   多次读取 Length: 0x4 / 0x6c，Offset 乱序跳变（如 0x114400、0x1ab0、0x1cb4…）
  FNA_Data\Lex\FEULex.DAT   Offset: 0x8299a, Length: 0xff   ← 索引多次读后的一次数据读（二分查找取字符串）
  FNA_Data\MCData.IDX   Offset: 0x11a0 → 0x1174 → 0x1148 → …，Length: 0x2c（递减步进）
  FNA_Data\MCData.DAT   Offset: 0x1351514, Length: 0x10；Offset: 0x668, Length: 0x14 …
```

```text
从块读推出的结论（示意）：
  MCData.idx：vehicle_id -> ai_major_id -> ai_minor_id -> part_list_offset(MCData.dat) -> image_offset(MCImage.dat)
  一次选车操作后先读 MCData.idx（按 0x2c 记录步进搜索），再按 part_list_offset 读 MCData.dat
```

说明：偏移/长度摘自文中截图，未复现目标程序。

## 变体与关联

- 变体：32/64 位程序把进程名过滤换成目标 EXE（或按 PID 过滤）；监控 WriteFile 可看程序更新记录的顺序；数据量大时导出 CSV 用脚本聚合偏移/步长。
- 变体：记录变长时关注定长头部或索引项；也可用“同一 UI 操作前后读取集合的差集”定位新增数据源。
- 关联：[[code-analysis-reverse-record-file-pattern-interval-kaitai-struct-field-inference]]（同篇另一半：拿到候选文件后按语义重复模式间距定记录大小，用 Kaitai Struct/ksv 逐字段推断语义）、[[code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll]]（同系列后续：用 WinDbg 对 16 位 NE 程序下 API 断点回溯调用方，定位图像处理 DLL）、[[code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp]]（同系列后续：复用 16 位 DLL 导出函数解压私有图像）。
- 边界：只覆盖文件访问行为，不含字段语义；若程序缓存整文件或使用内存映射，需改从内存/断点分析；不同样本的文件名、块大小均会变化。

## 检测与防御

- 该手法是面向闭源程序私有数据文件的逆向分析（黑盒观察 I/O），没有针对在线系统的攻击面。
- 对防护方而言：私有数据格式不应作为安全边界；若需阻止此类基于 I/O 观察的分析，可减少随操作变化的细粒度文件访问（预读入内存/加密数据文件），但根本上应把数据文件的机密性交给加密与访问控制。
- 分析侧注意：Process Monitor 会产生大量事件，先停捕获再操作可显著减少噪声；关注成功（SUCCESS）的 ReadFile 并排除资源文件。