---
id: code-analysis-reverse-anti-debug-load-config-globalflagsclear
title: Load Config GlobalFlagsClear 反调试：IMAGE_LOAD_CONFIG_DIRECTORY.GlobalFlagsClear 非零即判定被隐藏调试器调试，置 0 绕过
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: load-config-globalflagsclear-antidebug
tags:
- windows
- anti-debug
- pe
- load-config
- globalflagsclear
- reversing
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1314
  verified_at: '2026-12-15T23:41:22+08:00'
  notes: 已对照原文全文核对（原文无图片）：Load Config IMAGE_LOAD_CONFIG_DIRECTORY.GlobalFlagsClear 检查与 CheckGlobalFlagsClearInProcess/InFile 代码与原文一致，卡内对原文判据标注「原文表述」得当；与既有 PEB 字段/TLS 回调反调试卡为不同检测点，非重复。无CTF名，domain与path一致，无sources，无版本/CVE。未验证点：绕过步骤为分析侧通用推导，原文未给实机 PoC，本方未复现。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-load-config-globalflagsclear/
draft: false
kb_aliases:
- GlobalFlagsClear 反调试
- IMAGE_LOAD_CONFIG_DIRECTORY 反调试
- Load Config 隐藏调试器检测
- GlobalFlagsClearInProcess
- GlobalFlagsClearInFile
---

## 一句话结论

Windows 样本可解析自身 PE 的 Load Config 目录（`IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` → `IMAGE_LOAD_CONFIG_DIRECTORY.GlobalFlagsClear`），分别检查进程内存中的映像与磁盘上的自身文件：该字段正常应为 0（默认构建不含该结构或字段为 0），一旦非零即判定存在隐藏调试器在工作并退出；绕过方式是在检查前把内存中的 `GlobalFlagsClear` 写 0，或 patch 掉 `!= 0` 的比较/退出分支（针对文件检查则改磁盘字段或跳过对应检查函数）。

## 原理

- **字段语义**：PE 可选头数据目录 `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` 指向 `IMAGE_LOAD_CONFIG_DIRECTORY` 结构，其中 `GlobalFlagsClear` 表示应重置 PEB `NtGlobalFlag` 的哪些标志（与调试/heap 校验用的 `FLG_*` 是同一套标志）。原文指出默认情况下可执行文件不带该结构，或字段为 0。
- **反调试判据**（原文表述）：若可执行文件初始未带上述结构或 `GlobalFlagsClear=0`，而磁盘或内存中该字段出现非零值，说明有隐藏调试器正在工作——样本据 `exit(-1)`。原文将这种“内存/磁盘 GlobalFlagsClear 非零检查”列为非常流行的反调试技术。
- **两种检查**：
  - `CheckGlobalFlagsClearInProcess`：`GetModuleHandle(NULL)` 取自身映像基址 → 解析 DOS/NT 头 → `OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress` 定位内存中的 Load Config（映像 VA 可直接用）→ 读 `GlobalFlagsClear`，非 0 即退出。
  - `CheckGlobalFlagsClearInFile`：`GetModuleFileName` 取自身路径 → `CreateFile`/`CreateFileMapping`/`MapViewOfFile` 映射磁盘文件（配合按 `.rdata` 节把 RVA 换算成文件偏移的辅助函数）→ 同样读 `GlobalFlagsClear`，非 0 即退出。双检查使只改内存或只改文件都不足以同时绕过。
- **为什么成立**：`GlobalFlagsClear` 在正常未调试构建里恒为 0，检查只读这一个字段并做零值比较，逻辑简单且不调用 `IsDebuggerPresent`/`NtQueryInformationProcess` 等敏感 API，常规 API 断点不易命中；读内存与读磁盘形成交叉校验。
- **绕过原理**：该字段位于用户态可写页/可映射数据中，检查本身只是“读字段 → 比较 → 退出”。在检查执行前把内存中的 `GlobalFlagsClear` 写 0，或让比较结果/条件跳转走向“通过”分支，即可解除保护；若同时做了磁盘文件映射检查，可先改磁盘文件字段或在调试器中直接跳过该检查函数。

## 触发条件

- 目标为 Windows PE，启动阶段调用上述内存/磁盘 Load Config 检查，命中（`GlobalFlagsClear != 0`）即 `exit`/`TerminateProcess`。
- 样本存在 `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` 数据目录且字段在正常环境下为 0（原文检查代码未判断目录 RVA 是否为 0，直接按该指针读取）。
- 分析者能读写目标进程内存（调试器/注入）或修改 PE 文件。
- 样本未对该字段做加密/与系统调用交叉校验。

## 利用步骤

1. 用 PE 工具或调试器查看数据目录 `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` 的 RVA/Size，定位 `IMAGE_LOAD_CONFIG_DIRECTORY.GlobalFlagsClear` 的地址（内存中为映像基址 + 目录 VA + 字段偏移；磁盘中需按节换算 RVA→文件偏移）。
2. 定位检查函数：可对 `GetModuleFileName` + `CreateFile`/`CreateFileMapping`/`MapViewOfFile` 的映射序列下断，或对 Load Config 字段的读取下内存访问断点。
3. 绕过：在检查前把内存中的 `GlobalFlagsClear` 写 0；或把对 `GlobalFlagsClear != 0` 的比较/条件跳转改掉，使退出分支不执行；对 InFile 检查可先修改磁盘文件中的字段，或在调试器中跳过该检查函数。
4. 继续运行确认不再退出；若样本同时还有 PEB `NtGlobalFlag`、Heap Flags 等检测，需逐一处处理。

## PoC

原文未提供可直接运行的样本；以下为其内存检查逻辑的最小化形式（原文还有对应的磁盘映射检查）：

```c
// CheckGlobalFlagsClearInProcess 的核心
PBYTE base = (PBYTE)GetModuleHandle(NULL);
PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
PIMAGE_LOAD_CONFIG_DIRECTORY cfg = (PIMAGE_LOAD_CONFIG_DIRECTORY)(base +
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress);
if (cfg->GlobalFlagsClear != 0) { /* Stop debugging program! */ exit(-1); }
```

文件检查（`CheckGlobalFlagsClearInFile`）：`GetModuleFileName(NULL)` → `CreateFile` 只读打开自身 → `CreateFileMapping`/`MapViewOfFile` 映射 → 按节把 `DataDirectory[LOAD_CONFIG].VirtualAddress` 换算为文件偏移后读 `GlobalFlagsClear`，非 0 即退出。绕过操作：检查前将字段写 0，或 patch 比较/退出分支（未在实机执行）。

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-peb-fields-patch]]（同一文章来源涉及的 PEB `BeingDebugged`/`NtGlobalFlag`/`ProcessHeap Flags/ForceFlags` 检查与补丁，已有卡）；[[code-analysis-reverse-anti-debug-tls-callback-pe-null-patch]]（同一文章来源的 TLS 回调反调试与静态清零绕过，已有卡）。
- 本卡只提炼原文中未被既有卡覆盖的 Load Config `GlobalFlagsClear` 检查；原文其余小节（`IsDebuggerPresent`、PEB 与 WOW64 PEB64 获取、`NtGlobalFlag`、Heap Flags/ForceFlags、TLS 回调）已属既有卡同场景，未重复建卡。
- 变体：可同理检查 `GlobalFlagsSet`；内存映像与磁盘文件分别校验可作为“内存/磁盘一致性”类反调试的通用模式复用。
- 边界：若 `LOAD_CONFIG` 目录不存在而样本仍按该指针读取，可能读到非结构数据造成误判（原文代码未判目录是否为 0）；实机分析应以目标系统版本的结构偏移为准。

## 检测与防御

- 检测：样本解析自身 PE 的 `DataDirectory[LOAD_CONFIG]` 读取 `GlobalFlagsClear` 并条件退出；出现 `GetModuleFileName` + `CreateFile`/`CreateFileMapping`/`MapViewOfFile` 映射自身文件的组合；调试时对该字段下内存访问断点观察读写。
- 防御（反反调试）：不依赖单一可写字段判调试，可把 Load Config 字段与系统调用返回值/PEB 多字段交叉校验；对 Load Config 与关键代码段做完整性校验；把检测分散到多处/多线程。
- 分析侧：在检查处用硬件断点观察并直接改跳转，或脚本化将 `GlobalFlagsClear` 写 0；不要只改 PEB 字段而遗漏 Load Config 检查。
