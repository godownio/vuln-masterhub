---
id: code-analysis-dynamic-debugging-windbg-preview-ttd-replay-call-args-root-cause
title: WinDbg Preview 时空旅行调试（TTD）回退定位崩溃根因：录制 TTD 跟踪后用 dx @$cursession.TTD.Calls("模块!函数") 列调用、SeekTo()/p-/g- 回退到调用前，dds esp/dc 转储参数与结构体
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: windbg-preview-ttd-linq-call-replay-args-root-cause
tags:
- windows
- windbg
- ttd
- time-travel-debugging
- debugging
- crash-analysis
- root-cause
- reverse
- fuzzing
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:17:05+08:00'
  notes: 已对照原文及图4-图10核对：WinDbg Preview 1.0.1805.17002 Launch executable (advanced)+Record process with Time Travel Debugging、g-/p-/!tt 说明、dx @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord") 三调用及 [2] TimeStart 2113:3DB、SeekTo() 后 p- 回到 CommonEnumMetaFile+0x3a0 的 call、dds esp L4（hdc=9f211284/lpHandleTable=19a2cf38/lpMR=19a0cee6/noObjs=00003030）、dc lpMR、ub 758286ec、g 758286e6 后 dds esp LD 13 参数、dc lpbmi=19a3af94、!heap -p -a 定位 LocalAlloc(+0x3f506, UserSize 0x84) 均一致。卡片为调试方法卡；上篇未给最终根因，未建漏洞卡，合理。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-windbg-preview-ttd-replay-call-args-root-cause/
draft: false
kb_aliases:
- WinDbg Preview 时空旅行调试
- TTD 回退调试
- Time Travel Debugging
- TTD.Calls LINQ 查询
- SeekTo 回退定位
- 崩溃根因回退定位
- WinDbg 录制跟踪
---

## 一句话结论

对模糊测试得到的 Windows 崩溃样本，用 WinDbg Preview 的时空旅行调试（TTD）在启动目标时录制跟踪，崩溃后用 LINQ 查询 `dx @$cursession.TTD.Calls("模块!函数")` 列出跟踪中该函数的每次调用，再以 `.TimeStart.SeekTo()` / `p-` / `g- <地址>` / `ub` 回退到调用执行前，用 `dds esp L<n>` 转储实参、`dc` 转储指针指向的结构与内存，沿“崩溃点（如 memcpy 越界读）→ 调用者 → 输入字段”还原根因，不必靠反复重跑来碰运气。

## 原理

- **TTD 录制与回退**：WinDbg Preview 的 `Launch executable (advanced)` 或 `Attach to process` 勾选 “Record process with Time Travel Debugging” 后会把进程执行录成跟踪；崩溃后仍可反向运行：`g-` 反向继续、`p-` 回退一条命令（`p-10` 回退 10 条）、`!tt 00` 回到跟踪初始、`!tt 50` 回到跟踪中间时刻（百分比）。录制时所有内存/堆分配与偏移信息都被保留，所以可在任意更早时刻考察函数参数与内存（如 `!heap -p -a <地址>` 查看该地址的分配大小与分配调用栈）。
- **TTD.Calls LINQ 查询**：`dx -r1 @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")` 返回跟踪中该函数全部 Call 事件的数组（示例为 `[0x0]`~`[0x2]` 三个）；展开 `[2]` 可见 `EventType`、`ThreadId`、`UniqueThreadId`、`TimeStart`/`TimeEnd`（如 `2113:3DB`）、`Function`、`FunctionAddress`、`ReturnAddress`、`ReturnValue`、`Parameters`。`... [2].TimeStart.SeekTo()` 直接跳到该调用刚发生的时刻（`Setting position: 2113:3DB`，断在函数入口）；再 `p-` 一条就到调用者的 `call` 指令，看清调用点与现场寄存器。
- **为什么要回退到调用前**：崩溃现场（如 `ucrtbase!memcpy+0x507` 的 `mov edx, dword ptr [esi]`，esi 指向未映射页）只说明“读崩了”，不说明“参数从哪来”。回退到上层调用（PlayMetaFileRecord、StretchDIBits 等）后，栈上实参与指针指向的结构（METARECORD、BITMAPINFO/BITMAPINFOHEADER）都还在，可与 crasher 文件字节逐一对照，找出究竟是哪些输入字段流入越界拷贝。
- **参数与结构读取**：x86 调用约定下实参在栈顶，`dds esp L<n>` 按符号转储 N 个参数（如 PlayMetaFileRecord 的 `hdc / lpHandleTable / lpMR / noObjs`；StretchDIBits 的 13 个参数）；`dc <ptr>` 转储指针指向的内存；`ub <返回地址>` 反向反汇编看调用前指令；`g <地址>` 正向运行到地址，`g- <地址>` 反向运行到地址。
- **示例链路**：崩溃栈 `gdiplus!GdipLoadImageFromFile → GpImage::LoadImageW → ... → GDI32!PlayMetaFileStub → gdi32full!PlayMetaFile → CommonEnumMetaFile → PlayMetaFileRecord → GDI32!StretchDIBits → StretchDIBitsImpl → MF_AnyDIBits → MRBDIB::vInit → ucrtbase!memcpy`；`kv` 先拿到全栈，TTD 回退到 `CommonEnumMetaFile+0x3a0` 的 `call PlayMetaFileRecord` 与 `PlayMetaFileRecord+0x3f3e6` 的 `call dword ptr [_imp__StretchDIBits]`，读出 13 个参数中大量 `0x30303030`（最小化输入的 0x30 填充字节）及 `lpbmi=19a3af94` 指向的 BITMAPINFO；`!heap -p -a esi` 显示目标地址来自 `PlayMetaFileRecord+0x3f506` 的 `LocalAlloc`（UserSize 0x84）。

## 触发条件

- Windows 10 x64 等支持 WinDbg Preview TTD 的系统；以管理员身份运行 WinDbg Preview（录制 TTD 需要）。
- 有能稳定复现崩溃的目标程序与输入文件（fuzzer 得到的 crasher，建议先用 afl-tmin 之类最小化）。
- 崩溃能在录制的那一次运行中复现；目标不属于 TTD 不支持的场景（如部分内核/受保护进程）。
- 有符号时可按函数名查询；无符号时按 `模块!符号+偏移` / 返回地址判断。

## 利用步骤

1. 准备 crasher（可先用 WinAFL 版 `afl-tmin` 最小化以减少无关字节）。
2. WinDbg Preview → File → Start debugging → Launch executable (advanced)：填 Executable（harness，如 `GdiRefactor.exe`）与 Arguments（crasher 路径），勾选 “Record process with Time Travel Debugging”，设置 Output directory；继续运行到崩溃。
3. 崩溃后 `kv` 看完整栈（memcpy 越界读 → MRBDIB::vInit → MF_AnyDIBits → StretchDIBitsImpl → GDI32!StretchDIBits → PlayMetaFileRecord → CommonEnumMetaFile → PlayMetaFile → PlayMetaFileStub → GetEmfFromWmfData → ... → GpImage::LoadImageW → GdipLoadImageFromFile）。
4. 选可疑层（如 PlayMetaFileRecord）：`dx -r1 @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")` 列出全部调用；展开目标调用 `[2]` 查看 `TimeStart`/`ReturnAddress`/`ReturnValue`。
5. `dx @$cursession.TTD.Calls("...")[2].TimeStart.SeekTo()` 回退到该调用入口；`p-` 到调用前（`CommonEnumMetaFile+0x3a0: call PlayMetaFileRecord`）；`ub <RetAddr>`、`g- <call 地址>` 辅助定位调用点。
6. 在调用前 `dds esp L4` 转储参数（hdc/lpHandleTable/lpMR/noObjs）；`dc <lpMR>` 与 hex editor 中 WMF 的 big-endian LPMETARECORD 对照。
7. 对下一层 StretchDIBits：`ub <RetAddr>` 找到 `call dword ptr [_imp__StretchDIBits]`，`g <call 地址>` 到调用点，`dds esp LD` 读 13 个参数（hdc, xDest, yDest, DestWidth, DestHeight, xSrc, ySrc, SrcWidth, SrcHeight, *lpBits, *lpbmi, iUsage, rop）。
8. `dc <lpbmi>` 查看 BITMAPINFO（bmiHeader 等字段）并用 `!heap -p -a <esi>` 查崩溃地址的分配来源；把各字段与 crasher 文件偏移对应，确定哪个记录字段流入 memcpy 的指针/长度 → 根因。

## PoC

```text
# 崩溃现场（TTD 录制运行；异常信息含 Time Travel Position）
(1fc0.1c3c): Access violation - code c0000005 ...
ucrtbase!memcpy+0x507:
76020b37 8b16            mov     edx,dword ptr [esi]  ds:002b:19a3b000=????????
0:000> kv
 # ChildEBP RetAddr  Args to Child
00 ... 76d6e086 ... ucrtbase!memcpy+0x507
01 ... gdi32full!MRBDIB::vInit+0x7d
02 ... gdi32full!MF_AnyDIBits+0x167
03 ... gdi32full!StretchDIBitsImpl+0xef
04 ... GDI32!StretchDIBits+0x43
05 ... gdi32full!PlayMetaFileRecord+0x3f3ec
06 ... gdi32full!CommonEnumMetaFile+0x3a5
07 ... gdi32full!PlayMetaFile+0x1d
08 ... GDI32!PlayMetaFileStub+0x22
09 ... gdiplus!GetEmfFromWmfData+0x4f5
0a ... gdiplus!GetEmfFromWmf+0x69
0b ... gdiplus!GetHeaderAndMetafile+0x1b970
0c ... gdiplus!GpMetafile::InitStream+0x4c
0d ... gdiplus!GpMetafile::GpMetafile+0xc2
0e ... gdiplus!GpImage::LoadImageW+0x36
0f ... gdiplus!GdipLoadImageFromFile+0x51

0:000> dx -r1 @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")
@$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")
    [0x0]
    [0x1]
    [0x2]
0:000> dx -r1 @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")[2]
    EventType        : Call
    ThreadId         : 0x1c3c
    UniqueThreadId   : 0x2
    TimeStart        : 2113:3DB [Time Travel]
    TimeEnd          : 2113:34C [Time Travel]
    Function         : UnknownOrMissingSymbols
    FunctionAddress  : 0x757e9300
    ReturnAddress    : 0x757e9164
    ReturnValue      : 0x3000000000
    Parameters

0:000> dx @$cursession.TTD.Calls("gdi32full!PlayMetaFileRecord")[2].TimeStart.SeekTo()
Setting position: 2113:3DB
Time Travel Position: 2113:3DB
gdi32full!PlayMetaFileRecord:
757e9300 8bff            mov     edi,edi
0:000> p-
Time Travel Position: 2113:3DA
gdi32full!CommonEnumMetaFile+0x3a0:
757e915f e89c010000      call    gdi32full!PlayMetaFileRecord (757e9300)

0:000> dds esp L4
0078f5d4  9f211284 <== hdc
0078f5d8  19a2cf38 <== lpHandleTable
0078f5dc  19a0cee6 <== lpMR
0078f5e0  00003030 <== noObjs
0:000> dc 19a0cee6
19a0cee6  00000042 30303043 00013030 30303030  B...C000.0000

0:000> g 758286e6
gdi32full!PlayMetaFileRecord+0x3f3e6:
758286e6 ff1588d08975    call    dword ptr [gdi32full!_imp__StretchDIBits (7589d088)]
0:000> dds esp LD
0078f4b4  9f211284 <== hdc
0078f4b8  00003030 <== xDest
0078f4bc  00003030 <== yDest
0078f4c0  00003030 <== DestWidth
0078f4c4  00003030 <== DestHeight
0078f4c8  00003030 <== xSrc
0078f4cc  00003030 <== ySrc
0078f4d0  00003030 <== SrcWidth
0078f4d4  00003030 <== SrcHeight
0078f4d8  19a3affa <== *lpBits
0078f4dc  19a3af94 <== *lpbmi
0078f4e0  00000001 <== iUsage
0078f4e4  30303030 <== rop
0:000> dc 19a3af94
19a3af94  00000066 30303030 30303030 00200000  f...00000000.. .
```

```text
# 崩溃地址的分配来源（页堆信息）
0:000> !heap -p -a esi
    address 08632000 found in
    _DPH_HEAP_ROOT @ 5781000
    in busy allocation (  DPH_HEAP_BLOCK: ... UserAddr ... UserSize - VirtAddr ... VirtSize)
                                 ...:     8631f78    84 -  8631000   2000
    ...
    verifier!AVrfDebugPageHeapAllocate+0x240
    ntdll!RtlDebugAllocateHeap+0x3c
    ...
    KERNELBASE!LocalAlloc+0x80
    gdi32full!PlayMetaFileRecord+0x3f506
```

## 变体与关联

- 关联：[[code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate]]（WinDbg 崩溃栈 `dps`/`ub`/`sxe ld` 回溯定位溢出函数）、[[code-analysis-dynamic-debugging-windbg-dmp-pdb-ida-address]]（dump/PDB 地址对齐）、[[code-analysis-dynamic-debugging-hardware-breakpoint-dr6-single-step-source]]。
- 关联：[[code-analysis-dynamic-fuzzing-winafl-afl-tmin-windows-crasher-minimize]]（TTD 之前先用 WinAFL 版 afl-tmin 最小化 crasher）、[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（AFL 入门与面板指标）。
- 变体：TTD 也可用 Attach to process 录制；跟踪内除 `TTD.Calls` 外还可按内存访问等事件查询时间线；除 `g-`/`p-` 外可用 `!tt <百分比>` 直接跳到任意位置；无符号时按 `模块基址+偏移` 与返回地址查询。
- 边界：TTD 录制有明显开销、跟踪文件大且需要管理员；部分受保护/内核场景不支持；反调试或不可复现的崩溃无法录制；TTD 只提供服务现场，根因结论仍需结合 IDA 反汇编、hex 编辑器和输入文件对照。

## 检测与防御

- 该手法用于漏洞研究/崩溃根因分析，不直接构成攻击；对防守方：修复崩溃根因（如对 WMF/EMF 记录字段与 DIB 参数做严格边界校验），及时打补丁。
- 检测：以调试/跟踪方式运行进程（WinDbg Preview TTD 需管理员，并会生成大体积跟踪目录）在受控主机上可被审计；可疑样本分析应在隔离环境进行。
- 分析注意：TTD 跟踪包含进程内存，可能含敏感数据，注意保存与清理；crasher 是不可信输入，不要在主工作机直接喂给目标程序。
