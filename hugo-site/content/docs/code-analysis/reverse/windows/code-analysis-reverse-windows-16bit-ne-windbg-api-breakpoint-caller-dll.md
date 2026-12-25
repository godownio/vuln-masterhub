---
id: code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll
title: 16 位 NE 程序 WinDbg 逆向：0x10000–0xA0000 搜 API 前几字节下断，栈顶段:偏移回溯调用方，再用字节序列搜索定位所属 DLL
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: 16bit-ne-windbg-api-bytesearch-caller-trace-dll-identify
tags:
- reverse
- windows
- 16bit
- ne
- ntvdm
- windbg
- api-breakpoint
- caller-trace
- bytesearch
- dll-identification
- self-loading
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1388
  verified_at: '2026-12-19T16:58:49+08:00'
  notes: 已读全文 content.md 并逐张读全部 22 张图核对：0x10000-0xA0000 搜 API 前几字节(s 10000 A0000 / CreateDIBitmap 命中 0001d506、0002b3c6 等，图10/12)、CreateCompatibleBitmap 高频禁断、CreateDIBitmap 两次命中(图13)、dw ss:sp 取 [ss:sp]偏移/[ss:sp+2]段 与 u 2bcf:74da / u 1547:24b9(图14/15)、字节序列在 VBRUN300.dll 与 FNAUTIL2.dll 定位(原文正文)、WinDbg 6.12.0002.633(图09)均与原文一致；Process Monitor 偏移 0x4bb44c/0x84d8(图03)引用正确；无版本信息未设 affected_versions；卡内无来源/文章 ID 泄漏；dedup 仅与同篇另一卡 related 非同链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll/
draft: false
kb_aliases:
- 16 位 NE WinDbg 调试
- NTVDM 0x10000 A0000 搜索
- 16 位断点 段偏移 调用方
- 字节序列定位 DLL
- CreateDIBitmap 断点回溯
- NE 自加载 Shrinker 调试
- WinDbg 16位反汇编
---

## 一句话结论

逆向 16 位 Windows NE 程序（本例为带 Shrinker 自加载的业务程序）时，用 WinDbg 挂 NTVDM 调试：16 位模块统一加载在 0x10000–0xA0000 区间，在内存里按 WinAPI 例程前几字节 `s 10000 A0000 ...` 搜出 CreateDIBitmap 等例程并下断；断下后从栈上取 `[ss:sp]`（偏移）与 `[ss:sp+2]`（段）拼出调用方地址反汇编，再拿调用方指令字节序列到各 DLL 文件里搜索，就能把“显示图像时被调用的代码”映射回具体 16 位库（VBRUN300.dll / FNAUTIL2.dll），最终锁定解压/显示图像的目标导出函数。

## 原理

- **为什么只能 WinDbg**：目标 NE 文件带自加载（self-loading，类似 PE TLS，在传给 OEP 前先执行，本例用于解压 Shrinker 打包的原代码），16 位 Open Watcom / Insight Debugger 因自加载起不来；OllyDbg 1/2 通过 NTVDM 调 NE 在 16 位断点处抛异常；x64dbg 不支持 NE。WinDbg 能区分 NE 模块与 NTVDM 的 PE 库、能在软/硬断点停下并反汇编 16 位代码（segment:offset 形式；反汇编窗口显示有毛病但命令窗口正常）。
- **内存布局**：所有 16 位模块加载到 0x10000–0xA0000（类似实模式内存布局），所以可以直接在该区间按字节搜索 16 位 WinAPI 例程：
  ```
  0:007> s 10000 A0000 55 8B EC 68 3B 25 56 57 8B 46 14 8B 4E 16 BF 00 00 E8 BE EE 5F 5E 0B C0 74 06
  0001d506 ...
  0002b3c6 ...
  ```
  同法搜 CreateBitmap / CreateBitmapIndirect / CreateCompatibleBitmap / CreateDIBSection 等前几字节并 `bp <addr>`（LoadBitmap 没搜到，未采用）。
- **断点取样找“真正相关”的调用**：恢复执行后 CreateCompatibleBitmap 每次都命中（界面正常重绘都会调用）→ 禁用该断点；再选车、浏览零件树，让零件图显示时只有 CreateDIBitmap 命中两次——它就是图像显示/解码路径。
- **从栈回溯调用方**：16 位远调用把返回地址压成两个字，`dw ss:sp` 可见 `[ss:sp]`=偏移、`[ss:sp+2]`=段；拼成 `段:偏移` 后 `u` 反汇编（原文两次命中分别得到 `2bcf:74da` 与 `1547:24b9`）。
- **字节序列定位 DLL**：把调用方指令字节序列（如 `8B F8 83 3E 08 1F 00 74 2C 83 7E FA 00 74 15 FF`、`8B F8 83 7E F4 00 74 0D FF 76 FE FF 76 F4 6A 00`）拿到各 DLL 文件里搜，分别命中 VBRUN300.dll（Visual Basic 运行时）与 FNAUTIL2.dll——于是找到实现图像处理的库。

## 触发条件

- 待分析目标是 16 位 Windows NE（.EXE/.DLL），可在 NTVDM 下运行（32 位 Windows 或支持 NTVDM 的环境）。
- 使用 WinDbg（本例 6.12.0002.633 x86）能附加/启动 NTVDM 并下断。
- 已知或能猜出目标 WinAPI 例程（BMP 相关：CreateBitmap、CreateBitmapIndirect、CreateCompatibleBitmap、CreateDIBitmap、CreateDIBSection、LoadBitmap）的机器码前几字节，可提前从对应系统 DLL 提取。

## 利用/分析步骤

1. 用 WinDbg 启动目标（例：`C:\MCFNA\MCFNA.EXE`）；确认命令窗口出现 `ModLoad` 的 16 位模块列表（含 VBRUN300.DLL、FNAUTIL2.DLL 等）。
2. 用 `s 10000 A0000 <API 前几字节>` 在 16 位模块区搜 API 入口；记下命中地址并对候选下 `bp`。
3. `g` 运行后触发业务操作（选择车辆/浏览零件树/显示零件图），观察哪个断点只在图像显示相关时刻命中（例 CreateDIBitmap 两次）；对高频无关断点 `bd`/删掉。
4. 断下后 `dw ss:sp`，取 `[ss:sp]` 偏移与 `[ss:sp+2]` 段拼出调用方，`u 段:偏移` 反汇编。
5. 把调用方反汇编字节序列在程序目录下的 DLL 文件中搜索，确定所属 16 位库及其导出函数（`GetCompressedImage` 等），为下一步动态复用做准备。
6. 可配合 Process Monitor 观察 `ReadFile` 偏移/长度（如 MCImage.DAT 的 `Offset 0x4bb44c Length 0x84d8`）定位图像数据所在文件与范围。

## PoC

```text
0:007> s 10000 A0000 55 8B EC 68 3B 25 56 57 8B 46 14 8B 4E 16 BF 00 00 E8 BE EE 5F 5E 0B C0 74 06
0001d506 55 8b ec 68 3b 25 56 57-8b 46 14 8b 4e 16 bf 00 U..h;%VW.F..N...
0002b3c6 55 8b ec 68 3b 25 56 57-8b 46 14 8b 4e 16 bf 00 U..h;%VW.F..N...
0:007> bp 0001d506
0:002> g
Breakpoint 7 hit
...
036f:24a6 55             push    bp
0:002> dw ss:sp
1fa7:6b92  24b9 1547 0000 0000 354f 0068 354f 0004
...
0:002> u 1547:24b9
1547:24b9 8bf8           mov     di,ax
1547:24bb 833e081f00     cmp     word ptr ds:[1F08h],0
1547:24c0 742c           je      24EE
...
```

## 变体与关联

- 找到库后复用其导出函数（16 位 Open Watcom 调用程序把 HBITMAP 存成 BMP）见 [[code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp]]。
- 现代 PE/Windows 逆向常规入口：[[code-analysis-reverse-windows-pe-header-layout-locate]]、[[code-analysis-reverse-windows-pe-import-reloc-parser]]。
- 其它“用断点回溯调用方 + 特征搜库”的通用思路可推广到 32/64 位：在系统 API/导出函数下断，栈上取返回地址，再用 xref/特征码回到调用模块。
- 边界：WinDbg 反汇编窗口对 16 位显示有问题（用命令窗口 `u`/`dw`）；NTVDM 仅 32 位 Windows 可用；无符号/无调试信息时需要靠 API 前几字节模式。

## 检测与防御

- 该手法面向遗留 16 位程序的格式/算法逆向（黑盒函数复用），没有针对在线系统的攻击面；对防护方而言：遗留程序既然作为黑盒被调用即可被当作“算法预言机”，关键数据/权限不应依赖其格式的不公开性。
- 若需要阻止此类分析：给关键库加反调试/完整性校验（对 NTVDM 环境有限）、不随包分发调试符号与明文导出语义；但根本上应把这类闭源格式视为公开可逆向。
