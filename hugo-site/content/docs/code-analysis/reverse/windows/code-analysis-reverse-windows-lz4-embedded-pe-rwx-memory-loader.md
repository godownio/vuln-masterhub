---
id: code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader
title: Qt 伪装加载器：内嵌 LZ4 压缩 PE 解压到堆后拷入 RWX 内存并调用 DllEntryPoint
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: lz4-embedded-pe-rwx-memory-dllentrypoint
tags:
- windows
- lz4
- loader
- malware
- in-memory
- virtualalloc
- pe
- dllentrypoint
- qt
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1141
  verified_at: '2026-12-13T09:46:59+08:00'
  notes: 已对照原文及31张截图核对LZ4解压、RWX内存与DllEntryPoint调用链；将PE头偏移由0x100修正为0x80（x64dbg dump实测）；场景与手法一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader/
draft: false
kb_aliases:
- LZ4_decompress_safe 内存加载
- 内嵌 LZ4 压缩载荷
- Qt 桌面程序伪装加载器
- VirtualAlloc RWX 执行 PE
- 内存 PE 调用 DllEntryPoint
- 无文件落盘加载器
---

## 一句话结论

伪装成 Qt Widgets 桌面程序的加载器把恶意逻辑藏在 `main` 参数处理后的末端调用链里：先用 `malloc(0x1E2600)` 申请缓冲，`LZ4_decompress_safe` 把内嵌在自身镜像数据段中的压缩 PE 解到堆，再 `VirtualAlloc(..., MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` + `memcpy` 拷入可执行内存并直接转入执行；随后在内存中解析这个 PE、调用其 `DllEntryPoint`（`fdwReason==DLL_PROCESS_ATTACH` 时进入恶意主逻辑）。整个第二阶段没有文件落盘，磁盘上只留最初的“白”程序。

## 原理

- **白文件伪装**：样本为 PE64 GUI、MSVC++ 2017 编译、静态链接 Qt；导出表里还保留 Qt 工程模板的默认名字（形如 `QtWidgetsApplication1.exe`），说明恶意代码是在标准 Qt Widgets 工程里植入的，外观与普通桌面软件一致。
- **恶意逻辑的藏法**：`main` 先调用 `GetCommandLineW`/`CommandLineToArgvW` 处理参数，再做一串普通初始化调用，最后一个调用进入包装函数；包装函数内部又调用多个子函数，末端才进入真正的加载函数（IDA 中表现为 `sub_14001BF10`、`sub_140247910`… 之后调用加载子函数）。因此静态分析要从 `main` 尾部调用链和 `LZ4_decompress_safe`/`VirtualAlloc` 的交叉引用回溯，而不是搜网络或注册表 API——恶意代码放在“最后一个函数”里。
- **LZ4 解压**：`LZ4_decompress_safe(src, dst, compressedSize, dstCapacity)` 中 `src` 指向镜像内的内嵌数据（无外部文件、无网络），`dst` 是 `malloc(0x1E2600)` 得到的堆缓冲。LZ4 是合法压缩库 API，静态特征弱，且解压数据即载荷本身。
- **RWX 执行**：以解压返回长度为大小调用 `VirtualAlloc(NULL, size, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, 0x40 /*PAGE_EXECUTE_READWRITE*/)`，`memcpy` 后直接 `call` 该内存（异常路径再 `VirtualFree(..., 0x8000 /*MEM_RELEASE*/)`）。这一步决定其免杀性质：载荷不是由 `LoadLibrary` 映射，不产生模块加载记录。
- **载荷形态**：解压结果是完整 x64 PE——x64dbg 内存 dump 可见 `MZ` 头、DOS stub（含 “This program cannot be run in DOS mode” 提示串）以及偏移 0x80 处的 `PE\0\0` 头。调试时可见加载器扫描/定位该内存 PE 的入口并 `call` 到其 `DllEntryPoint`（IDA 反编译为 `DllEntryPoint(hinstDLL, fdwReason, lpReserved)`，`fdwReason==1` 时调用主逻辑子函数）。
- **为什么有效**：无第二阶段文件、无 LoadLibrary 模块记录，基础文件扫描只能看到白程序；但 RWX 内存页、`malloc`→`LZ4_decompress_safe`→`memcpy`→`call` 的组合，以及内存中出现 MZ/PE 头都是 EDR 的强检测点。

## 触发条件

- 直接运行伪装的 Qt 程序（PE64 GUI），或由上层投递器拉起。
- 通过加载器内置的时间门（见“变体与关联”）后才会进入解密/加载分支。
- 进程可申请 RWX 内存（普通用户默认可以）。

## 利用步骤

1. 运行伪装程序，`main` 处理命令行参数后经包装函数调用到末端加载函数。
2. 加载函数执行时间门等预检查。
3. `malloc(0x1E2600)` 申请解压缓冲。
4. `LZ4_decompress_safe` 将内嵌压缩数据解压到堆，返回解压长度。
5. `VirtualAlloc(..., size, 0x3000, 0x40)` 申请 RWX 内存，`memcpy` 拷贝解压结果后调用。
6. 转入内存 PE，解析 PE 结构、定位入口。
7. 调用其 `DllEntryPoint`；`DLL_PROCESS_ATTACH` 分支进入第二阶段（见关联卡）。

## PoC

机制最小化示意（非原文样本，仅演示“LZ4 解压 → RWX → 执行”这一段；真实样本的解压结果是 PE，需要加载器自己的 PE 解析逻辑去定位入口）：

```c
void run_lz4_blob(const unsigned char *src, int src_len, int cap) {
    unsigned char *heap = malloc(cap);
    int n = LZ4_decompress_safe((const char *)src, (char *)heap, src_len, cap);
    if (n <= 0) return;
    void *exec = VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE,
                              PAGE_EXECUTE_READWRITE);
    if (!exec) return;
    memcpy(exec, heap, n);          /* 内存中再按 PE 结构定位 DllEntryPoint */
    ((void (*)(void))exec)();
}
```

分析侧验证：在 `LZ4_decompress_safe` 返回处或 `VirtualAlloc` 返回处下断，dump 缓冲即可拿到内存中的 PE 文件（可再用 PE 工具解析导入表与 DllEntryPoint）。

## 变体与关联

- [[code-analysis-reverse-anti-debug-file-marker-remotedebugger-av-process-enum]]：同一加载链下一阶段（内存 DLL 的 `DllEntryPoint`）里的 `code.jpg` 标记 + `CheckRemoteDebuggerPresent` + Toolhelp32 枚举 `360tray.exe` 反调试组合，已单独成卡。
- [[code-analysis-reverse-windows-3cx-signed-installer-ffmpeg-dll-sideload-rc4-memory-dll]]：同为内嵌载荷内存加载，但 3CX 链用 RC4 解密并调 `DllGetClassObject`；本卡用 `LZ4_decompress_safe`，载荷是完整 PE、调用 `DllEntryPoint`。
- [[code-analysis-reverse-windows-bloodalchemy-loader-aes-fnv-lznt1]]：用 AES-128-CBC + FNV-1a + LZNT1 多段解密；压缩算法与调用方式不同，可对照“合法压缩库当解密层”的同类思路。
- **时间门**：加载函数前半段先 `time64`/`localtime64` 取当前时间，把 `struct tm` 改写为 2024-10-15 0 点（`tm_year=0x7C`、`tm_mon=9`、`tm_mday=0x0F`）后 `_mktime64` 求固定时间戳，再 `difftime64(固定时间戳, 当前时间)` 与 0 做 `comisd` + `ja` 比较，命中则 `ExitProcess(1)`。按截图指令语义，当前系统时间晚于该固定时间戳时进入退出分支；原文将其归类为“时间对比反虚拟机对抗”。动态分析时若样本在入口附近直接退出，先在 `comisd`/`ja` 处改跳转再继续。
- 变体：用 `GetTickCount`/`QueryPerformanceCounter` 差值、`GetSystemTimeAsFileTime`、`NtQuerySystemTime` 等做时间侧检查，或把载荷放在资源段/overlay 而非内嵌数组。

## 检测与防御

- **内存行为**：进程内出现 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 后紧跟 `memcpy` 与直接 `call`；缓冲内容出现 `MZ`/`PE\0\0`。可对 `VirtualAlloc`+`call` 做栈回溯告警。
- **静态特征**：导入表同时出现 LZ4 API 与静态链接 Qt；导出名保留 `QtWidgetsApplication1.exe` 这类模板名；对 `LZ4_decompress_safe` 交叉引用回溯到 `main` 尾部调用链可快速定位加载函数。
- **行为侧**：无外部载荷文件、无网络即完成执行；进程内存中出现未落盘的 PE 映像。
- **防御/分析**：EDR 监控 RWX 分配与内存执行；分析时在解压/虚拟内存分配处断点直接 dump 内存 PE，跳过时间门后再继续单步。
