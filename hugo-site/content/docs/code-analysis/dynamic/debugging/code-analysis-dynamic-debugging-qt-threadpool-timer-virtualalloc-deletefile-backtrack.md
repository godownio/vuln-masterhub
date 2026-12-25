---
id: code-analysis-dynamic-debugging-qt-threadpool-timer-virtualalloc-deletefile-backtrack
title: Qt+线程池定时器免杀样本动态调试：VirtualAlloc 断点抓内存 PE/shellcode，DeleteFileW 断点回溯 DllMain 线程
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: threadpool-timer-sample-api-breakpoint-backtrack
tags:
- reverse-engineering
- dynamic-analysis
- debugging
- windows
- qt
- thread-pool
- shellcode
- dll-sideload
- breakpoint
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T09:06:24+08:00'
  notes: 已对照原文并核图01/06/12/14/15/17/35/43/44：51.09MB PE32+ x64 Qt 主程序与 0-28 检出、线程池 Timer/Work/Wait 导入表、shellcode 起手 E9 0F 01 00 00 CC CC 65 48 8B 04 25 60 00 00 00、API 哈希 0xC9F93D32/0x9E5A8833、导出名哈希 7239026 对应 run、改版 RC4 与 bin 头 D4 0D 00 00 均与截图一致；DeleteFileW 回溯 DllMain 线程方法为原文动调记录；dedup 候选为纤维 loader/多层 shellcode 等不同样本卡，独立成卡成立；未验证：未复跑样本
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-qt-threadpool-timer-virtualalloc-deletefile-backtrack/
draft: false
kb_aliases:
- Qt 样本动态调试
- PoolParty timer 调试
- 线程池定时器断点回溯
- VirtualAlloc 断点抓 shellcode
- DeleteFileW 断点回溯 DllMain
- 调用堆栈被破坏的样本调试
- 白加黑 DLL 入口定位
---

## 一句话结论

对"Qt 主程序 + 线程池定时器执行 shellcode + 白加黑"的免杀样本，不要尝试单步跟到 shellcode：改为**在 `VirtualAlloc` 下断**，第一次命中即抓住内存中载入的 PE/shellcode（此时调用堆栈已被线程池回调"打乱"，但 shellcode 帧仍可见）；白加黑 DLL 因自删、导出函数全改同体且由 DllMain 线程启动而对导出断点不命中时，**改在 `DeleteFileW` 下断**回溯到 DllMain 创建的线程，再在该线程的 `VirtualAlloc` 上断点抓取 `.bin` 解密出的第二段 shellcode。

## 原理

- **为什么单步不可行**：样本主程序（PE32+ x64，约 51 MB 的 Qt 程序）把 shellcode 交给进程自身的内置线程池定时器执行（导入表可见 `CreateThreadpoolTimer`/`SetThreadpoolTimer`/`WaitForThreadpoolTimerCallbacks`/`CloseThreadpoolTimer`，以及 `CreateThreadpoolWork`/`SubmitThreadpoolWork`/`CreateThreadpoolWait` 等）。代码流不是"主线程 → call shellcode"，而是"主线程设置定时器 → 线程池 worker 线程在某个时刻回调"——断点停下的线程与业务线程不是同一个，按主线程调用栈单步永远走不到。
- **VirtualAlloc 断点的价值**：无论载荷在哪条线程解密，都必须先分配可执行内存。第一次 `VirtualAlloc` 命中时，寄存器/内存里已能看出 `PE\0\0`/`MZ` 与 `This program cannot be run in DOS mode` 等 PE 特征，即"程序在内存里载入了一个 PE"；对命中前后的内存 dump 可直接取出 shellcode。
- **堆栈"被破坏"的直观判别**：命中 shellcode 时查看调用堆栈，主逻辑的返回地址链不连续（线程池回调上下文），但壳内仍能看到 `demo.exe` 的若干帧与线程池线程帧；据此可确认"执行来自线程池定时器"而不是直接调用。
- **shellcode 本体还原要点**（样本证据）：起手 `E9 0F 01 00 00 CC CC 65 48 8B 04 25 60 00 00 00`（跳转 + PEB 访问）；随后用哈希解析 API（`sub_40104C(0xC9F93D32)` 一类调用表，含 `-1638234061 = 0x9E5A8833` 等常量）、`RtlMoveMemory` 拷贝、`VirtualAlloc` 分配；再对数据做**改版 RC4**（KSA/PRGA 内联，key 为 5 字节 `{1,2,3,4,5}`，即"数字 12345"），解密出 PE/DLL；内存对齐后按导出名哈希（样本为 `7239026` 对应 `run`）找到 `run` 并调用。
- **白加黑 DLL 的定位难点**：黑 DLL 把**所有导出函数内容改成同一个函数**，且运行后文件会被删除；对导出函数下断点常不命中（删除导致模块/断点失效或调用走的不是导出）。观察到"运行后文件消失"后，改在 `DeleteFileW` 下断，断点回调栈可直接回溯到 `teamspeak_control.dll` 的帧与"由 DllMain 创建线程"的标记——即真正动作在 DllMain 起的线程里，而不是导出函数。
- **第二段 shellcode**：在该线程的 `VirtualAlloc` 命中处 dump，可见"同目录同名 `.bin` 被读入"的密文与解密后的 shellcode；`teamspeak_control.bin` 以 4 字节长度字段开头（样本 `D4 0D 00 00`），后跟与上文同构的 `E9 0F 01...` shellcode，再解密调用 DLL 的 `run`。

## 触发条件

- 样本可运行（隔离虚拟机/沙箱），调试器能对 API 下断（x64dbg/WinDbg/IDA 动态均可）。
- 目标动调不被反调试直接终止；必要时配合反反调试（本样本主要难点是执行上下文而非反调试）。
- 断点 API 与架构匹配：x64 下断 `VirtualAlloc`/`DeleteFileW`，注意 Qt 主程序与 shellcode 均为 x64。
- 分析对象是"线程池/回调执行 + 白加黑"同类样本；纯直接调用链样本不需要本文方法。

## 利用步骤

1. 静态先行：查导入表，若出现一组 `CreateThreadpoolWork/SubmitThreadpoolWork/CreateThreadpoolTimer/SetThreadpoolTimer/WaitForThreadpoolTimerCallbacks/CreateThreadpoolWait`，预判 shellcode 由线程池执行，放弃主线程单步。
2. 在 `VirtualAlloc` 下断并运行；第一次命中时检查寄存器/返回地址与内存，确认分配区出现 `MZ`/`PE\0\0` 或 `E9..CC CC..` 起手的 shellcode；dump 该区域。
3. 查看调用堆栈：记录虽不连续但可辨识的 `demo.exe` 帧与线程池帧，确认执行上下文；随后对 shellcode 做静态反编译（哈希 API 解析 → RC4 → 对齐 → `run` 导出哈希）。
4. 对白加黑部分：先确认宿主 EXE（签名厂商程序）与同目录 `teamspeak_control.dll/.bin`；对 DLL 导出下断无效、文件运行后消失时，改在 `DeleteFileW` 下断。
5. 从 `DeleteFileW` 回调栈回溯到 `teamspeak_control.dll` 帧与 DllMain 线程起点；在命中线程对 `VirtualAlloc` 下断，dump 由 `.bin` 解密生成的 shellcode（注意 4 字节长度前缀）。
6. 按同构逻辑还原第二段 shellcode（同样的 API 哈希/RC4/`run` 调用），最终得到完整链与 IoC（`Overwolf.exe`、`teamspeak_control.*`、计划任务名、C2 `18.166.104.207`）。

## PoC

```text
断点方案（x64dbg 等，分析侧操作，不执行样本指令）：
[ ] bp VirtualAlloc            ; 第一次命中 → 内存 PE/shellcode dump
[ ] bp DeleteFileW             ; 白加黑自删时回溯 DllMain 线程
[ ] 在 DeleteFileW 命中的线程上再 bp VirtualAlloc  ; 抓 .bin 解密后的 shellcode
判据：
- 堆栈不连续但含 demo.exe 帧 → 线程池定时器回调执行；
- dump 起手 E9 0F 01 00 00 CC CC 65 48 8B 04 25 60 00 00 00 → PEB 访问 shellcode；
- API 哈希常量（如 0xC9F93D32、0x9E5A8833）与 5 字节 RC4 key {1,2,3,4,5}；
- 导出名哈希 7239026 → "run"；
- teamspeak_control.bin 开头 4 字节长度 + 同构 shellcode。
```

## 变体与关联

- 关联：[[code-analysis-dynamic-debugging-x64dbg-fiber-loader-shellcode-dump]]（纤程 loader：断 `ConvertThreadToFiber`/`VirtualAlloc`/`memcpy` dump shellcode）与 [[code-analysis-dynamic-debugging-multi-layer-shellcode-decrypt-dump]]（多层编码 + VirtualAlloc 断点转储）是同类"断分配点取载荷"思路；本卡的特有难点是**线程池回调导致调用栈不可用**与**白加黑自删/全同体导出导致导出断点失效**，解决办法分别是"认第一次分配"与"改断 DeleteFileW 回溯线程"。
- 关联：[[code-analysis-dynamic-debugging-self-decrypting-shellcode-stub]]、[[code-analysis-dynamic-debugging-getprocaddress-breakpoint-hidden-api]] 提供 shellcode stub 与动态解析 API 的通用调试手法。
- 关联：样本链的完整攻击面见 [[pentest-c2-poolparty-remote-tp-alpc-insertion]]（winlogon 注入的 ALPC 机制）与 [[pentest-persistence-overwolf-signed-sideload-teamspeak-bin-system-scheduled-task]]（白加黑三件套 + SYSTEM 计划任务）；"线程池/定时器回调把 shellcode 当地址执行"的同类入口见 [[pentest-c2-createthreadpoolwait-callback-shellcode-execution]] 与 [[pentest-c2-api-callback-shellcode-execution]]。
- 变体：定时器/工作项/等待对象可互换（`SetThreadpoolTimer`/`SubmitThreadpoolWork`/`SetThreadpoolWait`），断点策略不变；白加黑入口也可能在 TLS 回调或导出中，可用"文件自删→DeleteFileW 回溯"作为通用兜底。
- 边界：若样本加反调试/反 dump 导致 `VirtualAlloc` 断点被检测，需配合硬件断点或内存断点；线程池回调的执行线程不固定，需在每次命中时重新识别线程上下文。

## 检测与防御

- 逆向判据（识别同类样本）：导入表中成组出现线程池定时器/工作项/等待 API + `VirtualAlloc` 后无对应模块的内存执行；shellcode 起手 `E9..CC CC..`/PEB 访问；API 哈希常量与固定 RC4 短 key；同目录"签名宿主 + 全同体导出 DLL + 同名 bin"。
- 防御检测：监控进程内 RWX 分配后由线程池线程执行非模块内存（ETW-TI/EDR 线程起始地址告警）；监控 `Common Files\System` 等目录的 DLL 侧加载与同名数据文件读取；对 `Overwolf.TeamSpeakHelper` 类伪装任务与 `18.166.104.207:443` 等 IoC 做狩猎。
- 防御：限制用户态进程执行非映像内存（ACG/CIG）、对系统目录 DLL 加载做白名单、启用 ETW-TI 线程/内存事件关联。
