---
id: code-analysis-reverse-windows-hwp-eps-gbb-handle-enum-self-payload-injection
title: HWP 文档 EPS 投递链：借自带 gbb.exe 触发 Ghostscript 漏洞后，全系统句柄枚举定位文档尾附载荷并注入 HimTrayIcon.exe
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: hwp-eps-gbb-handle-enum-self-payload-injection
tags:
- windows
- hwp
- eps
- ghostscript
- gbb
- document-exploit
- handle-enumeration
- zwquerysysteminformation
- zwqueryobject
- process-injection
- thread-suspend
- rtcreatuserthread
cve:
- CVE-2017-8291
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1183
  verified_at: '2026-12-13T19:40:58+08:00'
  notes: 已核对图片 13-33 及全文：BinData 内 EPS、ar 变量逐字节 XOR 253 解码、gbb.exe 命令行、VirtualProtect、GetComputerName 命名建两临时文件、句柄枚举 RtlReAllocateHeap 扩容、ZwQueryObject 匹配、CreateFileMapping/MapViewOfFile、XOR 解密、Process32Next 哈希匹配 HimTrayIcon.exe、SuspendThread、WriteProcessMemory、RtlCreateUserThread、VirtualFree/ExitProcess 均与原文和截图一致；已补入机器名派生命名建文件步骤。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-hwp-eps-gbb-handle-enum-self-payload-injection/
draft: false
kb_aliases:
- HWP EPS 文档投递
- gbb.exe 漏洞利用
- 句柄枚举自定位载荷
- ZwQueryObject 查找文件
- HimTrayIcon.exe 注入
- RtlCreateUserThread 注入
---

## 一句话结论

旧版 HWP（Hancom Office）打开文档时会调用自带 Ghostscript 组件 `gbb.exe` 解析 BinData 中的 EPS，恶意样本把 CVE-2017-8291 利用脚本和加密的二阶段载荷放进同一个 EPS：利用成功后 shellcode 运行在 `gbb.exe` 进程内，不依赖随机化的临时文件路径，而是用 `ZwQuerySystemInformation(SystemHandleInformation)` 枚举全系统句柄、再用 `ZwQueryObject` 按对象名找到正在被解析的 EPS 文件，`CreateFileMapping`+`MapViewOfFile` 映射后取脚本尾部的加密数据，解密并注入 HWP 常驻进程 `HimTrayIcon.exe`，整个过程没有额外落地载荷文件。

## 原理

- **HWP 的 EPS 委托**：HWP 复合文档的 `BinData` 流可存放 EPS；打开文档时 HWP 把 EPS 释放到临时目录并以 `gbb.exe`（内嵌 Ghostscript）解析，文档内容因此直达 PostScript 解释器，形成“打开即触发”的攻击面。
- **EPS 双层编码**：样本 `BIN0001.eps` 先声明 `/ar <hex>` 与一段 PostScript 解码器（对每个字节 XOR 253/0xFD 后拼回字符串），解出 CVE-2017-8291 利用脚本；利用脚本之后紧跟加密的二阶段数据（红箭头所指的尾部字节）。
- **解释器内取得执行**：EPS 利用 `.eqproc` 类型混淆改写 `LockSafetyParams`，再通过设备参数/`VirtualProtect` 解析等步骤在 `gbb.exe` 进程内执行机器码（利用细节见关联卡）。
- **机器名派生文件命名**：shellcode 先调用 `GetComputerName` 获取计算机名，在其后拼接经计算得到的十六进制值，再经异或等运算生成文件名，于临时目录先后创建两个文件（原文未说明这两个文件的用途），之后才进入句柄枚举。
- **载荷自定位（关键手法）**：临时 EPS 文件名随机、shellcode 事先不知道完整路径，因此它先调用 `ZwQuerySystemInformation`（`SystemInformationClass=SystemHandleInformation`）遍历系统全部打开句柄，缓冲区不足时用 `RtlReAllocateHeap` 把大小翻倍重试直到成功；随后对句柄逐个 `ZwQueryObject` 查询对象名/类型，匹配到正在被打开的 EPS 文件。
- **读取尾部载荷**：`CreateFileMapping`+`MapViewOfFile` 把 EPS 映射进内存，指针移到脚本末尾（附加数据区），`VirtualAlloc` 后按字节 XOR 解密出二阶段 shellcode。
- **注入常驻进程**：`CreateToolhelp32Snapshot`+`Process32Next` 枚举进程找到 `HimTrayIcon.exe`（HWP 打开文档后常驻的托盘进程，生命周期长）；`OpenProcess` 后枚举线程并 `SuspendThread`，用 `WriteProcessMemory` 写入解密后的 shellcode，再调用 `RtlCreateUserThread` 让写入的代码开始执行，最后 `VirtualFree`/`ExitProcess` 清理 `gbb.exe` 侧痕迹（原文将 RtlCreateUserThread 表述为“恢复线程执行”）。
- **为什么这样设计**：载荷寄生在文档自身文件末尾，随文档一起投放，不需要释放独立的二阶段文件；注入常驻进程使载荷在 `gbb.exe`/HWP 进程退出后仍存活。

## 触发条件

- 目标安装仍带 `gbb.exe`（Ghostscript 组件）的旧版 HWP/Hancom Office，且该组件未修复 CVE-2017-8291。
- 用户打开恶意 `.hwp`（BinData 携带 EPS）。
- `HimTrayIcon.exe` 正在运行（HWP 安装后通常随系统或文档打开常驻）。
- 权限继承自 HWP/`gbb.exe`（通常为当前登录用户），注入自身用户会话内的进程无需管理员。

## 利用步骤

1. 制作 `.hwp`：在 `BinData` 放入 EPS（可整体 XOR 编码），并在 EPS 脚本末尾附加加密的二阶段 shellcode。
2. 用户打开文档，HWP 将 EPS 落盘到临时目录并启动 `gbb.exe` 解析。
3. EPS 内利用 CVE-2017-8291（或同类 PostScript 解释器缺陷）在 `gbb.exe` 内取得代码执行。
4. shellcode 先调用 `GetComputerName` 取计算机名、经异或计算命名并在临时目录创建两个文件（原文未说明用途），随后用 `ZwQuerySystemInformation`+`ZwQueryObject` 枚举句柄，按文件名找到 EPS，映射后读取尾部数据并 XOR 解密。
5. 枚举进程/线程定位 `HimTrayIcon.exe`，`SuspendThread` 后 `WriteProcessMemory` 写入二阶段代码，`RtlCreateUserThread` 执行，随后清理退出。

## PoC

无完整 PoC（基于样本的逆向分析）。关键行为/API 序列：

```text
gbb.exe "C:\Users\<user>\AppData\Local\Temp\BINxxxx.eps"
; EPS: /ar <hex> -> XOR 0xFD -> CVE-2017-8291 利用脚本 + 尾部加密载荷

ZwQuerySystemInformation(SystemHandleInformation)   ; 缓冲区不足则 RtlReAllocateHeap 翻倍
ZwQueryObject(handle) -> 匹配正在打开的 *.eps
CreateFileMapping + MapViewOfFile -> 指向文件尾部 -> VirtualAlloc -> XOR 解密

CreateToolhelp32Snapshot + Process32Next -> "HimTrayIcon.exe"
Thread32First/Next + SuspendThread
WriteProcessMemory + RtlCreateUserThread
VirtualFree + ExitProcess
```

## 变体与关联

- 变体：自定位可改为匹配任意由宿主打开的临时文件/文档名模式；注入目标可换成其他常驻进程；二阶段数据可用单字节 XOR（文中）或更复杂的加密。
- 关联：[[binary-pwn-sandbox-escape-ghostscript-cve-2017-8291-eqproc-type-confusion-safer-bypass]]——本文档链所利用的解释器漏洞细节。
- 关联：[[code-analysis-reverse-windows-memory-pe-userinit-process-replacement]]——注入 `HimTrayIcon.exe` 的二阶段再解密 PE 并写入 `userinit.exe` 执行，构成完整三级链。
- 边界：新版 HWP 已移除 Ghostscript 组件，该文档链失效；EDR 拦截跨进程写入/线程挂起时注入失败。

## 检测与防御

- 检测：HWP 进程创建 `gbb.exe` 且命令行指向 `%TEMP%` 下的 `.eps`；`gbb.exe` 中出现句柄枚举（`ZwQuerySystemInformation`/`ZwQueryObject`）与对宿主的 `CreateFileMapping`；`gbb.exe` 对 `HimTrayIcon.exe` 执行 `OpenProcess`/`WriteProcessMemory`/`RtlCreateUserThread`。
- 检测：`BinData` 中出现 `/ar`、XOR 解码器、`.eqproc`、`%pipe%` 等特征的 HWP 文档。
- 防御：升级 HWP/Hancom Office（移除 `gbb.exe`）；不要以管理员权限运行办公软件；对 `gbb.exe` 建立应用白名单/禁止解析不可信文档；EDR 监控跨进程写入与异常线程创建。
