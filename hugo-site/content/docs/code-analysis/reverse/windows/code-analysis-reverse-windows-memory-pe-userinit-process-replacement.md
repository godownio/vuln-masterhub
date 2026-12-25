---
id: code-analysis-reverse-windows-memory-pe-userinit-process-replacement
title: 二阶段 shellcode 在内存解密 PE 并写入新建的 userinit.exe 执行：GetThreadContext 取上下文、按系统版本选择、多次 WriteProcessMemory 后 ResumeThread
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: memory-pe-userinit-process-replacement
tags:
- windows
- process-injection
- process-hollowing
- userinit
- in-memory-pe
- shellcode
- fileless
- writeprocessmemory
- getthreadcontext
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1183
  verified_at: '2026-12-13T19:41:00+08:00'
  notes: 已核对图片 34-42：内存解密 PE、GetSystemDirectoryA 拼接 userinit.exe、CreateProcessA、GetThreadContext 失败 TerminateProcess、GetVersionExA 版本分支、多次 WriteProcessMemory（MZ/PE）、ResumeThread 均与原文一致；原文未展示 NtUnmapViewOfFile/SetThreadContext，卡内未臆补。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-memory-pe-userinit-process-replacement/
draft: false
kb_aliases:
- 内存 PE 写入 userinit.exe
- 进程替换式注入
- 镂空 userinit.exe
- 无文件 PE 注入
- GetThreadContext 进程注入
---

## 一句话结论

注入 `HimTrayIcon.exe` 的二阶段 shellcode 不向磁盘释放任何 PE：它在自身内存中解密出一个完整 PE，然后用 `GetSystemDirectory` 拼出 `C:\Windows\System32\userinit.exe` 并以挂起方式 `CreateProcess`（后续 `ResumeThread` 恢复），`GetThreadContext` 获取目标线程上下文（失败则 `TerminateProcess` 退出），按 `GetVersionExA` 的系统版本选择写入方式，再用多次 `WriteProcessMemory` 把 PE 内容按块写入目标进程，最后 `ResumeThread` 让 `userinit.exe` 进程执行攻击者 PE——最终系统中运行的“userinit.exe”实际是后门本体。

## 原理

- **无文件多阶段**：一阶段只负责把二阶段 shellcode 注入 `HimTrayIcon.exe`，真正的 PE 载荷以加密形式藏在 shellcode 内并在内存中解密，磁盘上没有 exe/dll，降低落地检测面。
- **选择系统进程承载**：`GetSystemDirectory` 取系统目录路径后拼接 `userinit.exe` 创建新进程。`userinit.exe` 是用户登录会话中的合法系统进程名，进程名看起来可信，便于伪装。
- **挂起创建与上下文获取**：`CreateProcess` 创建进程后目标主线程处于未执行状态（原文随后调用 `ResumeThread` 恢复），`GetThreadContext` 读取目标线程上下文；若失败则 `TerminateProcess` 终止进程，避免半成品残留。
- **版本分支**：`GetVersionExA` 读取系统主版本等信息，据此选择不同的写入/执行分支（不同 Windows 版本 PE 加载/上下文布局不同）。
- **写入与恢复**：原文展示了多次 `WriteProcessMemory` 对不同目标地址的写入（把内存中的 PE 内容按节/块复制进目标进程），完成后 `ResumeThread` 让目标进程从写入后的状态继续执行。
- **归类边界**：该链具备进程替换/镂空（process replacement）的典型形态；原文未展示 `NtUnmapViewOfFile`/`SetThreadContext` 等细节，因此卡内只按已观察到的 API 序列与效果描述，不补全未出现的步骤。
- **效果**：后续分析的“`userinit.exe`”行为（互斥体、SeDebugPrivilege、反虚拟机、批处理信息收集与 C2）实际由这一被替换的进程执行，证明注入已成功落地。

## 触发条件

- 攻击者已通过前置阶段（如文档漏洞 → `HimTrayIcon.exe`）在用户会话内取得代码执行。
- 当前用户可创建 `userinit.exe` 进程并对其进程空间写入（自己创建的子进程默认可获得相应句柄）。
- 目标系统版本在 shellcode 的支持范围内（代码按 `GetVersionExA` 分支）。
- 内存中的 PE 与目标进程位数匹配。

## 利用步骤

1. 在二阶段 shellcode 中解密内嵌的加密 PE（原文在调试器中转成 exe 后分析该解密逻辑）。
2. `GetSystemDirectory` + 拼接 `userinit.exe`，`CreateProcess` 创建目标进程（挂起状态，后续 `ResumeThread`）。
3. `GetThreadContext` 获取目标主线程上下文；失败则 `TerminateProcess`。
4. `GetVersionExA` 判断系统版本，选择对应写入分支。
5. 多次 `WriteProcessMemory` 把 PE 的头部/节数据写入目标进程地址。
6. `ResumeThread` 恢复执行，恶意 PE 以 `userinit.exe` 进程身份运行后续后门逻辑。

## PoC

无独立 PoC（样本行为分析）。已观察到的 API 序列：

```text
<shellcode> 解密内存中的 PE
GetSystemDirectoryA -> "C:\Windows\System32\userinit.exe"
CreateProcessA("...\userinit.exe", ...)        ; 随后 ResumeThread
GetThreadContext(hThread, &ctx)                ; 失败 -> TerminateProcess
GetVersionExA(&vi)                             ; 按 dwMajorVersion 等分支
WriteProcessMemory(hProc, addr1, ...)          ; 多次、不同目标地址
WriteProcessMemory(hProc, addr2, ...)
ResumeThread(hThread)
```

## 变体与关联

- 变体：承载进程可换成其他系统进程（`svchost.exe`、`explorer.exe` 等）；PE 可由更复杂的加密/压缩保护；写入可实现完整镂空（unmap + 改入口点 + setcontext）或直接远程线程执行。
- 关联：[[code-analysis-reverse-windows-hwp-eps-gbb-handle-enum-self-payload-injection]]——上一阶段把本 shellcode 注入 `HimTrayIcon.exe`。
- 关联：[[code-analysis-reverse-windows-createprocess-hook-child-process-injection]]（另一类用户态注入：钩 CreateProcess 后远程 `LoadLibraryW`）、[[code-analysis-reverse-windows-pe-tls-callback-decoy-main-remote-thread-injection]]（TLS 回调掩护的远程线程注入）。

## 检测与防御

- 检测：`userinit.exe` 的父进程/启动链异常（正常由 `winlogon.exe` 启动，不应由办公软件或托盘进程创建）；进程内存出现无对应文件的 PE 头（MZ/PE）；对 `userinit.exe` 的跨进程 `WriteProcessMemory`/`GetThreadContext` 调用。
- 检测：内存扫描发现 `userinit.exe` 映像与磁盘文件不一致或存在 RWX 区域。
- 防御：EDR 监控进程创建链与跨进程写入；启用 Credential Guard/ACG 等缓解（对系统关键进程保护）；办公软件降权运行；及时升级带漏洞的上游组件。
