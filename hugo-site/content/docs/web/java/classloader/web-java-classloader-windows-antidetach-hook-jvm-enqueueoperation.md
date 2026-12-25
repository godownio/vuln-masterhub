---
id: web-java-classloader-windows-antidetach-hook-jvm-enqueueoperation
title: Windows 内存马 Anti-Attach 防检测：JNI inline hook jvm.dll 的 JVM_EnqueueOperation，让 attach 请求直接返回
type: scenario
domain: web
path: web/java/classloader
technique: windows-antidetach-inline-hook-jvm-enqueueoperation
tags:
- java
- memshell
- agent
- attach
- anti-detection
- inline-hook
- jni
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V891
  verified_at: '2026-11-17T05:21:17+08:00'
  notes: 已对照原文与截图核对：DataBlock 内 JVM_EnqueueOperation/_JVM_EnqueueOperation@20、服务端 GetProcAddress 回退、c2 14 00/c3 补丁、JProfiler 12.0.3 Attach失败 均一致
url: /docs/web/java/classloader/web-java-classloader-windows-antidetach-hook-jvm-enqueueoperation/
draft: false
kb_aliases:
- 内存马防检测
- Anti-Attach
- JVM_EnqueueOperation hook
- inline hook jvm.dll
- 阻断 javaagent 查杀
- JProfiler attach 失败
---

## 一句话结论

内存马注入完成后，为防止 JProfiler、Arthas、RASP 扫描器等通过 Attach API 注入检测 Agent，可在目标 JVM 内用 JNI 对 `jvm.dll` 的导出函数 `JVM_EnqueueOperation` / `_JVM_EnqueueOperation@20` 做 inline hook，让它们直接 `ret` 返回；此后外部 attach 请求无法把 `AttachOperation` 入队，原文用 JProfiler 连接时直接报 `Attach失败 java.lang.RuntimeException`。Linux 平台对应做法是删除 `/tmp/.java_pid<pid>`（已有独立卡）。

## 原理

- **Attach 流程中的关键函数**：Client 侧 `WindowsVirtualMachine.enqueue` native 会把 `DataBlock` 写入目标进程，其中 `strcpy(data.jvmLib, "jvm")`、`strcpy(data.func1, "JVM_EnqueueOperation")`、`strcpy(data.func2, "_JVM_EnqueueOperation@20")`；Server 侧解包后用 `GetModuleHandle("jvm")` + `GetProcAddress` 动态定位这两个导出（先按无修饰名，再按 `@20` 修饰名），然后调用 `(*addr)(cmd, arg0..arg2, pipename)` 把操作放入队列。因此拦截（或绕过）这个调用就切断了 attach 的后续执行。
- **为什么函数入口直接返回能阻断**：外部 attach 的所有操作（load agent、命令执行、heap/class 查询）都要先经过 `enqueue` 入队；把该导出补丁成 `ret` 后调用立即返回，服务端既不解析参数也不执行操作，Client 侧拿不到正常结果，attach 失败。
- **补丁的具体做法**：用 `LoadLibrary(L"jvm.dll")` + `GetProcAddress` 拿到函数地址，`VirtualProtectEx(GetCurrentProcess(), dst, n, PAGE_EXECUTE_READWRITE, &old)` 改保护，`WriteProcessMemory` 写入返回指令，再恢复原保护。32 位导出 `_JVM_EnqueueOperation@20` 是 stdcall、5 个 4 字节参数，需写 `c2 14 00`（`ret 0x14`）保持栈平衡；64 位无修饰导出 `JVM_EnqueueOperation` 直接写 `c3`（`ret`）。写错位数或遗留栈不平衡会导致进程 crash。
- **只破坏新 attach**：已注入的 agent、已修改的字节码仍在内存中工作；被阻断的是后续基于 Attach API 的检测/再注入。其他检测路径（堆 dump、core dump、SA 等）不依赖该函数，需要另行应对。

## 触发条件

- 目标为 Windows 平台的 Java 进程（原文测试环境 Win10 x64 + JDK 8）。
- 攻击者已能在该 JVM 内执行 native 代码（JNI 调用、或借 `enqueue(-1, shellcode)` 等原语执行 shellcode）。
- 已知 `jvm.dll` 导出名与当前位数匹配；同进程补丁无需管理员权限。
- 目标进程未启用对 `jvm.dll` 代码段的完整性校验/热补丁监控。

## 利用步骤

1. 内存马/agent 注入完成后，在 JVM 内加载 JNI 库（或复用已有的 native 执行能力）。
2. `LoadLibrary(L"jvm.dll")`，`GetProcAddress(hModule, "JVM_EnqueueOperation")` 与 `GetProcAddress(hModule, "_JVM_EnqueueOperation@20")` 取得两个导出地址。
3. 对每个地址：`VirtualProtectEx(GetCurrentProcess(), dst, 3, PAGE_EXECUTE_READWRITE, &old)` → `WriteProcessMemory(GetCurrentProcess(), dst, buf, 3, NULL)` → 恢复保护。
4. 用 JProfiler/Arthas/自写 attach 工具验证：attach 失败即生效。

## PoC

```c
unsigned char buf[] = "\xc2\x14\x00"; // 32 位：_JVM_EnqueueOperation@20 直接 ret 0x14
HINSTANCE hModule = LoadLibrary(L"jvm.dll");
LPVOID dst = GetProcAddress(hModule, "_JVM_EnqueueOperation@20");
DWORD old;
if (VirtualProtectEx(GetCurrentProcess(), dst, 3, PAGE_EXECUTE_READWRITE, &old)) {
    WriteProcessMemory(GetCurrentProcess(), dst, buf, 3, NULL);
    VirtualProtectEx(GetCurrentProcess(), dst, 3, old, &old);
}

/* 64 位：unsigned char buf[] = "\xc3"; 目标为 "JVM_EnqueueOperation" */
```

原文对 32 位与 64 位分别给出 `c2 14 00` 与 `c3` 两种补丁，并提示注意堆栈平衡；实测补丁后 JProfiler 12.0.3 显示 `Attach失败`。

## 变体与关联

- Linux/Unix-like 平台无需 hook：Attach 使用 UNIX domain socket，删除 `/tmp/.java_pid<pid>` 即可阻断后续 attach（见 `web-java-classloader-agent-memshell-antidetect-java-pid-delete`），本文同一节也给出该方法。
- `enqueue` 的 native 实现本身可被滥用为远程进程注入/当前进程 shellcode 执行原语（见 `pentest-c2-java-attach-enqueue-remote-process-injection`）。
- 也可以在 attach 流程的其他环节破坏（管道、队列线程、`libinstrument` 加载等），效果等价。

## 检测与防御

- 对 `jvm.dll` 代码段做完整性校验/热补丁监控，发现 `JVM_EnqueueOperation` 被改写即告警。
- 内存马检测不要只依赖 Attach API：结合 core/堆 dump、类与 transformer 枚举、离线分析等不依赖 attach 的手段。
- EDR 监控 java 进程对 `jvm.dll` 的 `VirtualProtectEx(PAGE_EXECUTE_READWRITE)` 与 `WriteProcessMemory` 行为（调用栈来自 attach.dll/JNI）。
- 限制 JNI 库加载与本地代码执行权限，部署 RASP 时注意其自身依赖的 attach 通道可能已被致盲。
