---
id: tools-frida-windows-api-arg-patch-buffer-read
title: Frida 拦截 Windows API 取隐藏结果：改 Sleep 巨值提前唤醒、重定向 CreateFileA 路径、读 WriteFile 缓冲区拿未打印明文
type: scenario
domain: tools
path: tools/frida
technique: frida-windows-api-param-patch-buffer-capture
tags:
- frida
- windows
- api-hook
- interceptor
- sleep
- createfile
- writefile
- reverse
- instrumentation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:44:27+08:00'
  notes: 已对照原文Binary Instrumentation 1/2核对：Module.findExportByName定位Sleep与CreateFileA与WriteFile、onEnter改写args[0]提前唤醒、allocAnsiString重定向文件名、readAnsiString读取WriteFile缓冲区与原文脚本一致；已修正卡片中Sleep0xFFFFFFFE毫秒约为49.7天而非136年的换算错误；未复跑
url: /docs/tools/frida/tools-frida-windows-api-arg-patch-buffer-read/
draft: false
kb_aliases:
- Frida 修改 Sleep 参数
- CreateFileA 参数重定向
- WriteFile 缓冲区读取
- Windows API 插桩取 flag
- Interceptor.attach kernel32
---

## 一句话结论

当 Windows 程序把结果藏在「先睡很久再输出」或「只写文件不打印」的行为后面时，可用 Frida 对 `kernel32.dll` 导出 API 做 `Interceptor.attach`：在 `Sleep` 的 `onEnter` 把毫秒参数改成 1 提前唤醒；在 `CreateFileA` 的 `onEnter` 用 `Memory.allocAnsiString` 改写文件名参数把写入重定向到可控路径；在 `WriteFile` 的 `onEnter` 用 `Memory.readAnsiString(args[1])` 直接读取待写缓冲区，拿到程序原本只落盘不显示的明文（常为 base64 编码的 flag）。

## 原理

- **导出符号定位**：`Module.findExportByName("kernel32.dll", "Sleep"/"CreateFileA"/"WriteFile")` 返回运行时地址，Frida 的 Interceptor 在该地址写入跳转（inline hook），调用进入时执行 JS 回调。
- **参数改写**：x64 下整型/指针参数位于 RCX/RDX/R8/R9，Frida 把它们暴露为 `args[0..3]`；在 `onEnter` 中给 `args[i]` 赋新值会直接改写寄存器，函数体读到的是新参数。
  - `Sleep(4294967294)`（0xFFFFFFFE 毫秒，约 49.7 天；程序文案戏称「a decade or so」）是常见的「假装卡住」手法；把 `args[0]` 设为 `ptr(1)` 后程序立即返回并按原逻辑继续，flag 的打印/输出逻辑得以执行。
  - `CreateFileA(lpFileName, ...)` 的第一个参数是 ANSI 字符串指针；`Memory.allocAnsiString("111.txt")` 分配新串并赋给 `args[0]`，后续 `WriteFile` 就把数据写到指定文件，便于本地收集。
- **缓冲区读取**：`WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, ...)` 的第二个参数是待写数据缓冲区指针；`onEnter` 时数据已由调用方准备好，`Memory.readAnsiString(args[1])`（或 `readUtf8String`/按长度 `readByteArray`）即可读取内容，不必等文件写完后落盘再看。
- **为什么成立**：被 hook 的都是稳定的系统导出函数，符号解析不受 ASLR 影响；参数语义公开且固定。程序若依赖 Sleep 后的真实等待时长或写入文件的副作用，改写参数可能改变行为，但读取参数不影响原逻辑。
- **边界**：程序若绕过 API（自实现/静态链接、直接 syscall）或以其它 API（如 `NtCreateFile`、`fwrite`、`WriteFileEx`）完成同样动作，需要换 hook 点；目标若有反调试/Frida 检测需先处理。

## 触发条件

- Windows 目标程序通过 kernel32 导出 API（Sleep/CreateFileA/WriteFile 等）完成等待与文件写入，结果依赖这些调用完成。
- 攻击者可以 attach 目标进程并加载 Frida（无强反注入保护，或已绕过）。
- 已通过运行观察/trace/题目提示确定要 hook 的 API 与参数位置。
- 仅限授权测试与自有程序分析。

## 利用步骤

1. 先运行程序或做 Frida trace，确认关键行为（如 `Sleep` 参数为巨大值；或存在 CreateFileA/WriteFile 调用）。
2. 编写脚本：hook `Sleep`，`onEnter` 把 `args[0]` 改为 `ptr(1)`，等待程序自行输出结果。
3. 若结果只写文件：hook `CreateFileA` 改写文件名参数（落到自己可读的路径），或直接 hook `WriteFile` 读取 `args[1]` 缓冲区。
4. 观察控制台输出；若得到 base64 等编码内容再解码。
5. 结束后 detach，恢复进程原状态。

## PoC

```javascript
// 1) 把 Sleep 的超长等待改短，让程序继续执行
const pSleep = Module.findExportByName("kernel32.dll", "Sleep");
Interceptor.attach(pSleep, {
  onEnter(args) {
    console.log("Ori Sleep(" + args[0] + ")");
    args[0] = ptr(1);           // 改毫秒数为 1
  }
});

// 2) 重定向文件写入路径，并读取 WriteFile 的待写缓冲区
const pCreateFileA = Module.findExportByName("kernel32.dll", "CreateFileA");
const pWriteFile   = Module.findExportByName("kernel32.dll", "WriteFile");
Interceptor.attach(pCreateFileA, {
  onEnter(args) {
    args[0] = Memory.allocAnsiString("111.txt");   // 覆盖 lpFileName
  }
});
Interceptor.attach(pWriteFile, {
  onEnter(args) {
    console.log(Memory.readAnsiString(args[1]));   // lpBuffer 内容
  }
});
```

原文两个子场景分别验证：改 Sleep 后程序打印出 base64 字符串（解码得 flag）；hook CreateFileA/WriteFile 后捕获到写入文件的 base64 flag。未在本机复跑。

## 变体与关联

- hook 点变体：`WriteFileEx`/`NtWriteFile`/CRT `fwrite`；把文件重定向可换 hook `CreateFileW`（宽字符用 `allocUtf16String`）或 `SetFilePointer`。
- 同类 Windows API 插桩：网络发送 `WinHttpSendRequest`/`send`、注册表 `RegSetValueEx`、弹窗 `MessageBoxA` 读取文本、`GetWindowTextA` 读控件内容。
- 与本库其它 Frida 卡：[[code-analysis-reverse-windows-frida-ida-address-hook-wechat-revoke]]（按 IDA 偏移 hook 内部函数）、[[tools-frida-native-hook-export-unexport-retval-constructor]]（导出/非导出函数 hook 与返回值读取）。
- 边界：反注入/完整性校验会阻断 Interceptor；修改 Sleep 参数可能让依赖时序的逻辑出错，需按现场表现选择「只读不写」（仅 hook 读取）或改写；参数编码需按目标 ANSI/UTF-16 选择读取函数。

## 检测与防御

- 检测：进程中出现 frida-agent/注入线程、kernel32 函数入口被写入跳转、模块代码段出现 RWX/改写；调用栈显示 Interceptor trampoline；关键 API 入口点数与磁盘模块不一致。
- 防御：对关键 API 做完整性校验（内存与文件哈希比对）、反调试/反注入检测、限制可 attach 权限；程序自身对结果输出使用加密/校验，避免把敏感明文长时间置于进程内存可预测位置（只能提高成本）。
- 合规：仅在授权环境对自有/授权程序进行插桩分析。
