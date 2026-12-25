---
id: code-analysis-reverse-unpacking-obsidium-seh-exception-decrypt-context
title: Obsidium 异常驱动解密控制流：重写 fs:[0] SEH 链并故意触发非法指令异常，动态分析在 ntdll!KiUserExceptionDispatcher 下断、按 ECX 解析 CONTEXT 读 NtContinue 恢复的 EIP
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: seh-exception-driven-decrypt-ki-user-exception-dispatcher
tags:
- windows
- reverse
- unpacking
- seh
- exception-handling
- obsidium
- packer
- context
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:31:10+08:00'
  notes: 已对照原文及 9 张图核对：fs:[0] 之前布局 SEH 处理程序并移动栈指针、32 位未启用 SafeSEH 触发非法指令异常重定向解密、KiUserExceptionDispatcher 下断、按 ECX 解析 32 位 CONTEXT 判断 NtContinue 恢复 EIP、AES 包装函数与垃圾字节 API 解析均与原文一致；原文未给受影响版本，未设 affected_versions 正确；dedup 候选均为 related 非同链
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-obsidium-seh-exception-decrypt-context/
draft: false
kb_aliases:
- Obsidium SEH 解密
- SEH 异常驱动解密
- 异常驱动控制流混淆
- KiUserExceptionDispatcher 分析
- ECX CONTEXT 解析
- NtContinue EIP 恢复
- SEH 改写跳转解密
---

## 一句话结论

Obsidium 壳在入口先重写 `fs:[0]` 异常链（在 `fs:[0]` 之前顺序布置自己的 SEH 处理程序并把栈指针引导到 `fs:[0]`），随后故意执行非法指令触发异常，借异常处理把控制流重定向到解密代码，得到恶意代码的初始明文；分析时可在 `ntdll!KiUserExceptionDispatcher` 下断跳过大量壳代码，再按 `ECX` 指向的 `CONTEXT` 结构解析 `Eip`/通用寄存器，判断 `NtContinue` 恢复执行的目标地址。

## 原理

- 32 位 PE 未启用 SafeSEH 时，SEH 链就是栈上的 `fs:[0]` 链表，壳可以自己改写链头（在 `fs:[0]` 之前布局处理程序、移动栈指针），让异常进入自己的处理器。
- 程序故意访问非法指令（或非法内存）触发异常，异常处理器把控制流重定向到解密代码，得到恶意代码的初始解密；原文称其“从几个重写 SEH 异常的处理程序开始”。
- 异常的用户态分发入口是 `ntdll!KiUserExceptionDispatcher`：它拿到异常记录与 `CONTEXT` 结构后回调 SEH/VEH 处理器；处理器修改 `CONTEXT` 中的 `Eip`，返回 `ExceptionContinueExecution` 后由 `NtContinue` 按 `CONTEXT` 恢复执行——这就是“异常驱动跳转”。
- 分析上，原文建议在 `KiUserExceptionDispatcher` 处下断/跟踪，并在跳转判断之前中断，判断异常链里是否还有下一个异常；再沿着 `ECX` 中存储的指针解析 `CONTEXT` 结构（32 位），即可在调用 `NtContinue` 时手动确定将被执行的 `Eip`。
- 之后壳代码反复解密-再加密（自修改），加密使用原生 x86 指令 + 包装的 AES 函数（图中标注 `Obsidium_CPU_AES_encrypt`/`Obsidium_CPU_AES_decrypt`），让完整解密点与时间线难以确定；API 解析处插入垃圾字节防反汇编，API 字符串通过通用寄存器压栈拼出。

## 触发条件

- 待分析样本为 Obsidium（或同类用 SEH 驱动控制流的壳）保护的 32 位 PE，未启用 SafeSEH。
- 调试器未忽略非法指令/访问违例异常，或断点方式触发了 0xCC 自检时会拿不到完整解密结果。
- 需要能识别 `KiUserExceptionDispatcher` 与 32 位 `CONTEXT` 结构布局。

## 利用步骤

1. 在入口检查 `fs:[0]` 链头，确认异常处理器由壳重写。
2. 在 `ntdll!KiUserExceptionDispatcher` 下断（或在异常分发分支），每次异常命中记录异常码与 `CONTEXT`。
3. 按 `ECX` 指针手动解析 32 位 `CONTEXT` 的 `Eip`/`Esp`/通用寄存器，判断异常处理器把返回地址改向何处；在 `NtContinue` 调用前复查即将恢复的 `Eip`。
4. 若链中还有下一层异常，在跳转条件前中断判断，连续跟到抛出异常之后的初始解密块。
5. 跟踪 `Obsidium_CPU_AES_encrypt`/`Obsidium_CPU_AES_decrypt` 包装函数与自修改写回，在关键 `call` 返回处下断；遇到访问违例、非法指令继续放过，直到解密完成。
6. 对 API 解析：在解析出的 API 地址处下硬件断点（不要改成 `0xCC`），等 `call` 返回；不要继续跑进 API 内部，以便查看压栈的原始参数。
7. 反调试检查通过后（见关联卡），按原文在裸机上 dump 解密后的镜像。

## PoC

无 PoC（原文为动态分析记录，未提供可执行脚本；给出了 IDA 中识别的 `Obsidium_CPU_AES_encrypt`/`Obsidium_CPU_AES_decrypt` 符号与 `KiUserExceptionDispatcher` 附近控制流截图）。

## 变体与关联

- SEH 反调试单点（int3 判调试器）见 [[code-analysis-reverse-anti-debug-seh-int3-handler-debugger-detection]]；hook `KiUserExceptionDispatcher` 清 Dr 寄存器见 [[code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook]]；在 `ExecuteHandler2` 的 `call ecx` 下断枚举 SEH 处理器见 [[code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint]]。
- 末次异常法脱壳 [[code-analysis-reverse-unpacking-last-exception-count-oep]]；PUSHAD 栈断点被 SEH 注册干扰的回退 [[code-analysis-reverse-unpacking-esp-law-seh-fallback-oep]]。
- 本例的反调试检查组合见 [[code-analysis-reverse-anti-debug-obsidium-packer-check-suite]]。
- 边界：原文为翻译稿，异常链各层细节与图 03 标注（"SEH related"/"first exception"）需对照实际样本确认。

## 检测与防御

- 检测：进程频繁触发非法指令/访问违例异常并重定向执行、`fs:[0]` 异常链被改写、异常分发后控制流落入非系统模块——属可疑壳行为。
- 分析环境：使用裸机或快照，配置调试器参与异常分发（不忽略非法指令与访问违例），并保留原始镜像。
- 防御：对样本做内存 dump 与 YARA（Obsidium 符号、API 解析特征）；终端侧用 EDR/内存扫描关注解密出的明文 PE/Shellcode。
