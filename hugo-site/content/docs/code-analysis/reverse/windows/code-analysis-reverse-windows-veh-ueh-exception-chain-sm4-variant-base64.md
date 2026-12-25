---
id: code-analysis-reverse-windows-veh-ueh-exception-chain-sm4-variant-base64
title: VEH/UEH 异常链驱动的 CTF 逆向：内存写异常分发大小写变换与 SM4，UEH 顶层过滤器反调试，变种 base64 还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: veh-ueh-exception-chain-sm4-variant-base64
tags:
- reverse
- windows
- veh
- ueh
- seh
- exception-handling
- anti-debug
- sm4
- base64
- crackme
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1071
  verified_at: '2026-12-11T18:23:54+08:00'
  notes: 已通读全文并核对全部17张图片（01 VEH→SEH→UEH→VCH 示意、02 程序运行 hooked/successed、03 sub_6319F0 SM4 32轮、04/05/06 大小写互换与 AddVectoredExceptionHandler 注册及字母表 abc...+/、07 main MEMORY[0]=1、08 Handler_0 校验 -1073741819+where_are_u_now?+SetUnhandledExceptionFilter、09 步入 SetUnhandledExceptionFilter、10 sub_632EA0 SM4(&key,1,16,input,output)、12 调试器异常选择 pass to application、13 TopLevelExceptionFilter 成对交换 Str2+sub_63126C+写回 sub_631136、14 sub_633090 base64、15 sub_632760 (a1+24)%64、16/17 中间串与 CyberChef）。已修正：大小写互换属注册函数 sub_632AB0 而非 Handler_0；SM4 在 SEH 处理器 sub_632EA0、变种 base64 在过滤器 sub_63126C；中间串按图16/17原图为 U1ATIOpkOyWSvGm/YOYFR4!!（原稿 U1ATIOpkOyWy5vGm 为25字符误录）；CyberChef 输出明文按原图为 SM4foRExcepioN?!（原稿 SM4forExcepion 大小写有误），并注明原文未回填验证、hooked/successed 为无条件提示。dedup 唯一 duplicate 为卡片自身，6 related 均为 SEH/VEH/UEH 单一机制卡非同链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-veh-ueh-exception-chain-sm4-variant-base64/
draft: false
kb_aliases:
- 异常处理混淆逆向
- AddVectoredExceptionHandler crackme
- SetUnhandledExceptionFilter 顶层过滤器
- SM4 + 变种 base64
- where_are_u_now?
- 改 EIP 进 TopLevelExceptionFilter
---

## 一句话结论

Windows CTF crackme 把校验流程拆进异常分发链：注册 VEH 的函数（sub_632AB0）先对输入做大小写互换（并弹 `hooked/successed` 提示）再 `AddVectoredExceptionHandler(0, Handler)`；main 向地址 0 写入触发 0xC0000005 内存写异常后，VEH 处理器 `Handler_0` 检查异常码并初始化密钥 `where_are_u_now?`，同时用 `SetUnhandledExceptionFilter` 注册顶层过滤器；下一次未处理异常在非调试环境才进入 UEH 过滤器（被调试时不触发，即反调试），期间 SEH 处理器 `sub_632EA0` 在同异常码下执行 SM4 加密，过滤器再成对交换中间串并对 SM4 输出做变种 base64 编码后比较。分析时把异常放行给程序或直接改 EIP 进入顶层过滤器，取出中间串与密钥，按“自定义字母表 base64 解码 → SM4-ECB 解密”还原 flag。

## 原理

- **异常分发顺序**：异常先给调试器，再依次走 VEH（`AddVectoredExceptionHandler`，进程级）、SEH（线程级 `__try/__except`）、UEH（`SetUnhandledExceptionFilter` 注册的顶层过滤器，由系统的 `UnhandledExceptionFilter` 在判定未被调试时调用），最后才是默认终止。把代码放在不同层级的处理器里，静态 CFG 就看不到真实执行顺序。
- **VEH 段**：注册函数 `sub_632AB0` 先对输入（全局 `Str`）逐字符做 a↔A 大小写互换、弹 `hooked/successed` 提示框，再 `AddVectoredExceptionHandler(0, Handler)` 注册 VEH；main 向 0 地址写入制造 `0xC0000005` 内存写异常后，`Handler_0` 判断 `ExceptionCode == 0xC0000005`（-1073741819），把 `where_are_u_now?` 拷贝到密钥缓冲区并初始化 SBOX，然后 `SetUnhandledExceptionFilter(TopLevelExceptionFilter)` 挂上顶层过滤器。
- **UEH 段（反调试核心）**：程序随后再触发未处理异常；非调试状态下系统的 `UnhandledExceptionFilter` 经 `ProcessDebugPort` 判定未调试，调用顶层过滤器 `TopLevelExceptionFilter`（sub_632C30）；过滤器校验异常码、成对交换中间串 `Str2` 的相邻字符、用 `sub_63126C` 对 SM4 输出（此前 SEH 处理器 `sub_632EA0` 在同异常码下执行 `SM4(&key, 1, 16, input, output)`）做变种 base64 编码，并把异常上下文返回地址写回 `sub_631136` 以恢复执行；被调试时异常被调试器接管、UEH 不执行，校验流程直接断掉。
- **校验算法**：输入 →（sub_632AB0 中的大小写变换）→ SBOX/密钥初始化（key=`where_are_u_now?`）→ SM4 加密 → 变种 base64（把 6 bit 索引映射为 `(v+24) % 64` 的自定义字母表，字母表基串为 `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/`，即旋转 24 位后为 `yzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcdefghijklmnopqrstuvwx`）→ 与中间串 `U1ATIOpkOyWSvGm/YOYFR4!!` 比较。
- **为什么改 EIP 可行**：UEH 只是被反调试利用的“执行条件”，校验函数本身不依赖异常发生；把指令指针直接改到顶层过滤器入口，就能在调试器内跳过异常分发执行加密逻辑，拿到它生成的中间结果。
- **SM4 识别**：sub_6319F0 一类的函数里可见 32 轮、按 4 字节分组与固定 SBOX/循环移位结构；`Handler_0` 中的 16 字节 key 拷贝与 SEH 处理器 `sub_632EA0` 里 `SM4(&key, 1, 16, input, output)` 的调用签名进一步坐实。

## 触发条件

- 目标为 Windows PE（示例 x86 控制台 crackme），入口读写 flag 后可运行；
- 程序注册了 VEH 与/或 SetUnhandledExceptionFilter，并把关键变换/加密放在异常回调中；
- 分析者使用可配置异常处理的调试器（IDA/x64dbg 的 exception handling 选项），需要把异常“pass to application”才能触发 UEH；
- 校验为可逆对称算法（示例 SM4 + 自定义 base64），中间串与 key 可获取。

## 利用步骤

1. 静态定位 `AddVectoredExceptionHandler`、`SetUnhandledExceptionFilter` 的调用点与对应 Handler/TopLevelExceptionFilter 函数，记下异常码判断 `0xC0000005`。
2. 运行动调到 main 的非法写（如 `MEMORY[0]=1`），在调试器异常设置里选择把异常传给程序：先观察 `sub_632AB0` 中的大小写互换与 `AddVectoredExceptionHandler` 注册，再观察 `Handler_0` 的 `where_are_u_now?` 密钥初始化与 `SetUnhandledExceptionFilter` 注册动作。
3. 第二次未处理异常时若 UEH 因调试不触发，直接修改 EIP 跳到 TopLevelExceptionFilter（或过滤器内的成对交换函数），让它在调试器内执行，取出变换后的中间串（示例 `U1ATIOpkOyWSvGm/YOYFR4!!`）和 SM4 输出。
4. 静态确认算法：sub_6319F0 的 SM4 结构、sub_633090 的 base64 编码与 sub_632760 的索引映射 `(a1+24)%64`。
5. 在 CyberChef 按逆序还原：From Base64（Alphabet 填旋转后的 64 字符表）→ To Hex → SM4 Decrypt（Key=`where_are_u_now?`，ECB，NoPadding）→ 得到明文 `SM4foRExcepioN?!`（原文未回填验证；若输入确实先经 sub_632AB0 的大小写互换，则实际应输入的 flag 为其大小写取反的 `sm4FOReXCEPIOn?!`）。
6. 原文未再做验证：示例运行输入全 1 也会弹 `hooked/successed` 提示框（该提示来自异常链注册段、先于比较逻辑，不能作为校验通过依据）；要确认 flag 需在非调试环境或改 EIP 后观察比较结果。

## PoC

```text
# 1) 关键静态特征
sub_632AB0: 大小写互换 Str; MessageBoxA("hooked","successed"); AddVectoredExceptionHandler(0, Handler);   # VEH 注册段
Handler_0: if (ExceptionCode == 0xC0000005) { SBOX(&key="where_are_u_now?"); SetUnhandledExceptionFilter(TopLevelExceptionFilter); }  # UEH 注册（调试下不触发）
SEH sub_632EA0: if (ExceptionCode == 0xC0000005) SM4(&key, 1, 16, input, output);
Filter sub_632C30: 成对交换 Str2[i]/Str2[i+1]; sub_63126C(output) 变种 base64; 写回异常上下文返回地址

# 2) 中间串（改 EIP 进过滤器后 dump）
U1ATIOpkOyWSvGm/YOYFR4!!

# 3) CyberChef 还原
From Base64:  Alphabet = "yzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcdefghijklmnopqrstuvwx"
To Hex
SM4 Decrypt:  Key = "where_are_u_now?"; Mode = ECB; Padding = NoPadding

# 输出明文：SM4foRExcepioN?!
```

## 变体与关联

- SEH 除零异常隐藏校验分支、在 except 块下断点 + Z3 还原序列号：[[code-analysis-reverse-windows-seh-exception-logic-jump-z3-serial]]。
- SetUnhandledExceptionFilter 顶层过滤器反调试的机制细节（UnhandledExceptionFilter 内 ProcessDebugPort 判定）：[[code-analysis-reverse-anti-debug-setunhandledexceptionfilter-toplevel-filter]]。
- VEH 用于调试/反调试的另两类用法：[[code-analysis-dynamic-debugging-veh-invisible-breakpoint-dynamic-patch]]、[[code-analysis-reverse-anti-debug-veh-custom-exception-debugger-detection-hijack]]。
- 若 SM4 前还有大小写/SBOX 等预处理，按程序内顺序逆推；自定义 base64 的字母表一般由固定基串 + 固定偏移/查表生成，先静态还原映射再解码。

## 检测与防御

- 这是分析侧技术，无通用防御面；对出题/软件保护方：异常链混淆只能提高静态分析成本，调试器把异常放行或改 EIP 即可绕过，不应作为唯一保护。
- 分析要点：不要单步异常指令（会卡在异常分发），在处理器入口下断点；确认调试器异常设置；记录所有注册型回调再统一分析。
