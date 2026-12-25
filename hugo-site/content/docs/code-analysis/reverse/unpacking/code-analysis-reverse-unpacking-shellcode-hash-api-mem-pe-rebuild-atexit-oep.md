---
id: code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep
title: GandCrab V4.3 两级内存加载：解密 shellcode 后在 kernel32 导出表按名称比较（栈上拼 "GetProcAddress" 逐项比对）解析 API，VirtualAlloc 解出 payload 并逐块拷到 0x400000 重建 PE/输入表，atexit 后跳 payload 入口
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: shellcode-hash-api-mem-pe-rebuild-atexit-oep
tags:
- windows
- malware-analysis
- unpacking
- pe-loader
- shellcode
- api-resolution
- iat-rebuild
- oep
- gandcrab
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:59:56+08:00'
  notes: 已对照原文与图 01-15 核对：VirtualProtect(0x1923A8,0x10FA0,PAGE_EXECUTE_READWRITE)、0x192BF2 附近拼 kernel32.dll、GetProcAddress 解析、VirtualAlloc→0x3B0000（MZ/DOS stub）、0x2D2F9E 拷贝回 0x400000/0x401000、IAT 重建（填入 0x410000 附近）、msvcr100!atexit、leave;jmp eax→0x4041A1 均一致；修正：img 04/05 显示导出表按名称串比较（栈上拼 GetProcAddress，call 0x192FC3），771C853C 是 kernel32 导出地址而非哈希，已把『导出表 hash 解析』改为名称比较解析（id/technique 字样保留为历史命名）；4 张外链图未下载（加密后文件/暗网页截图）不影响本卡；未复现
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep/
draft: false
kb_aliases:
- GandCrab V4.3 加载器
- 两级 shellcode 加载
- 内存重建 PE
- 导出表名称比较解析 API
- 重建输入表 IAT
- atexit 注册 OEP
- 内存加载 payload
- shellcode 解密 payload
---

## 一句话结论

GandCrab V4.3 的外层壳先解密出一段 shellcode，用 VirtualProtect 把 shellcode 区改成 PAGE_EXECUTE_READWRITE 并跳入；shellcode 不查导入表，靠定位 kernel32.dll 的导出表、把导出名与栈上拼出的 "GetProcAddress" 串逐项比较找到 GetProcAddress（img 04/05），再用 GetProcAddress 解析 VirtualAlloc/VirtualProtect/VirtualFree/GetVersionExA/TerminateProcess，用 VirtualAlloc 得到 0x3B0000 缓冲区解出 payload PE，再逐块拷贝回 0x400000 重建 PE 映像与输入表，解析 msvcr100!atexit 注册后以 `leave; jmp eax` 跳到 payload 入口 0x4041A1。

## 原理

- **两级结构**：磁盘上的外层 exe 只含加密数据与解密壳；运行时先把内嵌 shellcode 解出来（调试器在 0x192BF2 附近构造 UNICODE "kernel32.dll" 时已能见到），「原始 exe → shellcode → 内存 PE payload」两级，静态看不到 payload 的导入、字符串和加密代码。
- **改属性再跳**：`VirtualProtect(Address=0x1923A8, Size=0x10FA0, NewProtect=PAGE_EXECUTE_READWRITE)` 把 shellcode 区改成可执行，随后跳入 shellcode 执行。
- **无导入表的 API 解析**：shellcode 先定位 kernel32.dll 并遍历其导出表，把每个导出名与栈上拼出的 "GetProcAddress"（0x50746547/0x41636F72/0x65726464/0x7373）逐项比较（call 0x192FC3；img 04/05 中 EAX=771C853C 是 kernel32 的导出函数地址（ActivateActCtx），不是哈希），找到 GetProcAddress；再用它按名字解析 VirtualAlloc、VirtualProtect、VirtualFree、GetVersionExA、TerminateProcess 等内存/进程 API（img 06 在栈上拼 "VirtualProtect" 等字符串后调 GetProcAddress）。
- **内存解 payload**：`VirtualAlloc` 返回 0x3B0000 附近内存（截图 EAX=003B0000），把内嵌数据解密进该缓冲区；内存视图可见 MZ 头和 "This program cannot be run in DOS mode"，即 payload 是完整 PE。
- **拷回映像基址重建 PE**：用拷贝函数（0x2D2F9E，取 [ebp+8] 目标、[ebp+0xC] 源、[ebp+0x10] 长度）先把 0x3B0000 的 payload 拷到 0x400000，再把 0x3B0400 的数据拷到 0x401000，循环补齐 0x3B0000 → 0x400000 的映像数据（拷贝后 0x400000 处可见 MZ）。
- **重建输入表**：按 payload 的导入表逐项 GetProcAddress 填 thunk；重建完成后 0x410000 附近可见填好的 IAT 数据。
- **atexit 收尾再跳 OEP**：取 msvcr100.dll 的 atexit 并调用（把收尾函数注册进 CRT），最后 `mov eax, [ebp-0x90]; leave; jmp eax`，EAX=0x4041A1（payload 入口），控制权交给 payload。

## 触发条件

- 运行/双击外层样本即依次执行：解密 shellcode → VirtualProtect → 跳 shellcode → 解 payload → 拷回 0x400000 → 重建 IAT → atexit → jmp payload 入口；
- 分析场景：必须用 x32dbg 等调试器单步跟到 shellcode 与 payload 入口，静态只看到外层壳；
- 原文未给出样本哈希/文件名，地址（0x1923A8、0x3B0000、0x400000、0x4041A1、0x2D2F9E、0x2F4148 等）为该样本运行时地址，换样本/换版本需重新定位。

## 利用步骤

1. 在入口单步，先经过解密循环，看到栈上拼出 "kernel32.dll" 与被改写成 RWX 的 shellcode 区。
2. 在 VirtualProtect 下断，记下 `Address=0x1923A8, Size=0x10FA0, NewProtect=0x40`；单步过调用后跳入 shellcode。
3. 在 shellcode 里定位 kernel32.dll 后，在 GetProcAddress 返回处记录被解析出的函数：VirtualAlloc、VirtualProtect、VirtualFree、GetVersionExA、TerminateProcess。
4. 在 VirtualAlloc 返回处记下缓冲区 0x3B0000；随后在 0x3B0000（及 0x3B8000 附近）看内存：MZ 头 + DOS stub，确认 payload 是 PE。
5. 在拷贝函数 0x2D2F9E 下断，记 (dst, src, len) 三参数：第一次 0x3B0000 → 0x400000，第二次 0x3B0400 → 0x401000，之后循环拷贝补齐 PE 映像。
6. 在 IAT 重建循环处下断，观察 GetProcAddress 逐项填 thunk；完成后在 0x410000 附近看填好的导入表。
7. 在取 msvcr100 的 atexit 处下断，看它把收尾函数注册进 CRT；随后 `leave; jmp eax` 处记下 EAX=0x4041A1。
8. 跟到 0x4041A1：入口先遇到反汇编花指令（见关联卡），去混淆后继续分析 payload。

## PoC

无 PoC（原文只有调试器截图，未给样本与脚本）。运行时调用序列示意：

```
outer:
  decrypt shellcode
  VirtualProtect(shellcode=0x1923A8, 0x10FA0, PAGE_EXECUTE_READWRITE)
  jmp shellcode

shellcode:
  locate kernel32.dll                      ; 栈上构造 "kernel32.dll"
  GetProcAddress -> VirtualAlloc / VirtualProtect / VirtualFree / GetVersionExA / TerminateProcess
  p = VirtualAlloc(...)                    ; -> 0x3B0000
  decrypt(payload PE at 0x3B0000)
  copy(0x3B0400 -> 0x401000); copy(0x3B0000 -> 0x400000); ...  ; 重建映像
  rebuild IAT via GetProcAddress loop
  atexit = GetProcAddress(msvcr100, "atexit"); atexit(...)
  jmp 0x4041A1                             ; payload OEP
```

## 变体与关联

- [[code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk]]：payload 入口 0x4041A1 与二级函数 0x2F4148 的第一道反汇编花指令。
- [[code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete]]、[[code-analysis-reverse-windows-gandcrab43-host-fingerprint-random-image-url-wininet-post]]、[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]、[[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]]：同一样本 payload 阶段的其余卡。
- 同类内存加载/重建卡：[[code-analysis-reverse-unpacking-pe-loader-lcg-chacha20]]（LCG+ChaCha20 解密内存 PE）。
- 边界：导出表遍历/比较函数（0x192FC3）的内部实现、拷贝长度、atexit 参数原文未展开；API 解析为导出表名称比较（id/technique 里的 hash 字样是历史命名，img 04/05 的 771C853C 是导出地址而非哈希），换样本需按其解析器重算。

## 检测与防御

- EDR/沙箱监控 `VirtualProtect(..., PAGE_EXECUTE_READWRITE)` 后紧接跳转到新改属性内存；对匿名/私有可执行内存做周期扫描，命中含 MZ 头且无对应磁盘文件的区域即告警。
- 静态：外层导入表很小、字符串被加密，是加壳/内存加载特征；内存 dump 后在 0x400000 取镜像做二次分析。
- 检测 API 解析循环：进程内对 kernel32 导出表做大量导出名比较（如拼 "GetProcAddress" 逐项比对）、或大量 GetProcAddress 解析不常见 API 组合（VirtualAlloc+VirtualProtect+GetVersionExA+TerminateProcess）可作为行为特征。
- 防御：对未签名/新样本默认阻止执行；开启 CFG/CIG 降低内存加载 payload 的成功率；IOC 以内存行为与释放的 payload 哈希为准。
