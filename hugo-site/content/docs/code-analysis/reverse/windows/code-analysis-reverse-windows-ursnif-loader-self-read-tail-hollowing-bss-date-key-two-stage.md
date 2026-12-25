---
id: code-analysis-reverse-windows-ursnif-loader-self-read-tail-hollowing-bss-date-key-two-stage
title: Ursnif 银行木马两阶段加载：UPX 脱壳后自读文件尾加密载荷，进程镂空注入 Payload1，用编译日期字符串 "Aug 16 2018" 作密钥解密 .bss 字符串后再镂空执行 Payload2 核心模块
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ursnif-loader-self-read-tail-two-stage-hollowing-bss-date-key
tags:
- malware-analysis
- reverse
- windows
- ursnif
- loader
- process-hollowing
- upx
- bss
- string-decryption
- banking-trojan
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1432
  verified_at: '2026-12-20T16:45:10+08:00'
  notes: 已对照原文及全部 53 张截图核对：PEiD UPX(3.06)/EntryPoint 0x79530/ImageBase 0x400000/3 节、WinMain IsWindowUnicode 干扰段、状态机解密、LoadLibraryA(kernel32/ntdll)、GetModuleFileNameA+_lopen/_lread(0x5FA00/0xF4240，首次偏移 0x16E360)、CreateProcessA 挂起+GetThreadContext+WriteProcessMemory+SetThreadContext+ResumeThread(0x02EE0040 MZ 头)、.bss 节表循环+lstrcpynA(.bss,8)+strcpy(Aug 16 2018)+sub_402989+dword_405498==1936486000、IsWow64Process、NtCreateSection/NtMapViewOfSection、Payload2 核心行为(WH_KEYBOARD_LL/剪贴板/截屏/命名管道/C2 .avi 形态)、ZwUnmapViewOfSection+memset 0xAE00 退出均与原文一致；已将 ReadFile 更正为 _lopen/_lread；C2 IP/MD5/用户路径已匿名化；未运行样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ursnif-loader-self-read-tail-hollowing-bss-date-key-two-stage/
draft: false
kb_aliases:
- Ursnif 加载链
- Gozi 银行木马加载
- Ursnif 进程镂空
- 两阶段 Process Hollowing 银行木马
- 自读文件尾 payload
- Aug 16 2018 密钥
---

## 一句话结论

Ursnif（Gozi）银行木马样本以 UPX 加壳；脱壳后的加载器用 GetModuleFileNameA 取自身路径并打开自身文件，把附在文件尾的加密数据（0x5FA00 / 0xF4240 字节）读入内存，动态解析 API（LoadLibraryA/GetProcAddress 取 NtUnmapViewOfSection、VirtualAllocEx、WriteProcessMemory、SetThreadContext、ResumeThread 等）后做进程镂空（CreateProcessA 挂起新进程 → GetThreadContext → NtUnmapViewOfSection → VirtualAllocEx → WriteProcessMemory → SetThreadContext → ResumeThread）注入 Payload1；Payload1 用编译日期字符串 `"Aug 16 2018"` 为密钥解密 .bss 段字符串、IsWow64Process 判位数，再在内存解密出「文件头被修改的 PE」Payload2 并再次镂空执行——Payload2 才是带低级键盘钩子、剪贴板、截屏与 C2 上报的核心银行模块。

## 原理

- **UPX 加壳**：PEiD 识别 packer 为 UPX(3.06)[9]，EntryPoint 0x79530、ImageBase 0x400000、3 个节；脱壳后 WinMain 先出现一段 `if (dword_474C40 == 1000) { IsWindowUnicode(0); … }` 的大量无效调用（混淆/干扰反汇编），随后才进入真正的加载逻辑。
- **逐步内存解密 + 状态机**：原文步骤 3-4 的代码在 WinMain 前用 GetSystemTimeAsFileTime 做了一段 64 位时间换算（获取精确文件时间信息），之后是一长串「解出几个字节 → `cmp dword ptr [0x474C40], 期望值` → jnz 下一段」的状态机式解密（如把 "kernel32.dll"、"ntdll.dll" 以及 API 名逐字节还原出来）。
- **动态解析 API**：加载器在内存里拼出 "kernel32.dll"、"ntdll.dll" 并用 LoadLibraryA 加载，GetProcAddress 解析 GetModuleFileNameA、CreateProcessA、GetThreadContext、SetThreadContext、GetCommandLineA、WriteProcessMemory、VirtualAllocEx、NtUnmapViewOfSection、NtCreateSection、NtMapViewOfSection、ResumeThread、IsWow64Process 等，导入表里看不到这些行为。
- **自读文件尾的加密载荷**：GetModuleFileNameA(0, buf, 0x104) 拿到自身路径后用 kernel32._lopen 打开自身文件、_lread 读取 0x5FA00 与 0xF4240 两段数据到内存（首次读取的文件偏移 0x16E360 即原文件尾；数据块里紧跟 KERNEL32.DLL、GetProcAddress、VirtualProtect、VirtualAlloc、VirtualFree、ExitProcess、IsWindowUnicode 等字符串与二进制）——下一阶段载荷以加密形式附在文件里，运行时读回内存。
- **第一次进程镂空（Payload1）**：CreateProcessA 以挂起方式创建新进程（任务管理器可见 Suspended 的 virus.exe，PID 3396）→ GetThreadContext 取原线程上下文 → NtUnmapViewOfSection 卸掉目标映像 → VirtualAllocEx 申请空间 → 多次 WriteProcessMemory 写入 MZ/PE 头与各节内容（0x02EE0040 处可见新 MZ 头）→ SetThreadContext 改上下文/入口 → ResumeThread 恢复执行；把该进程内存 Dump 下来即 Payload1。
- **.bss 字符串解密**：Payload1 打开当前进程后，用 lstrcpynA(buf, ".bss", 8) 构造节名，按 PE 头（e_lfanew → NumberOfSections 在 PE+6、节表起始 = PE + SizeOfOptionalHeader(PE+20) + 24，每项 0x28 字节）循环比对找到 .bss 段；`strcpy(&v15, "Aug 16 2018")` 作为密钥，VirtualAlloc(PAGE_READWRITE) 后调用解密子程序（原文 sub_402989），并用 `dword_405498 == 1936486000`（0x736C6E70）校验结果。解密完成后，原本静态不可见的 URL 等字符串才在内存中以明文出现。
- **第二次镂空（Payload2 核心模块）**：Payload1 调 IsWow64Process 判断 64 位后，在内存解密出一个「文件头被修改的 PE」Payload2（过程中用 NtCreateSection/NtMapViewOfSection 映射/提交内存），再经 Process Hollowing 加载执行，进入后才到达银行木马最核心的功能代码。
- **Payload2 行为（核心银行模块）**：CreateEventA/GetVersion/OpenProcess/GetSystemTimeAsFileTime/HeapCreate 初始化；SetWindowsHookExA(13 = WH_KEYBOARD_LL) 低级键盘钩子记录击键、结束时 UnhookWindowsHookEx；读剪贴板（IsClipboardFormatAvailable(1)、GetClipboardData(0x0D = CF_UNICODETEXT)、GlobalLock、GetWindowThreadProcessId/GetAncestor）；截屏（GetDesktopWindow/GetShellWindow/GetWindowDC → GetWindowRect → CreateCompatibleDC/Bitmap → BitBlt(0xCC0020) → 循环 BitBlt 各顶层窗口 → GdipSaveImageToStream）；CreateNamedPipeA + CreateThread(_PipeThread) 命名管道线程收集数据；C2 为 `http://<IP>/images/<随机串>/….avi` 形态（路径以 .avi 结尾伪装媒体文件）。
- **退出**：ZwUnmapViewOfSection、RtlNtStatusToDosError、CloseHandle、memset 0xAE00 字节内存后退出。

## 触发条件

- 拿到的是 Ursnif/Gozi 家族 Windows PE 样本（UPX 加壳、文件尾附加加密载荷，文件名/释放路径可变）。
- 分析环境可运行样本，或能用调试器静态脱壳并跟随内存解密；目标为 32/64 位 Windows（样本以 IsWow64Process 分支）。
- 目的是提取样本行为/IOC 用于检测规则或家族归类。

## 利用步骤

1. 查壳：PEiD/Detect It Easy 识别 UPX(3.06)，`upx -d` 脱壳后进 IDA 看 WinMain，跳过 IsWindowUnicode 干扰段，跟到 LoadLibraryA/GetProcAddress 的动态解析与状态机解密。
2. 在 GetModuleFileNameA/_lopen/_lread 处下断，观察读取自身文件 0x5FA00/0xF4240 字节的加密数据块；在 CreateProcessA 之后于 NtUnmapViewOfSection/WriteProcessMemory/SetThreadContext 处断点，确认挂起镂空流程。
3. 在 ResumeThread 后 Dump 被镂空进程内存得到 Payload1，再在 lstrcpynA(".bss") 与 `strcpy("Aug 16 2018")` 处下断，确认 .bss 字符串解密与 `dword == 1936486000` 校验；解密完成后 dump .bss/内存取明文字符串。
4. 跟随 IsWow64Process 分支与后续内存解密（NtCreateSection/NtMapViewOfSection + 第二次镂空），Dump 出 Payload2（PE 文件头被修改，需修复后载入 IDA）。
5. 在 Payload2 中核对核心行为：SetWindowsHookExA(WH_KEYBOARD_LL)、剪贴板读取、BitBlt 截屏、CreateNamedPipeA 线程、C2 URL 构造（/images/…avi）。
6. 汇总 IOC（自读文件偏移/长度、C2 路径形态、管道名等）写检测规则。

## PoC

无可执行 PoC（分析结论）。分析时可用的最小观察点：

```text
# 关键观察点/断点函数
LoadLibraryA("kernel32.dll") / LoadLibraryA("ntdll.dll")
GetProcAddress: GetModuleFileNameA, CreateProcessA, GetThreadContext, SetThreadContext,
                WriteProcessMemory, VirtualAllocEx, NtUnmapViewOfSection, ResumeThread,
                IsWow64Process, NtCreateSection, NtMapViewOfSection
_lread(自身文件, 0x5FA00 / 0xF4240 字节；首次偏移 0x16E360)
lstrcpynA(buf, ".bss", 8)   → 节表循环找到节名 .bss
strcpy(&v15, "Aug 16 2018") → 解密密钥
dword_405498 == 1936486000  → 解密校验
```

```text
# .bss 节表定位（与原逻辑等价的最小 Python 片段）
e_lfanew = int.from_bytes(pe[0x3c:0x40], 'little')     # v3 = base + e_lfanew
num_sec  = int.from_bytes(pe[e_lfanew+6:e_lfanew+8], 'little')
opt_size = int.from_bytes(pe[e_lfanew+20:e_lfanew+22], 'little')
off = e_lfanew + 24 + opt_size                          # 首个 IMAGE_SECTION_HEADER
for _ in range(num_sec):
    if pe[off:off+8].rstrip(b'\x00') == b'.bss':
        vsize = int.from_bytes(pe[off+8:off+12], 'little')
        va    = int.from_bytes(pe[off+12:off+16], 'little')
        print(hex(va), hex(vsize))
    off += 0x28
```

## 变体与关联

- 同文的 .bss 字符串解密单独成卡：[[code-analysis-reverse-obfuscation-bss-section-string-decryption-compile-date-key]]。
- 进程镂空基础与同族：[[pentest-c2-process-hollowing-peb-entry-patch-resume-thread]]（RunPE 通用流程）、[[pentest-c2-windows-process-hollowing-pe-injection]]（挂起合法进程、清空镜像并写入恶意 PE）、[[code-analysis-reverse-windows-memory-pe-userinit-process-replacement]]（二阶段 shellcode 在内存解密 PE 后写 userinit.exe 执行）、[[code-analysis-reverse-windows-dridex-rc4-base64-aplib-shellcode-extract]]（Dridex 同类加载/解密卡）。
- 行为模块：[[pentest-c2-keylogger-setwindowshookex-wh-keyboard-ll]]（WH_KEYBOARD_LL 键盘钩子）、[[pentest-c2-clipboard-foreground-window-screenshot-stealer]]（剪贴板 + 截屏窃取）。
- 同类银行木马分析卡：[[code-analysis-reverse-obfuscation-grandoreiro-string-decryption-triple-base64-diff-xor-aes]]、[[code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor]]、[[pentest-c2-grandoreiro-loader-victim-validation-anti-sandbox]]。
- 边界：原文为手工动态分析，部分步骤为作者解读（如「获取精确的文件时间信息」「判断操作系统是不是 64 位」）；「文件头被修改的 PE」需修复后才能静态载入；样本重编译会改变 .bss 解密密钥（编译日期）与 C2。

## 检测与防御

- 检测：PEID/YARA 识别 UPX + 文件尾附加高熵数据；命令行/行为监控「自读自身文件 + CreateProcessA 挂起 + NtUnmapViewOfSection + WriteProcessMemory + SetThreadContext + ResumeThread」组合；内存扫描 .bss 段中被解密出的 `http://…/images/…avi` 形态 URL；SetWindowsHookExA(WH_KEYBOARD_LL)、GetClipboardData(CF_UNICODETEXT)、BitBlt 全屏 + GdipSaveImageToStream 行为链；命名管道线程异常创建。
- 防御：EDR 对「挂起进程 + 远程写入 PE + 改线程上下文」告警；限制不明进程的键盘钩子/剪贴板访问；邮件网关拦截带 UPX 加壳与 PDF/Office 宏投递的银行木马附件；对银行相关进程做剪贴板/截屏访问审计。
