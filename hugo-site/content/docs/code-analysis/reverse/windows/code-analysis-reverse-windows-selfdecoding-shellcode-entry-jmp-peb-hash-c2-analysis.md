---
id: code-analysis-reverse-windows-selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis
title: 入口 jmp 进 .data 的自解码 shellcode 分析：XOR 解码循环、PEB 初始化链表取 kernel32、导出名哈希匹配解析 API 并从 sockaddr 还原 C2
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis
tags:
- windows
- reverse
- malware-analysis
- shellcode
- x86
- xor
- peb
- api-hashing
- export-table
- winsock
- c2
- ollydbg
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1120
  verified_at: '2026-12-13T05:30:14+08:00'
  notes: 已对照原文与29张图逐张核对；XOR 0xE7解码0x18F字节、PEB第二节点kernel32 0x7C800000、哈希数组7常量与图16一致、sockaddr 13330/192.168.200.2与图26一致；未运行样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis/
draft: false
kb_aliases:
- 自解码 shellcode 分析
- 入口跳 .data 的 shellcode
- XOR 解码循环 dump
- PEB InInitializationOrderModuleList 取 kernel32
- 导出名哈希匹配解析 API
- 哈希数组解析 LoadLibraryA
- sockaddr_in 还原 C2
---

## 一句话结论

当 EXE 的入口只有一条 `jmp` 跳进 `.data`、IDA 对该区域反汇编失败（`sp-analysis failed`、显示为 `db` 字节）时，动态单步即可识别自解码存根：`call` 把下一条指令地址压栈、`pop edi` 取到解码起点，随后 `XOR BYTE [EDI],AL`（本例 key `0xE7`）循环解码 `0x18F` 字节；跳过循环后 dump 解码后的 shellcode，再按 `fs:[0x30]` → PEB → `Ldr` → `InInitializationOrderModuleList` 第二项取 kernel32 基址，遍历 `AddressOfNames` 做哈希匹配解析出 `LoadLibraryA`、`CreateProcessA`、`WSAStartup`、`WSASocketA`、`connect` 等 API，最后从 `connect` 前的 `sockaddr_in` 字节序列（`02 00 | 34 12 | C0 A8 C8 02`）直接读出端口与 IP，判定为注入浏览器进程的反弹 shell。

## 原理

- **入口跳进数据区的原因**：自解码存根和密文都放在 `.data`，PE 入口处只留 `mov ebp,esp; sub esp,20h; jmp <data 地址>`。IDA 按函数分析时跟随跳转进入数据区，代码/数据混写导致 `sp-analysis failed`，静态看不到有效反汇编，逼迫分析者动态调试——这正是样本希望的效果。
- **解码存根的取址技巧**：`jmp` 先跳到一条 `call` 指令，`call` 把返回地址（即解码目标区的起始地址）压栈，紧跟的 `pop edi` 把它取出作为写指针；`push 0x18F; pop cx` 设循环次数，`mov al,0xE7` 设 XOR key，`xor byte [edi],al; inc edi; loop` 完成对后续 payload 的原地解密，循环结束后 `jmp` 进入已解密的代码。
- **为什么必须 dump 后重分析**：解码目标区在静态文件里是密文，只有运行到循环结束后才是有效指令；在调试器里跳过循环、在跳转落点处下断，把该区域保存为文件再用 IDA 以 32 位 x86 重新加载，才能恢复 shellcode 的完整控制流。
- **PEB 定位 kernel32**：shellcode 没有导入表，先 `xor eax,eax; mov eax,fs:[eax+0x30]` 取 PEB；`[PEB+0x0C]` 是 `PEB_LDR_DATA`；`Ldr+0x1C` 是 `InInitializationOrderModuleList`，该链表第一个节点是 ntdll、第二个节点是 kernel32，取节点对应 `LDR_DATA_TABLE_ENTRY` 的 `DllBase`（+0x18）即 kernel32 基址（本例调试中为 `0x7C800000`）。这种走法与常见的 `InLoadOrderModuleList` 不同，但同样稳定。
- **导出名哈希匹配**：拿到模块基址后，解析 `e_lfanew`（+0x3C）→ 可选头数据目录 → 导出表（+0x78）；取 `NumberOfNames`（+0x18）与 `AddressOfNames`（+0x20），倒序遍历每个导出名字符串，调用哈希函数后与代码中的常量数组比较，命中即返回对应函数地址。本例常量数组 `0xEC0E4E8E`、`0x16B3FE72`、`0x78B5B983`、`0x7B8F17E6`、`0x3BFCEDCB`、`0xADF509D9`、`0x60AAF9EC` 与经典 ROR13/MSF 哈希表吻合（调试确认 `0xEC0E4E8E` 为 `LoadLibraryA`），分别对应文章解析出的 kernel32 侧 `LoadLibraryA/CreateProcessA/TerminateProcess/GetCurrentProcess` 与 winsock 侧 `WSAStartup/WSASocketA/connect`。
- **两轮解析**：先以 kernel32 为基址解析出 4 个函数（其中 `LoadLibraryA` 用于加载 `ws2_32`），`LoadLibraryA("ws2_32")` 后再以 ws2_32 基址做第二轮哈希解析，拿到网络 API；代码以 `mov ecx,4` 控制每轮数量，解析结果用 `stosd` 原地覆盖哈希数组。
- **sockaddr 直接暴露 C2**：`connect` 的地址参数是 `sockaddr_in`：前 2 字节 `02 00` 为 `AF_INET`，随后 2 字节网络序端口 `34 12` 即十进制约 13330，再 4 字节 `C0 A8 C8 02` 为 `192.168.200.2`。`CreateProcessA` 参数区同时可见 cmd 命令串，组合即"连回固定 IP:端口并起 shell"的反弹 shell 行为。

## 触发条件

- 32 位 PE，入口是短 `jmp` 跳到 `.data`/其他数据区；IDA 对目标地址显示 `sp-analysis failed`、字节为 `db`。
- 数据区前部可辨认可疑存根特征：`call`+`pop` 取址、`push <长度>; pop cx`、`mov al,<key>`、`xor byte [edi],al; loop`。
- 具备 OD/x32dbg 等调试器可单步执行；动态分析环境允许样本运行（隔离虚拟机）。
- 解码后的 shellcode 含 PEB 访问（`fs:[0x30]`）与大量"常量+间接 call"（哈希解析调用点）。

## 利用步骤

1. 静态查看入口：确认只有 `jmp` 进入数据区，记录解码存根与循环参数（长度、key、解码起始地址）。
2. 动态调试：在解码循环结束后、`jmp` 落点处下断；或直接单步若干条后跳过 `loop`。本例解码区为 `call` 返回地址起 `0x18F` 字节，key `0xE7`。
3. 在落点把解码区 dump 为文件，用 IDA 以 x86 32 位 raw/PE 方式重新加载，恢复函数与交叉引用。
4. 在 dump 中定位 `fs:[0x30]` 后的 PEB 遍历链：`[+0x0C]` 取 Ldr、`[+0x1C]` 取 `InInitializationOrderModuleList`、第二项取 `DllBase`，确认 kernel32 基址。
5. 定位导出解析函数：`e_lfanew+0x78` 取导出目录，`+0x18` 取名字数量、`+0x20` 取 `AddressOfNames`，看到"取名字→哈希→与常量比较→返回地址"的循环；对每个常量在解析调用点下断，记录哈希到 API 名的映射。
6. 跟踪到 `LoadLibraryA("ws2_32")` 后的第二轮解析，确认 `WSAStartup/WSASocketA/connect` 等网络 API。
7. 在 `connect`/`CreateProcessA` 下断，查看参数区：按 `sockaddr_in` 布局读出协议族、端口（网络序转主机序）、IP；结合命令行字符串判定反弹 shell。
8. 回溯外层 EXE：用注入 API 参数回溯确定目标进程（本例为 iexplore.exe）与注入方式，完成"外层注入 + 内层 shellcode 行为"的完整画像。

## PoC

无 PoC（本文为样本分析流程，不做攻击复现）。关键定位点速查：解码区起址由 `call` 压栈、`pop edi` 取出；循环参数 `push <len>; pop cx` 与 `mov al,<key>`；kernel32 基址 = `InInitializationOrderModuleList` 第二节点的 `DllBase`；`sockaddr_in` 按 `02 00 | 端口(网络序) | IP(4 字节)` 解析。

## 变体与关联

- **哈希解析的通用形态**：Ghidra 对裸 shellcode 定位 `push hash + call reg`、用 ROR13 脚本还原 API 名的流程，见 [[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]；本例是"自解码存根 + 哈希数组原地解析"的变体。
- **导出表结构细节**：`AddressOfNames`/`AddressOfNameOrdinals`/`AddressOfFunctions` 三级索引见 [[code-analysis-reverse-windows-pe-export-directory-eat-name-ordinal-resolve]]。
- **模块基址定位的替代路径**：不用 PEB 而用栈上返回地址反推模块基址的分析思路见 [[code-analysis-reverse-windows-non-peb-stack-retaddr-module-base]]。
- **解码方式变体**：滚动 XOR（前一块密文作下一块密钥）、逐字节 XOR+ADD 等其它自解码方案见 [[code-analysis-reverse-windows-cs-separated-shellcode-stage2-rolling-xor-embedded-pe-map]]。
- **外层注入分析**：定位 `OpenProcess/WriteProcessMemory/CreateRemoteThread` 参数确定目标进程与注入类型，见 [[code-analysis-reverse-windows-dll-injection-sample-arg-backtrack-triage]]。

## 检测与防御

- **内存/行为检测**：监控 PE 入口跳入数据区后对数据段的自修改（XOR 解码循环）、随后从数据区执行的特征；内存扫描针对解码后的 shellcode 与哈希常量数组（如 `0xEC0E4E8E` 一族）布 YARA。
- **注入侧**：EDR 关联 `OpenProcess`+`VirtualAllocEx(PAGE_EXECUTE_READWRITE)`+`WriteProcessMemory`+`CreateRemoteThread`；Sysmon 事件 8/10 对远程线程与跨进程访问告警。
- **网络侧**：监视浏览器等常驻进程异常外连固定 IP:端口、以及其创建 cmd.exe 子进程的行为（Sysmon 事件 1/3）。
- **分析自证**：正常软件不会"入口 jmp 数据区 + 自解码 + PEB 哈希解析 + 固定 IP 连接"四件事同时出现，任一组合同现即可高度怀疑恶意。
- **缓解**：应用控制限制来源不明的 EXE；CIG/CFG 增加注入与代码执行难度；终端对无签名进程创建的网络连接做出口审计。
