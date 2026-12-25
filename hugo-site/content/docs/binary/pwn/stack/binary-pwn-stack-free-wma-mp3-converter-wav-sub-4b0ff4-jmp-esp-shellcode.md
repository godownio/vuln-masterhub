---
id: binary-pwn-stack-free-wma-mp3-converter-wav-sub-4b0ff4-jmp-esp-shellcode
title: Free WMA MP3 Converter 1.8 解析 wav 音频数据栈溢出：sub_4B0FF4 无长度校验逐字节循环拷贝，偏移 4112 覆盖 EIP 后 jmp esp (0x45CD1A) + shellcode
type: scenario
domain: binary
path: binary/pwn/stack
technique: free-wma-mp3-converter-wav-sub-4b0ff4-stack-overflow-jmp-esp-shellcode
tags:
- pwn
- stack
- windows
- x86
- stack-overflow
- eip-overwrite
- jmp-esp
- shellcode
- file-parser
- windbg
- ollydbg
cve: []
severity: high
affected_versions: '1.8'
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V933
  verified_at: '2026-11-17T22:57:37+08:00'
  notes: 已完整重读 content.md 与全部 2 张图：图01 IDA 0x404170 call edx、0x404172 返回地址（与 kb 回溯第二帧一致）；图02 sub_4B0FF4 的 var_1010 = byte ptr -1010h（4112 偏移来源）。核对：间接调用链 00404170→[edx+4]→[edx+3Ch]→0x4AD038→[edx+44h]→[edx+68h]→0x4B0FF4、循环函数 loc_4B102F/4B14B9/4B14E3 逐字节无长度校验、条件断点 bp 004b14e9 ebx==10c4、文件总长 4112+4+80+100=0x10C8、EIP=0x0045CD1A(FFE4 jmp esp)、NOP 敏感性（10~30 弹计算器后崩溃，最终取 20）均与原文一致。原文标题确标 Free WMA MP3 Converter 1.8，affected_versions=1.8 与原标题一致（原文未给修复版本）；cve 原文未提为空正确；按“PoC 最小片段”规则未摘录长 shellcode 字节串属合理处理。dedup 仅自身 exact，最近候选 vulnserver TRUN（网络服务+essfunc.dll）非同链，dedup_review 成立；dup-scan.json 无本篇 pair。未验证点：PoC 未在本机复跑。
url: /docs/binary/pwn/stack/binary-pwn-stack-free-wma-mp3-converter-wav-sub-4b0ff4-jmp-esp-shellcode/
draft: false
kb_aliases:
- Free WMA MP3 Converter 1.8 栈溢出
- FWMCon.exe 缓冲区溢出
- wav 文件 EIP 覆盖
- 0x0045CD1A jmp esp
- sub_4B0FF4 溢出
- 4112 字节偏移
---

## 一句话结论

Free WMA MP3 Converter 1.8 的 `FWMCon.exe` 在转换音频文件时，`sub_4B0FF4` 里的三个循环函数（`loc_4B102F`/`loc_4B14B9`/`loc_4B14E3`）把 `.wav` 文件数据逐字节拷入栈上 `var_1010`（EBP-0x1010）缓冲区，完全不检查文件长度；构造一个长度超过 4112 字节的 wav 文件即可覆盖保存的 EBP 与返回地址，把 EIP 指向程序内 `jmp esp`（0x0045CD1A）跳入 EIP 之后的 NOP sled 执行 shellcode，得到本地代码执行（原文以弹计算器验证）。

## 原理

- **入口**：软件打开/转换音频文件时解析 `.wav` 内容，`00404170` 处的 `call edx` 经一串间接调用（`call [edx+4]`→`call [edx+3Ch]`→`call 0x4AD038`→`call [edx+44h]`→`call [edx+68h]`）最终进入 `sub_4B0FF4`，对文件数据做循环处理。
- **溢出点**：`sub_4B0FF4` 中 `var_1010` 声明为 `byte ptr -1010h`，即缓冲区距 EBP 0x1010（4112）字节；循环按字节读入 wav 数据（EBX 记录已读字节数），读满文件才停，没有与缓冲区大小比较。超过 4112 字节后依次覆盖相邻栈变量、saved EBP 与返回地址。
- **偏移**：缓冲区到 EBP 为 0x1010=4112 字节，因此 `"A"*4112` 之后紧接的 4 字节即覆盖返回地址；原文用 windbg 崩溃现场确认 `eip=41414141`、`ebp=41414141` 后，再从 `kb` 回溯的第二帧返回地址 `0x404172` 反查调用方，用 OllyDbg 逐步跟进间接调用定位到漏洞函数。
- **跳板**：`0x0045CD1A` 处字节为 `FF E4`（`jmp esp`），且该 exe 未启用 ASLR/DEP（XP 时代程序、栈可执行），EIP 覆盖为该地址后 CPU 跳到 EIP 之后的栈数据，NOP sled 滑入 shellcode。
- **shellcode 稳定性**：原文实测 NOP 数量对结果敏感——10~30 个 NOP 时先弹计算器再崩溃（利用成功），0~10 或 30~80 时只崩溃（shellcode 被破坏），最终取 20 个 NOP。说明该溢出后续栈操作会扰动 shellcode 区域，NOP sled 同时承担定位与"牺牲区"作用。
- **为什么成立**：文件格式解析属于典型的不可信输入处理；旧版 Windows 用户态程序普遍没有 /GS、DEP、ASLR，栈上直接执行 shellcode 可行；文件内容完全由攻击者控制且无长度上限校验，返回地址可精确覆盖。

## 触发条件

- 目标运行 Free WMA MP3 Converter 1.8（Windows XP SP3 为原文环境），攻击者可让用户打开或由程序自动处理一个恶意 `.wav` 文件（本地、需用户交互）。
- 程序未启用 DEP/ASLR，且 0x0045CD1A 处 `jmp esp` 在目标安装中地址固定（非 PIE 的 exe 基址 0x400000）。
- 文件大小足以让循环拷贝越过 4112 字节缓冲区并覆盖返回地址。

## 利用步骤

1. 生成畸形 wav：`"A"*4112` + 覆盖 EIP 的 `p32(0x0045CD1A)`（`jmp esp`）+ NOP sled + shellcode，保存为 `.wav`。
2. 用 windbg 附加 `FWMCon.exe` 并 `g` 运行；在程序中打开该 wav，崩溃后检查 `eip/ebp` 是否为 `0x41414141`，`kb` 栈回溯确认可控。
3. 从栈回溯第二帧返回地址（原文 `0x404172`）出发，在 IDA 里查看 `0x404170` 的 `call edx`，再用 OllyDbg 在 `0x404170` 下断点，单步跟进每层间接调用（`[edx+4]`/`[edx+3Ch]`/`[edx+44h]`/`[edx+68h]`），定位到 `sub_4B0FF4`。
4. 在 `sub_4B0FF4` 循环内用条件断点观察栈覆盖进度，例如 `bp 004b14e9 ".if(ebx==10c4){;}.else{g;}"`（POC 文件总长 4112+4+80+100=4296=0x10C8，EBX 为已读字节数），到结尾时 `dd esp` 可见整个栈被 0x41 填满，确认 4112 偏移。
5. 按目标栈布局微调 NOP 数量（原文 20 个可用）与 shellcode（原文 msfvenom 风格 win32 弹计算器 payload），重新生成 wav 并打开验证代码执行。

## PoC

```python
import struct

poc  = b"\x41" * 4112                              # 填充到 EBP
poc += struct.pack("<L", 0x0045CD1A)               # FFE4: jmp esp
poc += b"\x90" * 20                                # NOP sled（原文实测 10~30 可稳定触发）
poc += shellcode                                   # 原文为 win32 弹计算器 payload

with open("bof_WMA MP3 Converter.wav", "wb") as f:
    f.write(poc)
```

```text
崩溃现场（简化 POC，EIP 已被 0x41 覆盖）：
eax=00000000 ebx=41414141 ecx=000010c8 edx=000010c8 esi=41414141 edi=41414141
eip=41414141 esp=01e3fee8 ebp=41414141
```

## 变体与关联

- 同类 Windows 用户态 JMP ESP 利用：[[binary-pwn-stack-vulnserver-trun-eip-jmp-esp-bind-shell]]（网络服务 TRUN 命令溢出，mona 定位偏移 + essfunc.dll `jmp esp` + bind shell）；本卡是文件解析路径、偏移和跳板都在主程序内，且需用户打开文件。
- 文件解析类栈溢出通用手法：用 cyclic pattern 定位 EIP 偏移、`!mona jmp -r esp` 找跳板、坏字符表筛 shellcode；DEP 开启时改用 ROP/VirtualProtect（见 [[binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass]]），ASLR 开启时先泄露基址或部分覆盖（见 [[binary-pwn-stack-win32-aslr-partial-overwrite-jmp-eax]]）。
- 调试方法论：windbg 看崩溃与 `kb` 回溯 → IDA 看调用点 → OllyDbg 在间接调用/循环处下条件断点，跟踪栈覆盖进度；适用于所有无源码的 Windows 二进制漏洞定位。
- 边界：程序升级修复长度校验、系统启用 DEP/ASLR（跳板与栈执行失效）、shellcode 被后续栈操作破坏（需调 NOP 数量）时利用不成立。

## 检测与防御

- **修复**：解析 wav 时按缓冲区大小限制拷贝长度（`strncpy`/`memcpy_s` 或循环内比较剩余空间），升级到修复版本或更换维护中的转换软件。
- **加固**：为旧程序启用 DEP（`/NXCOMPAT` 或 EMET/Exploit Protection）、系统级 ASLR；不要用管理员权限运行媒体转换工具。
- **检测**：`FWMCon.exe` 处理 wav 时崩溃（EIP 为可控字节 0x41414141 类）；进程出现异常子进程（calc.exe 等）或栈上可执行内存；邮件/下载渠道出现超长 wav 文件（>4KB 异常头部数据）。
