---
id: binary-pwn-heap-windows-heap-entry-xor-decrypt-peb-teb-stack-rop
title: Windows 堆溢出：异或解密 _HEAP_ENTRY 头拿任意读写，经 PEB/TEB 泄露栈地址 ROP（含 PEB 函数指针/UEF 覆盖）
type: scenario
domain: binary
path: binary/pwn/heap
technique: windows-heap-entry-xor-decrypt-peb-teb-stack-rop
tags:
- pwn
- heap
- windows
- peb
- teb
- rop
- ctf
- wingame
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V970
  verified_at: '2026-11-20T15:33:25+08:00'
  notes: 已对照原文全文与 6 张图片核对：_HEAP_FREE_ENTRY 头字段（Size×8/PreviousSize/SmallTagIndex/Flags/UnusedBytes/SegmentIndex、FD/BK）与 Flags 位定义、SmallTagIndex cookie 算法、前 8 字节与 HEAP+0x50 密钥异或（图05 0xE50000 处 HEAP+0x50 实测 0C 5F BB 3E FE 56 00 00，与卡内一致；原文示例异或得 21000120 01020008、Size=0x21→0x108）、ntdll!PebLdr/peb_44(ntdll+0x11dc54，图06 反编译 peb_44=v3+68、RtlSetUnhandledExceptionFilter XREF 图03)、kernel32 NtCreateFile+0x819BC 反推 ntdll、TEB+0x30→PEB/PEB+0xc→PEB_LDR_DATA、TEB=PEB+0x3000、TEB 前三栈指针与 stack base-0x1000 扫描 base+0x239a、mov [rcx],rdx;ret+pop rcx/rdx、PEB+0x20/0x24 临界区函数指针、UEF 覆盖、x64 MOVAPS 对齐均与原文一致。原文为学习笔记且偏移基于 win10 18363 32 位，非受影响版本，不设 affected_versions。dedup 全 new（top1 0.828 非同链），dup-scan 无涉及；PoC 未本机执行，confidence medium 合理。
url: /docs/binary/pwn/heap/binary-pwn-heap-windows-heap-entry-xor-decrypt-peb-teb-stack-rop/
draft: false
kb_aliases:
- _HEAP_FREE_ENTRY
- SmallTagIndex
- HEAP+0x50 密钥
- wingame 堆溢出
- PEB/TEB 泄露栈地址
- UEF 覆盖
- PEB 函数指针劫持
---

## 一句话结论

32 位 Windows 堆溢出利用时，堆块头部（`_HEAP_FREE_ENTRY` 前 8 字节）以 HEAP 结构 +0x50 处的 8 字节为密钥异或加密，先按此解密才能正确改 Size/Flags 等字段；拿到任意读写后，经 ntdll 全局指针或 PEB/TEB 泄露 PEB、TEB 与栈地址，在栈上定位返回地址用 `mov [rcx],rdx; ret` + `pop rcx/rdx` 写入 ROP 链；属该文的补充变体还有覆盖 PEB 中 `RtlEnterCriticalSection`/`RtlLeaveCriticalSection` 函数指针（进程退出时调用）和覆盖 UEF（UnhandledExceptionFilter）指针为 shellcode。

## 原理

- **堆块头结构与加密**：32 位 `_HEAP_FREE_ENTRY` 头部 8 字节依次为 Size（实际大小 = Size×8）、PreviousSize（×8）、SmallTagIndex（堆溢出检查 cookie）、Flags（0x01 Busy、0x02 Extra present、0x04 Fill pattern、0x08 Virtual Alloc、0x10 Last entry）、UnusedBytes、SegmentIndex，随后是 FreeList 的 FD/BK。文章给出 SmallTagIndex 算法 `cookie = cookie ^ ((BYTE)&_HEAP_ENTRY/8)`。
- **解密方法**：头部前 8 字节与 `HEAP+0x50` 处 8 字节密钥逐位异或。示例（2020 wingame）：HEAP 位于 0xE50000，密钥 `0C 5F BB 3E FE 56 00 00`，异或后得到 `21 00 01 20 01 02 00 08`，即 Size=0x21→0x108。
- **任意读写**：堆溢出构造越界写/伪造 chunk 后，用 ntdll 中 `mov [rcx], rdx; ret` gadget 配合 `pop rcx; ret`、`pop rdx; ret` 实现任意地址写，也能在 ROP 中为函数传参（x64 前四参 rcx/rdx/r8/r9）。
- **泄露 PEB**：若有 ntdll 读能力，可从 ntdll!PebLdr 或 IDA 中的全局指针（示例 `peb_44`，本机 win10 18363 32 位 ntdll+0x11dc54，保存 `PEB+0x44`）直接读 PEB；无 ntdll 导入表时，可从 kernel32 的导入函数（如 NtCreateFile，示例 kernel32+0x819BC）反推 ntdll 装载地址。
- **PEB→TEB→栈**：fs 寄存器指向 TEB，TEB+0x30 指向 PEB，PEB+0x0c 指向 PEB_LDR_DATA；本地调试中 TEB = PEB+0x3000。TEB 前三个指针为栈相关指针（约 ebp 附近 SEH 记录、stack base、stack end）。从 stack base-0x1000 起向上按 4 字节扫描，匹配已知返回地址（base+0x239a）即可定位栈上返回地址槽，再任意写覆盖为 ROP 链。
- **变体（PEB 函数指针）**：PEB+0x20/0x24 存放 `RtlEnterCriticalSection`/`RtlLeaveCriticalSection` 指针，进程正常退出时 ExitProcess 为同步线程会调用它们，覆盖即可在退出时劫持。
- **变体（UEF）**：系统默认未处理异常过滤器指针位于 kernel32 的全局变量（`SetUnhandledExceptionFilter` 代码中 `MOV EAX,DWORD PTR DS:[...]` 可定位），堆溢出覆盖该指针为 shellcode 地址，异常时被调用。
- **x64 注意**：Windows x64 调用约定参数为 rcx/rdx/r8/r9；ROP 中出现 `MOVAPS [rsp+0x4f0],xmm0` 报错是 16 字节栈对齐问题，需在链中插入对齐 gadget。

## 触发条件

- 32/64 位 Windows 程序存在堆溢出（可覆盖相邻 chunk 头/数据）且可观察或利用堆布局；示例为 CTF 题 wingame。
- 能读取 HEAP 结构或已知 HEAP+0x50 密钥（同进程堆基址可泄露时），以便正确解密/伪造 chunk 头。
- 存在可用的任意读写原语或越界读写，且可泄露 ntdll/kernel32 基址；DEP/ASLR 需用 ROP/泄露绕过。
- 编辑器/版本差异：示例偏移基于 win10 18363 32 位 ntdll/kernel32，其他系统需重新定位。

## 利用步骤

1. 定位 HEAP 结构与密钥：在调试器读 `HEAP+0x50` 的 8 字节，异或解密目标 chunk 头，确认 Size/Flags 与相邻块布局（示例 0xE50000 处密钥 `0C5FBB3EFE5600`）。
2. 通过堆溢出构造 overlapping/伪造 chunk，获得对任意地址的读写（或直接越界写目标结构）。
3. 泄露模块基址：读 ntdll 全局 `peb_44`（ntdll+0x11dc54）或经 kernel32 导入的 NtCreateFile（kernel32+0x819BC）推算 ntdll。
4. 读 TEB（PEB+0x3000）前三个栈指针，从 stack base-0x1000 向上扫描匹配已知返回地址（如 base+0x239a），定位栈上返回地址。
5. 用 `pop rcx; ret`、`pop rdx; ret` + `mov [rcx], rdx; ret` 把 ROP 链写到返回地址处（或直接在可写栈上布置后覆盖 ret），链中调 VirtualProtect/写入 shellcode。
6. 备选：覆盖 PEB+0x20/+0x24 的临界区函数指针等待退出触发；或定位并覆盖 UEF 指针为 shellcode，触发未处理异常。

## PoC

```python
# 堆头解密（示例 wingame，HEAP=0xE50000）
key = u64(read(0xE50000 + 0x50, 8))          # 0C5FBB3EFE5600
hdr = u64(read(chunk, 8)) ^ key              # -> 0x0800020120010021
size = (hdr & 0xFFFF) * 8                    # 0x108

# 栈返回地址定位
ret_content = ntdll_base + 0x239a
for i in range(stackbase, stackbase - 0x1000, -4):
    if read32(i) == ret_content:
        ret_addr = i
        break

# 任意写 gadget：mov [rcx], rdx; ret（ntdll 中搜索）
# 配合 pop rcx; ret / pop rdx; ret 写 ROP 链
```

说明：偏移基于 win10 18363 32 位；原文为学习笔记，完整利用脚本未给出，PoC 未在本机执行。

## 变体与关联

- 关联：[[binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass]]（Windows DEP 绕过 ROP）；[[binary-pwn-stack-win32-seh-shortjump-egghunter-gmon]]（异常/SEH 路径利用）；Windows PEB/TEB 机制同名卡见 [[pentest-c2-peb-ldr-export-dynamic-api-resolution]]（shellcode 侧 PEB 遍历取 API）。
- 变体：PEB 函数指针覆盖（退出时触发）、UEF 指针覆盖（异常时触发）、SEH 链覆盖（另见 scope table 卡）。
- 边界：启用 CFG/CET、堆隔离与段堆校验（Segment Heap）、DEP/ASLR 未泄露、HEAP 密钥不可知时需另找信息泄露。

## 检测与防御

- 检测：审计堆溢出点与 chunk 头完整性；运行时监控异常分发/退出路径函数指针指向非模块地址；EDR 检测 `mov [rcx],rdx` 类 ROP 行为与栈扫描。
- 防御：启用 Segment Heap/CFG/CET、堆头 cookie 校验、DEP+ASLR+高熵；及时修复堆溢出；对关键进程启用控制流完整性；终端侧检测异常 UEF/PEB 修改。
