---
id: code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace
title: Unicorn 仿真 Linux shellcode 并 hook int 0x80：按 eax/ebx/ecx/edx 还原系统调用序列与字符串参数，快速判定 shellcode 行为
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: unicorn-int80-hook-shellcode-syscall-trace
tags:
- unicorn
- emulation
- shellcode
- syscall
- tracing
- int80
- reverse
- linux
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1196
  verified_at: '2026-12-13T23:32:25+08:00'
  notes: 已对照原文全文与图片核对：hook 检测 0xcd80、按 eax/ebx/ecx/edx 还原 syscall、chmod /etc/shadow 0666 结论与运行输出及系统调用表截图一致
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace/
draft: false
kb_aliases:
- unicorn hook int 0x80
- shellcode 系统调用跟踪
- eax/ebx/ecx/edx 还原 syscall
- 仿真跳过 int 0x80
- chmod /etc/shadow 0666 识别
- syscall 表对照
---

## 一句话结论

对一段行为不明的 Linux x86-32 shellcode，用 Unicorn 映射内存并仿真执行，在 `UC_HOOK_CODE` 中检测 2 字节指令 `0xcd 0x80`（int 0x80），读出 eax（系统调用号）与 ebx/ecx/edx（参数），按 syscall 表解释并把 EIP 前移跳过该中断，即可在不实际执行系统调用的前提下还原完整行为——原文样例据此判定 shellcode 的行为是 `chmod("/etc/shadow", 0666)`。

## 原理

- **为什么用仿真而不是纯静态**：自解码/自修改 shellcode 在静态反汇编里看不到最终执行的指令；Unicorn 按真实语义执行解码循环，执行到 int 0x80 时内存已是解码后的状态，天然绕开这类混淆。
- **int 0x80 语义**：32 位 Linux 系统调用入口，eax=调用号，ebx/ecx/edx/esi/edi/ebp 依次为参数。仿真环境没有内核，直接执行中断会失败；在 hook 中读完寄存器后把 EIP 设为 `address+size` 跳过，等价于「吞掉」这次系统调用并继续执行后续代码。
- **参数还原**：寄存器里的指针要再 `mem_read` 读目标内存并按 `\x00` 截断得到字符串（如文件路径）；数值参数按语义解释（如权限位十进制 438 = 0o666）。
- **判定行为**：连续记录每次命中的调用号与参数直到退出类调用（exit/exit_group）或代码结束，序列即为 shellcode 行为；样例序列为 chmod 调用（调用号 15，ebx 指向 `/etc/shadow`，ecx=438）后接 exit（调用号 1）。
- **Python 细节**：python3 下 `mu.mem_read` 返回 bytearray，需先 `bytes()` 转换，`split` 用 `b"\x00"`。

## 触发条件

- 已知或可猜测 shellcode 架构：本例 x86-32；x86-64 需 hook `syscall` 指令（`0x0f 0x05`），寄存器换 rax/rdi/rsi/rdx/r10/r8/r9。
- shellcode 不依赖真实内核交互，或所需系统调用可单独模拟/放行。
- 仅对自有或授权样本分析。

## 利用步骤

1. `Uc(UC_ARCH_X86, UC_MODE_32)`；`mem_map` 代码基址与栈区，`mem_write` 写入 shellcode，设置 ESP 指向栈顶。
2. `hook_add(UC_HOOK_CODE, hook)`；hook 中用 `mem_read(address, size)` 取当前指令字节，判断是否等于 `b"\xcd\x80"`。
3. 命中时读 EAX/EBX/ECX/EDX 并打印；对指针参数用 `mem_read` 取字符串（`bytes()` 后按 `b"\x00"` 截断）。
4. 对照系统调用表（如 syscalls.kernelgrok.com）解释调用号与参数语义。
5. 设置 `EIP = address + size` 跳过中断，继续仿真直到代码结束或命中 exit。
6. 汇总调用序列；需要分析依赖返回值的分支时，可进一步在 hook 中模拟返回值/伪造内存数据后继续。

## PoC

```python
from unicorn import *
from unicorn.x86_const import *

mu = Uc(UC_ARCH_X86, UC_MODE_32)
mu.mem_map(0x400000, 0x100000)
mu.mem_map(0x0, 0x100000)
mu.mem_write(0x400000, shellcode)
mu.reg_write(UC_X86_REG_ESP, 0x100000 - 1)

def hook_code(mu, address, size, user_data):
    if bytes(mu.mem_read(address, size)) == b"\xcd\x80":
        eax = mu.reg_read(UC_X86_REG_EAX)
        ebx = mu.reg_read(UC_X86_REG_EBX)
        ecx = mu.reg_read(UC_X86_REG_ECX)
        edx = mu.reg_read(UC_X86_REG_EDX)
        print("{}: {} {} {}".format(eax, ebx, ecx, edx))
        if eax == 15:  # chmod
            name = bytes(mu.mem_read(ebx, 32)).split(b"\x00")[0]
            print("file_name is", name)
        mu.reg_write(UC_X86_REG_EIP, address + size)

mu.hook_add(UC_HOOK_CODE, hook_code)
mu.emu_start(0x400000, 0x400000 + len(shellcode))
```

```text
输出示例：
15: 4194392 438 0        # chmod，ebx=0x400058 指向字符串，ecx=438=0o666
file_name is b'/etc/shadow'
1: 4194392 438 0         # exit
结论：shellcode 将 /etc/shadow 权限改为 0666 后退出。
```

## 变体与关联

- **x86-64 变体**：hook `0x0f 0x05`（syscall），rax 为调用号，rdi/rsi/rdx/r10/r8/r9 为参数；Windows shellcode 则 hook API 调用/哈希解析，见 [[code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner]]。
- **深入分析**：在 hook 中模拟系统调用返回值（如 read 返回伪造数据、mmap 返回伪造地址）可继续走依赖内核返回的分支。
- **关联**：[[code-analysis-dynamic-tracing-ftrace-function-graph-syscall-error-locate]]（真实内核 syscall 层跟踪）、[[mobile-android-native-xor-string-unicorn-emulation-bn-patch]]（Unicorn 模拟执行还原字符串的同类用法）。

## 检测与防御

- 分析侧方法：防守方可在隔离环境用同样的仿真快速判定捕获 shellcode 的行为，避免真实执行带来的风险。
- 局限：只覆盖显式 int 0x80 路径；使用 sysenter/vsyscall 或运行时动态解析调用的样本需相应 hook；不模拟内核返回值时无法进入依赖返回值的分支。
