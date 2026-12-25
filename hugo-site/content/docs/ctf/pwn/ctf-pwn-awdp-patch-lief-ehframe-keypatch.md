---
id: ctf-pwn-awdp-patch-lief-ehframe-keypatch
title: 无源码 ELF 二进制 patch 三种手法：LIEF 新增 segment、LIEF 覆写 .eh_frame（call hook / jmp hook）、IDA Keypatch Fill Range 写汇编——以给 double free 补丁 free 后 note[idx]=0 为例
type: scenario
domain: ctf
path: ctf/pwn
technique: elf-binary-patch-lief-segment-ehframe-keypatch
tags:
- ctf
- pwn
- awdp
- binary-patching
- lief
- eh-frame
- keypatch
- ida
- assembly
- hook
- double-free
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1291
  verified_at: '2026-12-15T05:45:56+08:00'
  notes: 已对照原文与全部40张图片核对：checksec（图01）、delete_note 未清零（图03）、fastbin/__malloc_hook 利用（图06-19）、源码修复 note[idx]=0（图20）、LIEF add segment sub_8032E0 与 25614B 文件（图21-24）、.eh_frame 覆写 call/jmp hook（图25-32）、Keypatch Fill Range 0x400D70 Size18→Encode 68 与 0x400A15 jmp 0x400D70（图33-40）均与卡片一致；三种无源码 ELF patch 手法及相对跳转回填公式正确；无 CTF 比赛名（AWD/AWDP 为赛制类型非赛事名）；无 sources 字段；domain=ctf 与 path 首段一致；dedup known related 为其他补丁载体/工具卡（原地压缩/格式串/栈溢出 patch），非同一条链；dup-scan 未涉及；非组件类无 affected_versions（已 clear）。
url: /docs/ctf/pwn/ctf-pwn-awdp-patch-lief-ehframe-keypatch/
draft: false
kb_aliases:
- LIEF add segment
- LIEF 覆写 eh_frame
- Keypatch Fill Range
- 二进制 patch 三种手法
- free 后置零补丁
- hook 函数 patch
- call hook 与 jmp hook
---

## 一句话结论

AWD/只有二进制没有源码的场景要修「free 后不清零 → double free → fastbin attack」，就得往 `delete_note` 里插一句 `note[idx] = 0`。文章给三种落地手法：(1) 把 hook 汇编编译成位置无关的 stub，用 LIEF `binary.add(hook.segments[0])` 给原 ELF 新增一个 segment 再 patch 原 call/jmp 跳过去（文件从 13520 B 涨到约 25614 B）；(2) 用 LIEF 把 hook 的 `.text` 覆写到原 binary 的 `.eh_frame` 段（大小不变 13520 B），配 call hook（整函数重写外跳）或 jmp hook（只改 if-else 局部逻辑再跳回）；(3) IDA Keypatch 插件 Fill Range 直接在 `.eh_frame` 填 Intel 汇编并回填长跳转，再 Edit → Patch program → Apply patches to input file。三种效果等价，按检查约束挑一种。

## 原理

- **要打的补丁语义**：`delete_note()` 中 `if (note[v0]) free(note[v0]);` 没有把 `note[v0]` 清零，同一指针可重复 free → fastbin dup → `__malloc_hook` 覆写。最小修复即 `free(note[v0]); note[v0] = 0;`。
- **无源码怎么插一条指令**：原函数里没空位塞新指令，必须有「一段可执行的新代码 + 一条跳转」：
  - **新增 segment（LIEF）**：把 hook 写成 C 内联 A&T 汇编函数（`void my_delete_note(){ asm("..."); }`），用 `gcc -nostdlib -nodefaultlibs -fPIC -Wl,-shared hook.c -o hook` 编成位置无关、不依赖 libc 的 stub；`binary = lief.parse("./vul"); hook = lief.parse("./hook"); seg = binary.add(hook.segments[0])` 把 hook 的 LOAD 段加到目标上，得到新虚拟地址（如 0x8032E0），再把原 `call delete_note` 改写为 `call 新地址`。文件体积明显增大。
  - **覆写 .eh_frame（LIEF）**：`.eh_frame` 通常位于可执行 LOAD 段（本例 0x400000-0x401000 r-xp，`.eh_frame` 起始 0x400D70），可直接当代码洞用。`bin_eh_frame.content = hook.get_section(".text").content` 把 hook 代码写进现有段，地址 = `bin_eh_frame.virtual_address + offset`，文件大小不变（13520 B）。
    - **call hook**：保留外层 `call delete_note` 调用点，把它改指向新代码；新代码是完整重写的 `delete_note`（含 `printf/read_int/free/puts` 调用与 `note[idx]=0`）。
    - **jmp hook**：更省事——在原函数 if-else 判断入口（0x400A15）改一条长 `jmp`（0xE9）到 `.eh_frame` 里的新逻辑，新逻辑执行 `free` 后置零再 `jmp` 回原函数尾部（locret_400A48）；只重写 if-else 片段，工作量最小。
  - **IDA Keypatch**：插件 Fill Range 对话框填入 Intel/AT&T 汇编、起止地址与长度，自动编码为机器码写入所选区间（0x400D70-0x400D81 的区间 Size 18，编码后占 68 字节）；不能把 `jmp/call` 写成符号名（必须用十六进制地址），`mov` 立即数/段寻址（`ds:note[rax*8]`）有语法约定；最后 `Edit → Patch program → Apply patches to input file` 落盘。
- **相对跳转/调用的回填**：hook 内 `call printf/read_int/free/puts` 与 `jmp/jz` 目标地址在编译 stub 时未知，先用固定长度的 nop 占位（`call` 5 字节 `E8 rel32`、长 `jmp` 5 字节 `E9 rel32`、near `jz` 6 字节 `0F 84 rel32`、short `jz/jmp` 2 字节 `74/EB rel8`），LiEF 脚本按 `p32((dst - src - 5) & 0xffffffff)` 等公式回填。
- **置零指令**：A&T 形态 `mov -0x4(%rbp),%eax; cdqe; mov $0x0,%ecx; mov %ecx,0x6020e0(,%rax,8)`（`ds:note[idx]`，`note` 基址 0x6020e0）；Keypatch 的 Intel 形态 `mov eax,[rbp-4]; cdqe; mov rcx,0; mov ds:note[rax*8],rcx`。原文反编译显示 `free(note[v1]); LODWORD(note[v1]) = 0;`（32 位清零；本例堆地址高 32 位为 0 时足以让 64 位指针变 NULL，稳妥写法用 qword）。
- **为什么能见效**：补丁只改 `delete_note` 的释放路径——之后 `note[idx]` 为 0，`if (note[v0])` 直接走 `puts("No such note")`，double free/fastbin dup 的前置塌掉；其余 add/show 功能不受影响。

## 触发条件

- AWD/AWDP 等只能提交二进制补丁、无源码不能重编译的场合；目标是 ELF64（本例非 PIE，0x400000 基址、.eh_frame 与 .text 同处可执行段）。
- 已定位漏洞函数与补丁点（free 后需置零），能确定全局数组基址（如 `note` = 0x6020e0）与局部变量偏移（`[rbp-4]`）。
- 有 LIEF + pwntools + gcc（`-nostdlib -nodefaultlibs -fPIC -Wl,-shared` 编 stub），或 IDA + Keypatch 插件。
- 检查规则限制文件大小变化时选 `.eh_frame` 覆写或 Keypatch；不限制时可新增 segment。

## 利用步骤

1. 定位 `delete_note`（反编译确认 `if(note[v0]) free(note[v0]);` 后无清零），定下补丁：free 返回后 `note[idx]=0`。
2. 写 hook 汇编：完整函数（call hook）或只写 if-else 片段（jmp hook）；`call`/`jmp`/`jz` 先用 nop 占位；注意 hook 内要自己维护栈平衡（`sub $0x10,%rsp` / `add $0x10,%rsp` 或 `push rbp; mov rsp,rbp; ... leave; ret`）。
3. 编译 stub：`gcc -nostdlib -nodefaultlibs -fPIC -Wl,-shared hook.c -o hook`。
4. **方案一 add segment**：LIEF 里 `segment_added = binary.add(hook.segments[0])` 得新段虚拟地址（如 0x8032E0 = sub_8032E0）；patch 原 `call delete_note`（0x400B9A）为 `call 新地址`；按 objdump 得到的 hook 内偏移逐个回填被占位的 `call printf/read_int/free/puts`、`jz`、`jmp`、以及 `call delete_note` 等；`binary.write("patch_add_segment")`。
5. **方案二 .eh_frame 覆写**：`bin_eh_frame.content = hook.get_section(".text").content`，新代码基址 = `bin_eh_frame.virtual_address`；hook 内各占位按 `eh_frame_va + (offset - hook_func_base)` 计算 src 回填（原文 hook_func_base=0x279）；call hook 改外层 call，jmp hook 在 0x400A15 写 `jmp eh_frame_va` 并在尾部跳回 `0x400A48`；`binary.write("patch_md_ehframe")` / `"patch_jmp_ehframe"`，大小保持 13520 B。
6. **方案三 Keypatch**：IDA 中选 `.eh_frame` 空闲段（0x400D70 起）→ Edit → Keypatch → Fill Range：Syntax=Intel，Start/End/Size=18，写入 `mov eax,[rbp-4]; cdqe; mov rax, ds:note[rax*8]; test rax,rax; jz 0x400A3E; mov eax,[rbp-4]; cdqe; mov rax, ds:note[rax*8]; mov rdi,rax; call 0x400710; mov eax,[rbp-4]; cdqe; mov rcx,0; mov ds:note[rax*8],rcx; jmp 0x400A48`，编码后 Size=68；再对 `.text` 0x400A15 的 5 字节 Fill Range 写 `jmp 0x400d70`（编码 E9 56 03 00 00）。
7. `Edit → Patch program → Apply patches to input file` 保存（keypatched 与 vul 同为 13520 B）。
8. 回归：用原 fast_bin.py exp 跑 patch 后二进制确认 double free/fastbin attack 失效，add/show/delete 菜单正常；IDA 反编译出现 `LODWORD(note[v1]) = 0;`。

## PoC

```python
import lief
from pwn import *

def patch_call(file, srcaddr, dstaddr):
    length = p32((dstaddr - srcaddr - 5) & 0xffffffff)
    file.patch_address(srcaddr, [ord(i) for i in "\xe8" + length])

def patch_jmp_long(file, srcaddr, dstaddr):
    length = p32((dstaddr - srcaddr - 5) & 0xffffffff)
    file.patch_address(srcaddr, [ord(i) for i in "\xe9" + length])

def patch_jz_long(file, srcaddr, dstaddr):
    length = p32((dstaddr - srcaddr - 6) & 0xffffffff)
    file.patch_address(srcaddr, [ord(i) for i in "\x0f\x84" + length])

def patch_jmp_short(file, op, srcaddr, dstaddr):   # op=0x74 jz / 0xeb jmp
    order = chr(op) + chr(dstaddr - srcaddr - 2)
    file.patch_address(srcaddr, [ord(i) for i in order])

# 方案一：新增 segment
binary = lief.parse("./vul"); hook = lief.parse("./hook")
seg = binary.add(hook.segments[0])
hook_fun = hook.get_symbol("my_delete_note")
patch_call(binary, 0x400B9A, seg.virtual_address + hook_fun.value)   # call delete_note -> hook
binary.write("patch_add_segment")

# 方案二：覆写 .eh_frame（不增大文件）
binary = lief.parse("./vul"); hook = lief.parse("./hook")
eh = binary.get_section(".eh_frame")
eh.content = hook.get_section(".text").content
patch_call(binary, 0x400B9A, eh.virtual_address)                     # call hook 形态
binary.write("patch_md_ehframe")
```

```text
# 方案三 Keypatch Fill Range（Intel）
.eh_frame:0000000000400D70  mov eax,[rbp-4]; cdqe; mov rax, ds:note[rax*8]; test rax,rax; jz 0x400A3E;
                          mov eax,[rbp-4]; cdqe; mov rax, ds:note[rax*8]; mov rdi,rax; call 0x400710;
                          mov eax,[rbp-4]; cdqe; mov rcx,0; mov ds:note[rax*8],rcx; jmp 0x400A48
.text:0000000000400A15      jmp 0x400D70        ; E9 56 03 00 00
```

## 变体与关联

- 关联：[[ctf-pwn-awdp-uaf-free-patch]]（原地压缩 xchg / 弹栈 / jmp 安全例程）、[[binary-pwn-awdp-uaf-patch-clear-pointer-slot]]（压缩函数腾空间注入清零汇编）、[[ctf-pwn-awdp-stack-overflow-length-compare-binary-patch]]（AwdPwnPatcher 脚本 + .eh_frame 注入 read stub）。
- 变体：call hook（重写整个函数，逻辑完整但代码多）↔ jmp hook（只改局部逻辑再跳回，工作量最小）；add segment（文件变大）↔ `.eh_frame` 覆写（大小不变）；LIEF 脚本化（可复现、易换目标）↔ Keypatch 手工（免算偏移，但 jmp/call 要写十六进制地址）。
- 边界：`.eh_frame` 必须位于可执行段（非 PIE 小 binary 常见；PIE/只读段要另找可执行洞）；hook 内 call 会破坏寄存器，返回后要重新从栈加载 `idx`；32 位 `mov` 清零只在指针高 32 位为 0 的非 PIE/小堆地址下成立，稳妥用 64 位写。
- 关联原理：补丁针对的 fastbin dup 链（double free → fastbin dup → `__malloc_hook` one_gadget）。

## 检测与防御

- 验证：patch 后跑原 exp（fast_bin.py）应无法触发 double free/fastbin dup；反编译确认 `note[idx]=0`；回归 add/show/delete 正常。
- 防守侧检测（AWD 平台/裁判）：对比文件大小与段表（新增 LOAD 段、`.eh_frame` 指令异常）、`.text → .eh_frame` 的跳转、函数内出现 `Keypatch filled range` 残留注释；代码段哈希变化。
- 源码层修复：`free(note[idx]); note[idx] = NULL;`；释放路径统一封装。
