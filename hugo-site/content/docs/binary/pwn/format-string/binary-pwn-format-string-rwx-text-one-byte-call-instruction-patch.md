---
id: binary-pwn-format-string-rwx-text-one-byte-call-instruction-patch
title: RWX .text + 格式化字符串单字节代码补丁：init mprotect 代码页后，把 `call bye` 的 rel32 低字节改成 `call win`
type: scenario
domain: binary
path: binary/pwn/format-string
technique: rwx-text-fmt-hhn-call-instruction-one-byte-patch
tags:
- pwn
- format-string
- rwx
- mprotect
- code-patch
- hhn
- backdoor
- stack
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1173
  verified_at: '2026-12-13T16:53:10+08:00'
  notes: 已对照原文全文及44图核对：init mprotect自身代码页RWX、负下标XOR布置调用地址参数槽、20字节fmt用%9$hhn把call bye的rel32低字节0xD6改为0xF7成为call win，与反汇编图和exp一致；未填affected_versions（CTF二进制非产品版本）
url: /docs/binary/pwn/format-string/binary-pwn-format-string-rwx-text-one-byte-call-instruction-patch/
draft: false
kb_aliases:
- 格式化字符串改写代码段
- mprotect text RWX
- call 指令补丁
- hhn 改指令
- 负下标 XOR 布置参数槽
- call bye 改 call win
- 代码段可写格式化字符串
---

## 一句话结论

当程序 `init` 用 `mprotect(init_proc, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC)` 把自身代码页改成 RWX，且漏洞点在"一次按栈位置的 XOR 写 + 一次 20 字节的 `printf(用户格式串)`"时，格式化字符串的 `%hhn` 不再只能打 GOT/栈：先用 XOR 原语把目标 `call` 指令的地址布置到栈上的可变参数槽，再让 `%hhn` 往该地址写一个字节，改掉 `call bye` 相对位移的最低字节（0xD6→0xF7），即可把调用目标从 `bye`（内部 `exit`，改返回地址无效）换成后门 `win`。

## 原理

- **代码段被主动改成可写**：`init` 调用 `sys_mprotect(init_proc, 0x1000, 7)`，覆盖 main/vuln 所在代码页（本例 `init_proc` 起 0x1000 字节），W^X 保护被打破，进程可以改写自己的指令字节。
- **为什么必须改指令而不是返回地址**：vuln 在 `printf(format)` 后直接 `call bye`，而 `bye` 是 `_noreturn`（内部 `exit(0)`），退出不经过函数返回，覆盖 vuln 的返回地址没有机会执行；执行点在 `call bye` 指令本身。
- **补丁目标只有一字节**：`call rel32` 的 opcode `E8` 不变，只改相对位移最低字节即可改变目标函数。原文 `call bye` 编码为 `E8 D6 FD FF FF`，`call win` 为 `E8 F7 FD FF FF`，仅第 2 字节 0xD6→0xF7（差 0x21）；由于两函数在同一二进制、相对位移高位相同，单字节写足够。
- **20 字节格式串的写原语**：`printf(format)` 的参数区就在栈上，格式串内容本身占据前面的参数槽；若某个参数槽（如第 9 个）保存着目标地址，则 `%<count>c%<k>$hhn` 会把"到目前为止输出的字符数"的低字节写到该地址。原文用 `%{0xf7-1}c%{0x3+0x6}$hhn` 之类构造，payload 补到 20 字节（`ljust(20,'a')`），在长度限制内完成单字节写。
- **目标地址怎么进参数槽**：vuln 提供一次"栈位置 + 字节下标(<8) + xor 值"的原语：`scanf("%d",&pos)` 选栈位置、`scanf("%d",&idx)`（`idx>=8` 拒绝）、`format[idx-8] ^= value` 做负下标字节异或。原文用这次 XOR 把 `call bye` 指令的地址写到栈上，使随后的格式化字符串位置参数正好引用它（具体槽位/偏移需按目标二进制用 gdb 校准）。
- **成立条件**：代码页可写 + 能把指令地址放入格式化参数槽 + 单字节即可在 `call target` 与 `call backdoor` 之间切换（同一页/同一相对位移高位）。

## 触发条件

- 程序启动时对自身代码页执行 `mprotect(..., PROT_RWX)`（`checksec` 看不出，需读 init 反编译或运行时 `/proc/self/maps`）。
- 存在可覆盖栈或格式化参数区的写原语，能把目标指令的运行时地址放进 `printf` 的某个位置参数槽。
- 存在格式化字符串漏洞，且输入长度足够放下 `%…c%…$hhn`（如 20 字节）。
- 目标 `call` 与后门函数/目标代码的 `call rel32` 高位相同，仅低字节不同；或可用 `%hn` 写两字节。
- 原 `call` 目标不可利用（如 `noreturn` + `exit`），返回地址路线被堵死。

## 利用步骤

1. 反编译 `init`，确认识别 `mprotect` 的起止范围；`gdb` 的 `vmmap`/`maintenance info sections` 确认代码页变成 rwx。
2. 定位 `vuln` 中 `call xxx` 的地址与相对位移；找到后门函数，计算两者 rel32 差异，确认只差低字节（本例 0xD6→0xF7）。
3. 研究负下标 XOR 原语：确定 `pos` 取值与 `format[idx-8]` 的对应栈槽，把目标 `call` 指令地址写到格式化字符串将引用的参数槽。
4. 计算 `%hhn` 需要的输出计数（目标字节值），构造 `%<count>c%<arg>$hhn`，用非零填充补足长度（避免 NUL 截断）。
5. 发送后触发 `printf`，代码页中的 `call` 被改写；继续执行到该 call 即进入后门（本例 `win` 读 flag.txt）。
6. 验证：gdb 在 `call` 处断点看目标字节；若计数不对，注意 `printf` 已输出字符数含格式串其它字符的偏移。

## PoC

原文核心载荷（地址/计数按目标二进制重算；未在本机复现）：

```python
from pwn import *

# 第一步：用 vuln 的 "栈位置 + 负下标 XOR" 原语把 call 指令地址写到栈上
p.recvuntil(b'use?')
p.sendline(str(0xb))          # 栈位置，原文取 0xb（需 gdb 校准）
p.recvuntil(b'Index?')
p.sendline(str(0))            # idx=0 -> format[-8] 槽
p.recvuntil(b'with?')
p.sendline(str(0x45))         # XOR 值，配合把 call 地址布置进参数槽

# 第二步：20 字节格式串，把 call 目标低字节改成 win
payload = f'%{0xf7-1}c%{0x3+0x6}$hhn'.encode()
payload = payload.ljust(20, b'a')
p.recvuntil(b'service')
p.sendline(payload)
p.interactive()
```

```text
# 补丁前后（原文反汇编）
0x4014BE  E8 D6 FD FF FF   call bye
0x4014BE  E8 F7 FD FF FF   call win   # 仅 rel32 低字节 0xD6 -> 0xF7
```

说明：原文用 gdb 在 0x401415 断点调试并验证补丁；20 字节限制使 payload 必须精简，`%9$hhn`（原文 `%3+6$`）写出计数值低字节。

## 变体与关联

- 关联：[[binary-pwn-proc-self-mem-text-syscall-number-patch-rop]]（同样改代码段但走 `/proc/self/mem` 一字节写，把 `sys_exit` 改成 `sys_read`）；本卡是格式化字符串 `%hhn` + 进程内 RWX 代码页。
- 关联：[[binary-pwn-format-string-full-protect-hhn-reenter-rop-staging]]（`%hhn` 改返回地址低字节重进函数）；本卡改的是代码段里的 `call` 指令。
- 关联：[[binary-pwn-format-string-got-hijack]]（`%hhn` 打 GOT，代码页不可写时的经典路线）。
- 变体：若目标 call 与后门差两字节用 `%hn`；若返回路径没被堵死，仍优先返回地址/GOT；若代码页只有写权限没有执行权限，改指令不可行，只能写数据段。
- 边界：`mprotect` 范围不覆盖目标指令、`%hhn` 参数槽无法布置目标地址、或 seccomp/SELinux 禁止 W^X 映射时链断。

## 检测与防御

- 防御：禁止 W^X，代码段映射保持 `r-x`（如启用 SELinux `deny_execmem`/PaX MPROTECT）；不要把用户输入交给 `printf` 当格式串；对格式串做长度与 `%n/$` 过滤只是补充。
- 检测：进程出现 `mprotect` 将自身 text 改为 rwx 的行为；格式化字符串输出异常长（`%<大数>c`）；运行期代码页字节与磁盘文件不一致（完整性校验/`/proc/self/maps` 审计）。
- CTF 分析：`checksec` 之外要看 init 是否 mprotect 自身；遇到 `noreturn`+`exit` 的收尾时，优先考虑改调用点/代码字节而非返回地址。
