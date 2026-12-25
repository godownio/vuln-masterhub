---
id: binary-pwn-sandbox-escape-seccomp-arg-limit-sendfile-byte-loop-visible-shellcode
title: seccomp 只放行 open、其余系统调用参数值被限为 0/1：sendfile 单字节循环读 flag，寄存器清零与字符/长度双限制下现构 shellcode
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: seccomp-arg-value-limit-open-sendfile-single-byte-loop-visible-shellcode
tags:
- pwn
- sandbox-escape
- seccomp
- shellcode
- visible-char
- alphanumeric
- sendfile
- open
- register-clear
- ctf
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:28:55+08:00'
  notes: 已对照原文seccomp dump核对：open直接放行、args[0]/[2]/[3]限0/1、read被kill；寄存器清零与exp字节调整一致；可见字符解码器语义原文未展开
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-seccomp-arg-limit-sendfile-byte-loop-visible-shellcode/
draft: false
kb_aliases:
- alphacode
- seccomp 参数值限制 0/1
- sendfile 单字节循环
- open 放行 sendfile 读取
- 寄存器清零 shellcode
- 可见字符手搓 shellcode
- AE64 长度不够替代
- 循环 sendfile 读 flag
---

## 一句话结论

题目的 seccomp 过滤器把 `open` 直接放行（不检查参数），而对其它未被 kill 的系统调用强制 `args[0]`、`args[2]`、`args[3]` 都为 0 或 1——于是 `sendfile(out_fd, in_fd, offset, count)` 的 offset 只能为 NULL、count 只能为 1，必须先用 `open` 打开 flag，再循环 `sendfile(1, fd, 0, 1)` 一字节一字节把内容搬到 stdout；同时程序在执行前清零除 rsp 外的通用寄存器、输入只允许可见字符且长度不足以容纳 AE64 编码，因此只能手搓可见字符 shellcode 现场构造路径、syscall 号与全部参数。

## 原理

- **过滤器结构**（据原文 seccomp dump 反汇编）：校验架构，`syscall nr >= 0x40000000` 直接 KILL；`execve/execveat/ptrace/fork/vfork/clone/unlink/chmod/read` 命中即 KILL；`open` 命中后直接跳到 `return ALLOW`（跳过后续参数检查）；其余落到参数检查段：`args[0] > 1` 或 `< 0` 即 KILL，`args[2]`、`args[3]` 同样必须为 0 或 1，最后才 ALLOW。
- **对 sendfile 的影响**：`sendfile(out_fd=rdi, in_fd=rsi, offset=rdx, count=r10)` 中 out_fd(rdi)=args[0] 只能 0/1（正好用 1 即 stdout），offset(rdx)=args[2] 只能 0/1（只能用 NULL），count(r10)=args[3] 只能 0/1 → 单次最多搬 1 字节。所以 shellcode 必须循环调用 `sendfile(1, fd, 0, 1)`，直到返回 ≤0 表示读完；flag 文件小时逐字节循环仍可行。
- **为什么用 open 而不是 openat**：`read` 被 kill，常规 open/read/write 的 ORW 不可用；`open` 被无条件放行（任何参数），恰好用来打开 flag 得到 fd（通常 ≥3，不受 0/1 限制）。write 的 count 同样被限 0/1，即使能读到数据也只能逐字节写，逐字节 sendfile 一步到位。
- **寄存器全清零**：进入 shellcode 前有 `xor eax,eax; xor ebx,ebx; ... xor r13,r13`（原文片段到 r13，释义为除 rsp 外全部清零），不能像"残留寄存器"题那样复用上一个调用留下的 rdi/rax；路径字符串、syscall 号、参数都要现场用 `push`/`mov` 构造，且只能依赖 rsp 定位栈上数据。这也进一步压缩了可用指令长度。
- **可见字符 + 长度上限**：输入还要逐字节落在可见字符范围；AE64 等编码器膨胀后放不下（原文："限制 shellcode 长度没办法用这个"），只能手工构造：按允许字符集逐字节调整，不合法字节与 `0x6e`（'n'）异或后落入集合（exp 中对 head 的 `\x01` 与 exp 尾部两字节做了此类替换/偏移修正），配合官方 WP 的可见字符解码头在运行期还原。原文只给出 exp 的字节替换逻辑，未展开解码器语义。
- **为什么成立**：BPF 只比较参数"数值"，不理解语义——把 sendfile 的 count 限成 1 并不能阻止"调用很多次"；`open` 的参数无检查正好是缺口；可见字符检查只看静态字节，运行期由解码/自修改还原任意指令；寄存器清零只影响"免费借用"，不影响从零构造。

## 触发条件

- 程序把输入读入可执行内存并跳转执行，跳转前清零除 rsp 外的通用寄存器。
- seccomp 黑名单禁掉 `read`（及 execve/fork/clone 等），放行 `open` 且不限参数，同时对其他系统调用做"参数值 0/1"级别的粒度限制。
- flag 文件较小，1 字节/次的 `sendfile` 循环能在时限内读完（循环到返回 0/负）。
- 输入有字符集（可见字符）与长度上限双重约束，且长度不足以容纳 AE64/ALPHA3 编码后的载荷。
- 可执行内存可写（RWX 或等价），且程序确实跳转到输入缓冲区。

## 利用步骤

1. `seccomp-tools dump ./pwn` 还原过滤器：确认 `open` 是否直接 ALLOW、哪些系统调用落入参数检查段、检查的是 args[0]/args[2]/args[3] 及阈值。
2. 选定 ORW 替代：`open("flag", 0)` 打开；循环 `sendfile(1, fd, NULL, 1)`（rdx=NULL、r10=1），直到返回 ≤0 停止；用 1 号 fd 输出。
3. 由于寄存器已被清零，用 `push` 压入 "flag" 路径并用 `mov rsi, rsp` 取指针、`mov rax, imm` 设 syscall 号、`mov rdi/r10` 设参数；不要依赖任何残留寄存器。
4. 手搓可见字符载荷：对照允许字符集，把不合法字节按 exp 的方式与 0x6e 异或调整（含头部 `\x01` 与尾部偏移修正），套用官方 WP 的可见字符解码/自修改头，使运行期还原出第 2-3 步的指令。
5. 本地脚本断言每个字节都在白名单集合内且总长不超限，再用 gdb 单步确认解码头还原出的指令流正确。
6. 发送 payload，从 stdout 接收逐字节 sendfile 输出的 flag。

## PoC

```python
from pwn import *
# 官方 WP 的可见字符 shellcode 骨架（head 为解码/入口，exp 含 "shflag" 路径与 sendfile 循环），
# 题解按字符集逐字节调整：非字母数字字节与 0x6e('n') 异或后投递，尾部两字节做 -0x75 修正
charset = b'0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
head = open('./head.bin', 'rb').read()
head_new = head.replace(b'\x01', (1 ^ ord('n')).to_bytes(1, 'little'))
exp = open('./exp.bin', 'rb').read()
exp_new = b''
for i in exp[:-2]:
    exp_new += ((i ^ ord('n')) if i not in charset else i).to_bytes(1, 'little')
exp_new = exp_new[:9] + (exp_new[9] ^ ord('n')).to_bytes(1, 'little') + exp_new[10:] \
        + (exp[-2] - 0x75).to_bytes(1, 'little') + (exp[-1] - 0x75).to_bytes(1, 'little')

p = process('./pwn')
p.send(head_new + exp_new)     # 载荷为可见字符；运行期 open("flag") + 循环 sendfile(1,fd,0,1)
p.interactive()
```

```text
要点：
1) open 直接放行、参数不限 -> 用它拿 flag fd；
2) sendfile 的 offset(rdx) 与 count(r10) 被限 0/1 -> 只能 NULL + 每次 1 字节，循环到 EOF；
3) 寄存器已清零 -> 路径/syscall 号/参数全部现场构造；
4) 可见字符 + 长度上限 -> 手工调整字节（本例异或 0x6e），不能直接上 AE64。
```

## 变体与关联

- [[ctf-pwn-visible-char-ae64-rdx-base-openat-sendfile-orw]]：同为"可见字符 + openat/sendfile 读 flag"，但那条用 AE64 编码、基址寄存器由 `call rdx` 决定，seccomp 是禁 open/read/write；本条长度不够用 AE64，且过滤器是"open 放行 + 其他调用参数限 0/1"。
- [[binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw]]、[[binary-pwn-sandbox-escape-visible-shellcode-manual-construction-tricks]]：可见字符/字母数字 shellcode 的编码器与手工构造技巧。
- [[binary-pwn-sandbox-escape-orw-missing-read-sendfile-preadv-mmap]]：read 缺失时用 sendfile 等替代的调用矩阵；本条额外叠加"参数值限制"与"寄存器清零"。
- [[ctf-pwn-minishell-cleared-registers-rdi-residual-execve]]：寄存器清零/残留的对照组（那条利用 rdi 残留，本条只能从零构造）。
- 变体：若过滤器允许 `openat` 且 dirfd 可写，可用 `openat(AT_FDCWD,...)`；若 sendfile 被彻底封死而 write 参数不限，可用 `readv/writev` 或 `mmap` 组合；若长度更紧，可先读入二级 payload 再执行。
- 边界：过滤器用白名单（默认 KILL，仅放行参数受限的调用）或对 sendfile 直接 KILL、检查输入语义而非字节集、关闭可执行输入页时，该手法失效。

## 检测与防御

- seccomp 一侧：不要用"黑名单 + 部分参数检查"——默认 `KILL` 的白名单更稳；对文件读取类调用（sendfile/splice/openat）直接禁用或限制 fd 集合，仅限制 count 无法阻止循环搬运。
- 输入校验一侧：不要只做字节集/长度检查，应拒绝 0x00 之外的非常规载荷或直接反汇编/模拟校验执行流；W^X，禁止可执行输入页。
- 运行期：监控单进程短时间大量 `sendfile`/`open` 调用、寄存器清零后直接 syscall 的异常 shellcode 行为（EDR/BPF 审计）。
- 加固：PIE/ASLR 增加跳转地址不确定性；跳转前保留必要的随机 canary 或栈保护；限制 read 长度并强制 NUL 结尾。
