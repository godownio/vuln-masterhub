---
id: binary-pwn-stack-return-check-global-syscall-args-execve
title: 返回地址校验失败分支 + 全局 syscall 参数表：溢出同时改写 0x4040a0 参数表，让程序自带 stub 执行 execve("/bin/sh",0,0)
type: scenario
domain: binary
path: binary/pwn/stack
technique: return-address-check-fail-global-register-table-execve
tags:
- pwn
- stack
- ret2syscall
- execve
- syscall
- global-variable
- return-address
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1024
  verified_at: '2026-12-10T04:10:25+08:00'
  notes: 已对照原文 stack 节核对：原文明确返回地址校验不一致跳到 0x4011b6、该处经 0x4040a0 对寄存器赋值、溢出可覆盖 0x4040a0、直接 execve(/bin/sh,0,0)；exp 中 name 偏移 0xa0-0x60 后依次 p64(59)/p64(0x404108)/p64(0)/p64(0) 第二次 0x50 字节触发校验失败，卡内 PoC 与之一致。寄存器装载顺序与参数表槽位为按 exp 与缺失的反汇编图推定，卡内已标 medium，合理。原文未给附件镜像，无版本字段。dedup 除自匹配外均为 related/new（SROP、ret2syscall、minishell 等不同链）；未本机复跑。
url: /docs/binary/pwn/stack/binary-pwn-stack-return-check-global-syscall-args-execve/
draft: false
kb_aliases:
- 全局 syscall 参数表
- 0x4040a0 寄存器装载
- 返回地址校验绕过
- ret2syscall 变体
- 参数表式 syscall stub
---

## 一句话结论

程序在溢出函数返回前会校验返回地址，不一致就跳到固定分支 0x4011b6；该分支从全局内存 0x4040a0 起的连续槽位依次装载 rax/rdi/rsi/rdx 并执行 syscall。由于可写 name 全局缓冲区与这张参数表相邻、栈溢出又能改掉校验用的返回地址，攻击者先填好「59, "/bin/sh" 地址, 0, 0」，再触发校验失败，程序就会自己执行 execve("/bin/sh", 0, 0) 拿 shell，完全不需要 ROP gadget。

## 原理

- **程序原语**：启动时读 name，写入 BSS 全局缓冲区（本例 0x404060 起，到 0x4040a0 的参数表相距 0x40）；随后 gets 无长度限制栈溢出（溢出到返回地址偏移 0x50）。
- **返回地址校验**：函数返回前把栈上的返回地址与预期值比较，不同则跳到固定失败/恢复分支 0x4011b6。
- **失败分支是一个「参数表→寄存器」的 syscall stub**：0x4011b6 处依次从 0x4040a0、0x4040a8、0x4040b0、0x4040b8 装载 rax、rdi、rsi、rdx，然后执行 syscall。填入 59（x86-64 execve 系统调用号）、"/bin/sh" 字符串地址（本例 0x404108）、0、0，这个 stub 就等价于 execve("/bin/sh", NULL, NULL)。
- **为什么可控**：name 缓冲区与参数表同在 BSS 且相邻，第一次输入在 0x40 字节填充后正好覆盖参数表；第二次 gets 溢出只需改坏返回地址触发失败分支。两个输入配合即可完成利用。
- **与常规 ret2syscall 的区别**：不需要 `pop rax/rdi/rsi/rdx` 或 `syscall` gadget，也不需要能执行 ret 的 ROP 链；程序自带的校验失败路径就是「全局参数表→寄存器」的调用器，攻击面从栈迁移到了全局数据区。

## 触发条件

- 程序存在返回地址完整性校验，且校验失败分支会执行「从全局内存装载寄存器 + syscall」的代码（本例 0x4011b6）。
- 栈溢出可达校验用的返回地址；同时存在可写全局缓冲区（name），在内存布局上能覆盖该参数表（本例偏移 0x40）。
- 无 PIE 或相关地址已知；参数表可以放入 execve 的 4 个参数，且 "/bin/sh" 字符串地址已知（本例 0x404108）。
- 目标内核允许 execve(filename, NULL, NULL)。

## 利用步骤

1. 逆向确认返回地址校验与失败分支 0x4011b6，标定寄存器装载顺序（rax→0x4040a0、rdi→0x4040a8、rsi→0x4040b0、rdx→0x4040b8）。
2. 计算 name 缓冲区到参数表的距离（本例 0x40），第一次输入写入 `'a'*0x40 + p64(59) + p64(binsh) + p64(0) + p64(0)`。
3. 第二次输入向 gets 缓冲区写 0x50 字节填充，改变返回地址使校验失败。
4. 程序跳到 0x4011b6，按参数表执行 execve("/bin/sh",0,0)，拿 shell。

## PoC

```python
# amd64；地址来自原文题目，未在本机复跑
binsh = 0x404108
pl = b'a' * (0xa0 - 0x60) + p64(59) + p64(binsh) + p64(0) + p64(0)
sa("welcome! could you tell me your name?\n", pl)   # 覆盖 0x4040a0 起的参数表
pl1 = b'a' * 0x50
sa("what dou you want to say?\n", pl1)              # 改返回地址，触发校验失败分支
io.interactive()
```

说明：参数表与缓冲区的相对距离、寄存器装载顺序和 "/bin/sh" 地址均需按目标二进制重新确认。

## 变体与关联

- 常规 ret2syscall（pop rax/rdi/rsi/rdx + syscall gadget）见 [[binary-pwn-stack-ret2syscall-64bit-bss-binsh-execve]] 与 [[binary-pwn-stack-ret2syscall-32bit]]；本卡把参数装载交给程序自带的全局参数表 stub。
- 若校验失败分支只做 exit/abort，则应保留正确返回地址，改用其它原语；若校验可部分覆盖绕过，见部分覆写类卡片如 [[binary-pwn-stack-pie-partial-overwrite-low2-bytes-1-in-16-brute]]。
- 边界：参数表不在可写缓冲区可达范围、失败分支寄存器顺序不同、或 seccomp 禁止 execve 时，本链失效。

## 检测与防御

- **代码侧**：不要用全局变量充当 syscall 参数表；返回地址校验失败应直接终止，不要进入可执行代码；gets 换 fgets 并限制长度。
- **加固**：PIE、Canary、NX、Full RELRO、CET/shadow stack；seccomp 限制 execve。
- **检测**：全局数据区出现 59 + 指针参数组合、进程异常执行 execve("/bin/sh")、返回地址与保存值不一致导致跳入固定分支。
