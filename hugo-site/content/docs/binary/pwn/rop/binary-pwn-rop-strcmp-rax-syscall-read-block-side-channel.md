---
id: binary-pwn-rop-strcmp-rax-syscall-read-block-side-channel
title: 纯 ROP 侧信道：strcmp 返回值直接当 syscall 号执行，rax=0 时触发 read 阻塞，按连接是否存活逐字符爆破内存中的 flag
type: scenario
domain: binary
path: binary/pwn/rop
technique: rop-strcmp-rax-syscall-read-block-side-channel
tags:
- pwn
- rop
- side-channel
- seccomp
- strcmp
- syscall
- read-blocking
- brute-force
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1120
  verified_at: '2026-12-13T05:40:02+08:00'
  notes: 已对照原文与5张图逐张核对；seccomp仅白名单open/read(图01)、IFUNC strcmp返回函数指针陷阱与j_strcmp/sub_AA3B0真实实现(图02/03)、ROPgadget syscall(图04)、逐字符爆破成功输出(图05)均一致；前缀比较逐字节可行性与BSS零初始化解释正确；比赛名与flag内容未入卡；未本地复跑
url: /docs/binary/pwn/rop/binary-pwn-rop-strcmp-rax-syscall-read-block-side-channel/
draft: false
kb_aliases:
- ROP 侧信道
- strcmp + syscall 侧信道
- rax 复用侧信道
- read 阻塞侧信道
- 无 write 沙箱 flag 爆破
- 白名单下逐字符猜测 flag
---

## 一句话结论

在只允许 `open`/`read`（没有 `write`/`mprotect`）的 seccomp 白名单沙箱里，ROP 链先调用 `strcmp(猜测串, 真实flag)`，再把 `rax`（strcmp 返回值）原样当作系统调用号执行 `syscall`：两串相等时 `rax=0` 即 `__NR_read`，`read(0, 可写地址, n)` 会阻塞等待输入、连接保持存活；不相等时 `rax≠0`，执行的是别的系统调用（在本题白名单下被 `SECCOMP_RET_KILL` 杀死或直接返回后退出），连接断开。攻击者把"连接是否阻塞"当作 1 bit 侧信道，按前缀逐字符爆破出完整 flag。

## 原理

- **strcmp 返回 0 的语义**：`strcmp` 对两串逐字节作差，相等返回 0，否则返回非零差值；返回值放在 `rax`。
- **syscall 用 rax 作调用号**：x86-64 下执行 `syscall` 时 `rax` 的值决定调用哪个系统调用，`rax=0` 即 `__NR_read`。
- **寄存器复用形成关联**：`strcmp` 的返回值寄存器与 `syscall` 的调用号寄存器是同一个 `rax`。如果 ROP 链不在两者之间改写 `rax`，那么"比较结果"直接决定下一次系统调用的编号——这是整个侧信道的核心。
- **阻塞即信号**：`read(0, buf, n)` 在无输入时会阻塞；题目沙箱白名单只有 `open`/`read`，其余系统调用被 `SECCOMP_RET_KILL` 终止。于是相等 → 进程阻塞（连接可继续交互），不相等 → 进程被杀/退出（连接关闭）。
- **前缀猜测为什么可行**：本题 `get_flag(strlen(guess))` 按猜测长度从文件读入 flag 缓冲区，flag 缓冲区在读取长度处为 0（BSS 零初始化），猜测串也由 read 写入 BSS 且其后为 0；因此猜测长度 L 的串与真实 flag 前 L 字节相同且第 L+1 字节都是 0 时，`strcmp` 返回 0。逐字节扩展前缀即可恢复整个 flag。
- **libc strcmp 的 IFUNC 陷阱**：`libc.sym['strcmp']` 解析到的往往是 IFUNC 解析器（按 CPU 特性返回最优实现函数指针），调用后 `rax` 是函数指针而不是比较结果，链会失效；应改用 `j_strcmp` 或 `__strcmp_avx2/sse2/...` 等真实实现（或用 IDA 确认解析器里选出的具体函数）。
- **判定方法**：pwntools 的 `recv(timeout=...)` 在超时时返回空字节而不抛异常，连接关闭时抛 `EOFError`；因此"recv 超时 → 进程仍阻塞 → 猜测正确；抛 EOF → 进程已退出 → 猜测错误"。检查前必须把已有输出读干净，否则缓冲区里的数据会让 recv 立即返回，把已死进程误判为存活。

## 触发条件

- 二进制存在可控制的栈溢出，能构造 ROP 链；有 libc 地址/flag 缓冲区地址/可写地址的泄漏（或可通过其它方式定位）。
- seccomp 白名单中 `read` 可用且能阻塞，其他编号的系统调用会被拒绝/杀死；或者目标环境中"非预期系统调用"与"read 阻塞"有可区分的可观测差异。
- 真实 flag 位于内存中，且程序存在把猜测串与真实串比较的函数（strcmp/strncmp/memcmp 等）可被 ROP 调用。
- 攻击者能以交互方式观察连接是否阻塞（远程服务或可超时检测的本地进程）。

## 利用步骤

1. 获取泄漏：libc 基址、flag 缓冲区地址、用户可控可写地址（题目常直接打印）。
2. 找 gadget：`pop rdi`、`pop rsi`、`pop rdx`、`syscall`（ROPgadget/IDA 搜 libc）。
3. 构造链：`strcmp(guess, flag)` → 设置 `rdi=0`、`rsi=可写地址`、`rdx=正数` → `syscall`。
4. 逐字符尝试：把候选前缀作为第一次输入写入 guess 缓冲区，再发送 ROP 链；读干净输出后用 `recv(timeout)` 判断进程是否仍阻塞。
5. 阻塞则把该字符并入前缀，继续尝试下一字符；直到遇到结束符（如 `}`）停止。
6. 注意 `strcmp` 必须调用真实实现而非 IFUNC 解析器；若沙箱中还有其他阻塞系统调用，需缩小字符集或增加区分条件以降低误判。

## PoC

```python
# 地址与 gadget 偏移按目标调整；strcmp_impl 为真实实现而非 IFUNC 解析器
payload  = b'a' * 0x28
payload += p64(pop_rdi) + p64(guess_addr) + p64(pop_rsi) + p64(flag_addr)
payload += p64(strcmp_impl)
payload += p64(pop_rdi) + p64(0) + p64(pop_rsi) + p64(writable) + p64(pop_rdx) + p64(1)
payload += p64(syscall_ret)

def prefix_correct(guess):
    # ... 起进程、发送 guess 与 payload、读干净输出 ...
    try:
        p.recv(1, timeout=1)   # 超时返回 b'' => 仍阻塞在 read(0,...) => 正确
        return True
    except EOFError:           # 进程退出 => strcmp 非 0 => 错误
        return False
```

## 变体与关联

- **无泄漏的同类场景**：先用 BROP 盲构造/泄露 libc，再叠加本侧信道，见 [[binary-pwn-rop-brop-blind-stop-gadget-plt-dump-libc]]。
- **无输出 shellcode 的同类侧信道**：shellcode 用 `cmp + je` 自循环制造超时 oracle，见 [[binary-pwn-sandbox-escape-shellcode-cmp-timeout-oracle]]；本卡是"ROP + strcmp 返回值充当 syscall 号 + read 阻塞"的寄存器复用版本，不依赖可执行 shellcode。
- **沙箱内 ROP 取 flag 的常规路线**：有 `write` 时用 ORW 直接读文件回显，见 [[binary-pwn-rop-magic-gadget-csu-bss-write-orw-no-libc-leak]]；无 `write` 时还可考虑退出码/时序等其它侧信道。
- **比较函数变体**：`strncmp`/`memcmp` 的返回值同样落在 `rax`，只要能漏到 syscall 号即可复用；若编译器/实现把结果截断为 32 位，需确认高位。
- **防御边界**：本手法依赖"read 阻塞"与"其他系统调用立即失败"的可观测差异；若沙箱对 read 也返回错误或设置超时，侧信道即失效。

## 检测与防御

- **题目/服务设计**：不要同时暴露 libc 地址、flag 缓冲地址与可控可写地址；在 `syscall` 前显式设置一个固定的合法调用号（如 `pop rax; 1`），不要让函数返回值流入 `rax` 作为调用号。
- **沙箱设计**：对 `read` 增加超时或只允许在初始化阶段读取；用 `SECCOMP_RET_ERRNO` 统一非白名单系统调用的返回值，消除"被杀 vs 阻塞"的差异；Supervisor 对长时间阻塞的连接主动断开。
- **检测**：同一来源大量短连接、每次发送递增前缀与相似 ROP 载荷、连接在极短时间内建立又断开——典型的逐字符爆破特征；对服务做连接频率限制与异常交互模式告警。
- **加固**：ASLR/栈保护/去掉溢出点；敏感比较不放在 ROP 可达路径上（例如比较前清零返回值寄存器或使用常量时间比较函数且不把结果留在通用寄存器）。
