---
id: ctf-reverse-patchkit-remote-binary-involution-exitcode-byte-oracle
title: 远程随机二进制加解密同函数：交换 qword 内两 dword 由 crypto(swap(crypto(x)))==swap(x) 求逆运算，patchkit 在 main 处注入 write/exit 钩子，本地补丁机算逆加密 shellcode，exit(code) 逐字节泄 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: patchkit-dword-swap-crypto-inverse-exitcode-flag-byte-oracle
tags:
- pwn
- reverse
- patchkit
- ptrace-inject
- exit-code-oracle
- shellcode
- dword-swap
- remote-binary
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:34+08:00'
  notes: 已对照原文脚本核对 crypto 逆运算 S∘c∘S、patchkit hook 与 exit 状态码逐字节外带；原文未给受影响版本
url: /docs/ctf/reverse/ctf-reverse-patchkit-remote-binary-involution-exitcode-byte-oracle/
draft: false
kb_aliases:
- 加密即解密同函数
- patchkit 注入 hook
- shellcode 退出码外带
- 远程随机化二进制 patch
- dword 互换求 crypto 逆
- exit 状态码逐字节泄 flag
---

## 一句话结论

服务端每次连接下发一份随机化的加密程序，且服务端解密与程序的加密是同一函数 crypto（题面提示 "the encryption is the decryption"）：实测它按 qword 输入、以 dword 为单位，满足 `crypto(swap(crypto(x))) == swap(x)`，即 crypto 的逆 = 先把 qword 内两个 dword 交换（记作 `S`）→ 送 crypto → 输出再交换。各变体 main 地址不变，用 patchkit 的 `pt.inject` + `pt.hook(0x40059D, ...)` 在本地样本 main 处注入一个做原始 syscall `write(1, buf, 0x80); exit(0)` 的汇编函数，把它变成"输入→crypto 输出"的 oracle；对 shellcode 走 `S → 本地 patched oracle → S` 即得 `crypto⁻¹(shellcode)`。写 shellcode 打开 flag、读第 i+1 字节（偏移 i）并以 `exit(status=该字节)` 退出，服务端用 crypto 解出 shellcode 执行后回传退出状态，`recvuntil('is ')` 后取数字即得该字节，循环 i 拼出 flag。

## 原理

- **加解密同函数与逆运算**：题面提示 "the encryption is the decryption" 说明服务端解密与所给程序的加密是同一个 `crypto`。实测 `crypto` 以 qword 输入、dword 为单位：`crypto(a+b)` 得 `(c,d)`，`crypto(d+c) == b+a`；令 `S` 为交换 qword 内两个 dword，则 `crypto(S(crypto(x))) == S(x)`，推出 `crypto⁻¹ = S ∘ crypto ∘ S`。要生成服务端能解密的输入：对明文先 `S` 交换 dword（`sc[i+4:i+8]+sc[i:i+4]`）→ 送本地 patched 样本（算 `crypto`）→ 输出再 `S` 交换回来，即得 `crypto⁻¹(明文)`；服务端对它做 `crypto` 还原明文。
- **远程随机化 + 固定地址**：服务端每次给不同 binary（原文以 base64 文本行下发），但 main 地址在变体中不变（原文在 `0x40059D` 处 hook），所以对每份新样本打同样补丁即可。
- **patchkit 注入**：Python patchkit 的 `pt.inject(c=...)` 注入 C 代码（内联 asm 原始 `syscall` 的 write/exit），`pt.hook(hook_addr, seccomp)` 把指定地址跳到注入函数；原文注入的 `void seccomp(char *buf){ write(1, buf, 0x80,...); exit(0,...); }` 在 rdi 指向的结果缓冲区处写出 0x80 字节并退出（`0x40059D` 在 main 内的确切语义原文未展开，按行为记，confidence 记 medium）。
- **外带 oracle**：提交的 shellcode 被服务端解密后执行——`open('/home/ctf/flag')` → `read(fd, rsp-偏移, i+1)` → `exit(status=读到的最后一个字节)`（`push SYS_exit; pop rax; syscall`，rdi 为读取字节）。服务端把被运行进程的退出码显示出来（原文 `recvuntil('is ')` 后 `int(recvline())`），每次连接取 1 字节。
- **为什么成立**：服务端只接受"解密后能执行"的输入，而它的解密函数就是 `crypto`；攻击者从给定的加密程序反推逆运算 `S ∘ crypto ∘ S`，用本地 patched 副本即可算出合法输入。退出码是 wait status 的一部分，服务端把被运行进程的退出码当结果显示。
- **边界**：需 main 地址跨变体固定；服务端回传退出码（单字节 0-255）；shellcode 长度需补齐到 8 字节倍数。

## 触发条件

- 远程下发随机化 ELF 的题；
- 加解密是同一个函数 crypto（"encryption is the decryption"），且满足 `crypto(S(crypto(x))) == S(x)`；
- 服务端执行提交的 shellcode 并回显退出状态；
- 变体间 main 地址固定；本地有 patchkit 与原始 syscall 汇编能力。

## 利用步骤

1. 连接取回 base64 binary → 解码 → 用 `patch.py` 打补丁（注入 write/exit 原始 syscall 函数，`pt.hook(0x40059D, ...)`），得到本地 patched oracle。
2. 写 shellcode：open flag → read(fd, 栈上缓冲, i+1) → `exit(最后读到的字节)`；汇编后按 qword 交换两个 dword（`S`），送本地 oracle 执行并收 0x80 字节输出，再把输出按 qword 交换 dword（`S`），得 `crypto⁻¹(shellcode)`——服务端做 `crypto` 即可还原 shellcode 的密文。
3. 连服务端：`recvuntil('file:')` 读 base64 样本 → 本地解码、patch；`recvuntil('please:')` 后发送 `base64(密文 shellcode)`。
4. `recvuntil('is ')` 后读数字 = 第 i 字节；i 从 0 递增直到 flag 结束。

## PoC

```python
# patch.py：注入 write/exit syscall 钩子并 patch 本地样本
from pwn import *
def patch(pt):
    pt.inject(c=r'''
#define SYS_write "1"
#define SYS_exit  "60"
static int write(int o, unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    int r; __asm__ volatile("mov $1,%%rax; movl %1,%%edi; movq %2,%%rsi; movq %3,%%rdx; syscall"
        :"=a"(r) : "m"(o), "m"(a), "m"(b), "m"(c), "m"(d)); return r;
}
static int exit(int o, unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    __asm__ volatile("mov $60,%%rax; movl %1,%%edi; syscall"
        : : "m"(o), "m"(a), "m"(b), "m"(c), "m"(d));
    return 0;
}
void seccomp(char *buf){ write(1, buf, 0x80, 0, 0); exit(0, 2, 0, 0, 0); }
''')
    pt.hook(0x40059D, seccomp)

def dword_swap(b):
    out = b''
    for i in range(0, len(b), 8):
        out += b[i+4:i+8] + b[i:i+4]
    return out

# 本地： oh = process('./patched'); oh.send(dword_swap(payload)); ct = dword_swap(oh.recvn(0x80))
# 远程： p.sendline(b64encode(ct)); p.recvuntil('is '); byte = int(p.recvline())
```

## 变体与关联

- 同族 oracle 卡：[[ctf-reverse-exit-code-index-oracle-byte-brute]]（exit(i) 下标 oracle）、[[ctf-reverse-patch-binary-encrypt-oracle-prefix-compare-brute]]（patch 加密程序做前缀 oracle）、[[ctf-reverse-output-prefix-oracle-byte-brute]]、[[ctf-pwn-three-byte-shellcode-compare-oracle-bruteforce]]。
- 变体：不能 patch 时用 Unicorn 模拟加密函数；退出码只有 0-255 时按偏移循环取字节；其它满足 `crypto(S(crypto(x)))==S(x)` 的构造（如 S 换成 dword 内字节反转）；服务端不回显退出码则改侧信道/崩溃 oracle。

## 检测与防御

- 服务端防护：每次随机化代码布局（连 main 一起随机）并对退出状态脱敏，不直接回显 wait 退出码；限制每次连接只允许一次提交。
- 检测：识别对下载样本的 ptrace 注入/patch 行为（如 patchkit 特征、/proc/pid/mem 写入）。
