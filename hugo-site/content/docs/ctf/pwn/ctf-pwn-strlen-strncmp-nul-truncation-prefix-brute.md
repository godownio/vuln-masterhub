---
id: ctf-pwn-strlen-strncmp-nul-truncation-prefix-brute
title: strlen(buf) 后 strncmp(s1,buf,n) 的 NUL 截断前缀 oracle：发送「已猜前缀 + \x00」使比较长度缩到前缀长度，逐字节爆出 secret
type: scenario
domain: ctf
path: ctf/pwn
technique: strlen-strncmp-nul-truncation-prefix-brute
tags:
- ctf
- pwn
- strncmp
- strlen
- null-byte
- prefix-oracle
- bruteforce
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:43:06+08:00'
  notes: 已对照原文与截图核对：read(0,&buf,0x18)、n=strlen(&buf)、if(!strncmp(s1,&buf,n)) break 与反编译一致，前缀+\x00 逐字节爆破思路与原文一致；PoC 为通用化改写（已注明替换成功提示）；无比赛名/题目名/URL/来源。
url: /docs/ctf/pwn/ctf-pwn-strlen-strncmp-nul-truncation-prefix-brute/
draft: false
kb_aliases:
- strlen 截断比较长度前缀爆破
- strncmp NUL 截断 oracle
- 逐字节爆破 flag 前缀
- strlen 后 strncmp 绕过
- 前缀 oracle 爆 secret
---

## 一句话结论

循环中 `read(0, &buf, 0x18); n = strlen(buf); if (!strncmp(s1, &buf, n)) break;` 的比较长度 `n` 取自用户输入的 `strlen`——在已猜前缀后紧跟 `\x00`，`strlen` 只数到前缀长度，`strncmp(s1, buf, n)` 就只比较前 n 个字节；相等即 `!0` 为真跳出循环（成功），于是逐字节（前缀+候选字符+`\x00`）试探，用成功/失败反馈把 `s1`（flag）一位位爆出来。

## 原理

- `strlen` 在第一个 `\x00` 处停止；`strncmp(s1, buf, n)` 最多比较 n 字节，遇 NUL 提前结束（两侧同时结束视为相等）。
- 正常意图是比较整个输入与完整 secret；但 n 由 `strlen(buf)` 决定，而 buf 是攻击者控制的原始字节流（`read` 不补 NUL）。在末尾放一个 `\x00`，n 就等于想验证的前缀长度。
- 设已爆出 secret 前缀 P（长度 k），发送 `P + c + \x00`：`strlen` = k+1；`strncmp(s1, buf, k+1)` 比较 `s1[0:k]` 与 P（相等）+ 第 k+1 字节 c——c 正确则返回 0 → `!0` 为真 → break（成功提示）；否则继续循环（失败提示）。逐字符重复即可恢复整个 flag。
- 比较长度 n 不会超过 secret 长度（逐字节增长），越界比较不构成障碍。

## 触发条件

- 程序把用户输入的 `strlen`（或其他可被 NUL 缩短的量）当作 `strncmp`/`memcmp` 的比较长度；
- 成功/失败有可区分反馈（提示语不同、是否 break/退出）；
- `read` 的原始缓冲可携带 `\x00`（不是 `fgets`/`scanf` 之类）。

## 利用步骤

1. 反编译确认 `n = strlen(buf); if (!strncmp(s1, buf, n))` 结构。
2. 以已知 flag 前缀（如 `flag{`）为起点，逐位尝试候选字符 c：发送 `prefix + c + b'\x00'`。
3. 按成功提示判断 c 是否正确，正确则更新 prefix 继续下一位。
4. 若成功后流程结束/改变，按题解每轮重新连接进入输入循环再试。

## PoC

```python
from pwn import *
import string
prefix = b"flag{"
while True:
    for c in string.printable:
        p = remote('host', port)          # 每轮重连进入输入循环
        p.send(prefix + c.encode() + b'\x00')
        if b'correct' in p.recvline():    # 换成题目实际成功提示
            prefix += c.encode()
            print(prefix)
            break
```

## 变体与关联

- 同类：`strcmp` + 首字节 NUL 的概率重试（随机口令）见 `ctf-pwn-strcmp-null-prefix-random-secret-retry`；`strlen` 截断导致溢出长度错的场景见 `ctf-pwn-command-queue-strlen-prefix-nul-slot-overflow-sh`。
- 其他前缀 oracle：`memcmp` 返回值/逐字节时序侧信道、`strncmp` 返回差异、正则回溯差异等。
- 防御：比较长度用 secret 的固定长度（`sizeof(secret)`），不要依赖输入长度；用恒定时间比较。

## 检测与防御

- 检测：审计中 `strlen(input)` 直接当比较长度；服务端频繁收到带 `\x00` 的短前缀输入（爆破特征）。
- 防御：固定比较长度；对输入长度先做检查；恒定时间比较。
