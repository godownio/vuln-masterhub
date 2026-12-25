---
id: binary-pwn-heap-read-stop-nul-short-fill-heap-residue-fake-chunk
title: read 遇 NUL/换行即停并写终止符：对同一堆缓冲区先长后短反复 fill，NUL 之后的旧字节保留为残留，可在堆上拼出含 NUL 的 fake chunk 头
type: scenario
domain: binary
path: binary/pwn/heap
technique: read-stop-nul-short-fill-heap-residue-fake-chunk
tags:
- pwn
- heap
- glibc
- heap-residue
- null-byte
- house-of-orange
- fake-chunk
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:19:19+08:00'
  notes: 已对照原文对应 pwn 题节核对：read_str 逐字节读、遇换行/NUL 停并补 NUL 终止、先长后短 fill 残留 0x61 等字节、new_fill 循环写法与原文 PoC 一致；后接 house of orange 链与原题一致。
url: /docs/binary/pwn/heap/binary-pwn-heap-read-stop-nul-short-fill-heap-residue-fake-chunk/
draft: false
kb_aliases:
- 读入遇 NUL 停止的堆残留
- 缩短 fill 保留堆字节
- new_fill 残留构造 fake chunk
- NUL 终止符后的残留字节
- 递增缩短写堆
---

## 一句话结论

当堆编辑函数逐字节 `read(0,&ch,1)` 且在 `ch==10 || ch==0` 时停止并补 NUL 终止时，一次 fill 只能写入"到第一个 NUL 为止"的内容；但缓冲区不清零——**先写长串、再用逐渐缩短的串重写**，NUL 终止符之后上一次长写留下的字节原样留在堆上。利用这个残留就能绕过 NUL 限制，把 `\x00...\x61` 这类带 NUL 的 fake chunk 头（size 0x61 等）布置进堆块，再接 house of orange / unsorted bin 链完成利用。

## 原理

- **读入函数**：原文 `read_str` 循环 `read(0, &buf, 1)`，`if (buf == 10 || !buf)` 即跳出循环（遇到换行或 NUL 字节停止），并在结束位置写 `\0` 终止；因此输入里一旦出现 `\0`，`\0` 及其后内容都写不进去，直接按原内容填会"提前截断"。
- **堆缓冲区不清零**：每次 fill 都重写同一块堆 chunk（原文的编辑功能写同一个 chunk），短输入只覆盖前段与终止位，终止位之后仍是上一次长输入的旧字节。
- **长→短残留构造**（原文示例，要得到小端 fake size 0x0000000000000061，最低字节 0x61 在高地址）：
  1. 先 fill 长串 `'a'*8 + '\x61'`，把 0x61 写到第 8 个字节；
  2. 再 fill 更短的 `'a'*7`：read 读到 7 个 'a' 后遇换行停止，在 buf[7] 写 NUL，而 buf[8] 的 0x61 原样残留 → 堆上得到 `aaaaaaa\x00\x61`（即 0x61 低字节前补一个 0x00）；
  3. 同理对地址/指针的每个字节重复：需要哪个字节落在某偏移，就让那一次 fill 比上一次短一格、最后一位放目标字节；遇到 `\0` 字节时直接停在该位，让旧字节留在后面。
- **new_fill 写法**：`for i in range(size): fill('a'*(len(payload)-i) + payload[-i])` —— 每次少写一个 'a'，把 payload 的最后一个字节"钉"在对应位置，循环 `len(payload)` 次后 payload 从某偏移起完整残留。
- **代价**：每次 fill 只多留 1 个尾字节，构造整段 payload 需要 O(长度) 次交互，fill 次数多、耗时长（原文作者自评脚本"没太考虑效率"）。

## 触发条件

- 写/编辑堆的函数逐字节读入，遇 `\n` 或 `\0` 即停止并写 NUL 终止符；
- 每次写都落到同一块固定堆缓冲区，且写入前不清零（malloc 而非 calloc）；
- 目标布局需要含 NUL 的内容（64 位 fake chunk size 如 0x61 的高位零字节、指针的高零字节等），正常输入无法写入；
- 允许足够多次交互（原文需要几十到上百次 fill）。

## 利用步骤

1. 逆向读入函数，确认停止条件（`\n`/`\0`）与终止符写入位置；确认编辑操作重用同一 chunk 且不清零。
2. 按目标链（原文接同类题的 unsorted bin leak + fake 0x61 chunk + `_IO_list_all`/vtable 的 house of orange）列出要在堆上摆放的字节串 payload。
3. 实现 `new_fill(payload, size)`：第 i 次发送 `'a'*(len(payload)-i) + payload[-i]`（按题目交互用行尾换行）。
4. 逐段构造各字段（先写 size、再 fd/bk、再 vtable 指针等）；每段写完可先用 show/print 功能回读核对残留是否到位。
5. 构造完触发 house of orange：触发 malloc 失败走 `_IO_flush_all_lockp`，经伪造的 `_IO_FILE` 与 vtable 调到目标函数（原文最终读到 libc）。
6. 若交互次数太多导致超时，可合并字段/减少需要残留的字节数，或优先用前一次 fill 已留下的大段内容。

## PoC

关键片段（原文）：

```python
def fill(con):
    menu(3)
    p.sendlineafter('Content:', con)

def new_fill(payload, size):
    for i in range(size):
        fill('a' * (len(payload) - i) + payload[-i])
```

单字段构造示意（残留出 `aaaaaaa\x00\x61`）：

```text
fill('a'*8 + '\x61')   # 先把 0x61 放到最远位
fill('a'*7)            # 短串覆盖：buf[7] 被写 NUL，buf[8] 的 0x61 残留
# 堆上: 61 61 61 61 61 61 61 00 61 ...  -> 小端 0x0000000000000061 的低两字节
```

## 变体与关联

- 关联（同族残留技巧）：[[ctf-pwn-filter-early-exit-no-null-heap-residual-semicolon-sh]]（过滤提前退出导致不写 NUL，串读出上一轮堆残留）、[[ctf-pwn-menu-nonul-printf-stack-overread-leak-memcpy-overflow-ret2libc]]（未终止导致 printf/栈越界读）。
- 关联（利用链）：[[binary-pwn-heap-glibc223-menu-uaf-unsorted-leak-fastbin-fd-poison-malloc-hook-onegadget]]、[[binary-pwn-heap-aes-key-known-then-largebin-io-list-all-house-of-apple2-orw]]、[[binary-pwn-heap-glibc225-double-largebin-stdout-leak-io-list-all-strjumps-orw]] 等 house of orange / `_IO_list_all` 利用卡。
- 变体：对 `gets`/`fgets` 之类的 `\n` 截断读入，同样可用"先长后短"让换行后的旧字节残留；对 `read(n)` 定长读入则不适用。
- 边界：栈上缓冲区一般会被后续输入覆盖不易控；需同一堆 chunk 反复写且不清零才成立。

## 检测与防御

- 每次写入前 `memset(buf, 0, size)` / 用 `calloc` 分配；读入用定长 `read(fd, buf, n)` 并手动补 NUL，不按 NUL 截断。
- 堆上的安全选项：glibc 高版本对 `_IO_list_all`/vtable 已加校验（`_IO_vtable_check`），但伪造 chunk 头的问题依旧存在。
- 代码审计：关注 "按字符读、遇 0 停、写回终止符、重复写同一 buffer" 的编辑函数。
