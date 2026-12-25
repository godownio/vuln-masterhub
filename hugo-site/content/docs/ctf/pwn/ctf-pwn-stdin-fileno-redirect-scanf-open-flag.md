---
id: ctf-pwn-stdin-fileno-redirect-scanf-open-flag
title: 双 free 改写 stdin->_fileno 指向 open('/flag') 的 fd 3，栈溢出 partial overwrite 跳 _open 代码块，scanf/printf 回显 flag
type: scenario
domain: ctf
path: ctf/pwn
technique: stdin-fileno-redirect-scanf-open-flag-leak
tags:
- pwn
- heap
- stack
- double-free
- tcache
- stdin
- fileno
- partial-overwrite
- file-read
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1240
  verified_at: '2026-12-14T09:57:02+08:00'
  notes: 已对照原文核对：deleteNote 释放后不清指针构成 double free、tcache 投毒把分配打到 libc _IO_2_1_stdin_+0x70 写 _fileno=3、encryptNode 栈溢出 partial overwrite 返回地址到 mov eax,0; call _open; mov cs:fd,eax 代码块（返回时 RDI=输入 '/flag'、RSI=doSomeThing 的 index 可控）、open 得 fd 3 后 __isoc99_scanf 经 stdin 从 fd 3 读入并由 printf welcome 回显、约 1/4096 爆破概率均与原文 exp 一致；未验证点：偏移与地址猜测值为题目特定环境，未本机复跑。
url: /docs/ctf/pwn/ctf-pwn-stdin-fileno-redirect-scanf-open-flag/
draft: false
kb_aliases:
- stdin fileno 改为 3
- fileno 重定向读 flag
- scanf 读已打开 flag
- partial overwrite _open
- double free 改 stdin
- FILE _fileno 利用
---

## 一句话结论

当程序存在 free 后不清指针的 double-free/UAF 与一处栈溢出，且后续还会用 `scanf("%s")`/`printf` 处理输入时，可先用堆任意写把 `stdin`（`_IO_2_1_stdin_`）的 `_fileno` 改为 3，再借栈溢出 partial overwrite 返回地址跳到调用 `_open` 的代码块（返回时 RDI 恰好指向输入缓冲区、RSI 为可控 index），`open("/flag")` 返回的 fd 正是 3，随后 `scanf` 从 flag 文件读取、`printf` 把内容回显出来。

## 原理

- **stdin 的读取路径**：`scanf` 最终经 `_IO_file_underflow` 按 `stdin` 这个 `FILE` 结构的 `_fileno` 字段（`_IO_FILE` 内偏移 0x70）发起 `read(fd, ...)`。改写 `_fileno` 为 3，后续所有 `scanf` 读取都改为从 fd 3 读，与原来的标准输入无关。
- **fd 3 的来源**：进程启动时 0/1/2 已占用，程序后续 `open("/flag", ...)` 成功时按最小可用原则拿到 fd 3，与 `_fileno=3` 恰好对应。
- **改写 _fileno 的投递**：题目 `deleteNote` 释放后不清指针，构成 double-free/UAF；用 tcache poisoning（或等价堆写原语）把一次分配定位到 libc 中 `_IO_2_1_stdin_ + 0x70`（`_fileno` 字段），写入 3 即完成。
- **跳到 _open 的条件**：`encryptNode` 的栈溢出可 partial overwrite 返回地址（PIE 下只覆盖低 1-2 字节，需按 1/16 左右概率猜基址）。返回时寄存器恰好满足 `open` 的参数：RDI 指向攻击者输入缓冲区（内容为 `/flag`），RSI 为 `doSomeThing(seed, index)` 的 `index` 参数（攻击者可控），跳到形如 `mov eax,0; call _open; mov cs:fd,eax; cmp eax,-1` 的代码块即执行 `open("/flag", index)`。
- **回显**：open 成功后 fd 3 对应 flag 文件；程序随后 `__isoc99_scanf("%90s", name)` 经被改写的 stdin 从 fd 3 读入 flag 内容，`printf("welcome!%s.\n", name)` 直接打印，无需 ROP 或 shell。
- **成功率**：堆地址/基址的 partial overwrite 猜测叠加（本题约 1/4096），可重复连接爆破。

## 触发条件

- 存在 free 后不清空指针的 double-free/UAF，且能借堆布局把一次写落到 libc 的 stdin FILE 结构（有 libc 地址泄露或低字节可猜）。
- 存在可 partial overwrite 返回地址的栈溢出，且溢出返回时 RDI/RSI 等寄存器可控或恰好指向所需数据。
- 程序在溢出点之后仍会调用 `scanf`/`printf` 等标准 I/O，且 flag 文件路径已知、可被 `open`。
- PIE/ASLR 可接受爆破（每次尝试独立连接）。

## 利用步骤

1. 布置堆块：连续分配 note 并释放，利用不清指针构造 double-free，在 tcache/fastbin 上投毒。
2. 把 poisoned 分配指向 `_IO_2_1_stdin_ + 0x70`（`_fileno`），写入 3。
3. 触发 `encryptNode` 栈溢出：payload 前部放 `"/flag"`，尾部用 2 字节 partial overwrite 把返回地址改成 `_open` 代码块的地址（按猜测的 PIE 基址）。
4. 返回时 RDI=输入串 `/flag`、RSI=index（open flags），执行 `open("/flag")` 得到 fd 3。
5. 程序继续 `scanf`/`printf`：scanf 从 fd 3 读 flag，printf 回显 `welcome!<flag>`。

## PoC

```python
# 关键步骤（依原文 exp 精简；偏移为题目特定值）
add(0x10, p64(0)+p64(0x21)); add(0x10, p64(0)+p64(0x21))
dele(1); dele(0); dele(0)          # double free
add(2, p16(heap))                  # tcache 投毒
# ... 重排后把分配打到 stdin->_fileno
add(2, p16(stdin_fileno))          # _IO_2_1_stdin_+0x70
dele(0); dele(0)
add(2, p16(heap+0x10)); add(1, "A"); add(1, "A"); add(1, "\x03")   # _fileno = 3

# 栈溢出：输入 "/flag" + partial overwrite 返回地址到 _open 代码块
enc(20, 0x6a, "/flag" + "\x00"*0x63 + p16(open_block_addr))
p.recvuntil("welcome!")
flag = p.recvuntil(".\n")          # scanf 从 fd 3 读出 flag
```

## 变体与关联

- 变体：同类赛题把 `_fileno` 改为 666 等任意 fd，用于把其他已打开文件/管道接到标准 I/O 上；也可配合 `stdout` 的 `_fileno` 把输出写到文件。
- 关联 [[binary-pwn-heap-stdin-buffer-bound-expand-bulk-write]]、[[binary-pwn-heap-nullbyte-stdin-buffer-expand-stdout-fsop]]：同属改写 stdin/stdout FILE 结构的利用，但目标分别是缓冲边界/FSOP，本卡是 `_fileno` 重定向 + 读文件。
- 关联 [[binary-pwn-stack-close-stdout-blind-ret2libc-fd-restore]]：同属 fd 语义利用（关闭/重定向 fd 后恢复 I/O），机制不同。

## 检测与防御

- 二进制侧：PIE + 全量 canary 降低 partial overwrite 与栈溢出可行性；释放后立即置空指针，tcache 场景开启 safe-linking；关键路径避免“先 open 再 scanf”复用标准 I/O。
- 利用识别特征：堆操作序列中的 double-free（同地址连续释放）、对 libc `_IO_2_1_stdin_` 区域的异常写、返回地址低字节被改到含 `_open` 调用的代码块、随后进程从非标准 fd 读取。
- 防守方审计：排查 free 后未置空的链表管理代码与长度校验缺失的栈拷贝；限制 flag 文件与输入通道同进程可复用的设计。
