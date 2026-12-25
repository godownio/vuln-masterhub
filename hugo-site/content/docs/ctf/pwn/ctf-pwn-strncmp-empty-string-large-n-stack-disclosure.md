---
id: ctf-pwn-strncmp-empty-string-large-n-stack-disclosure
title: strncmp 两个空串比较恒等 + 用户指定超大 n：猜「前 n 字节相等」校验通过后打印 n 字节栈缓冲，泄未初始化栈上的 libc/PIE/栈地址
type: scenario
domain: ctf
path: ctf/pwn
technique: strncmp-empty-string-large-n-stack-leak
tags:
- ctf
- pwn
- strncmp
- stack
- leak
- uninitialized-memory
- libc
- aslr
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:48:00+08:00'
  notes: 已对照原文核对（proofread 菜单 6、strncmp 空串+用户 n=400 打印栈、pbase/libc 解析偏移）；未实测
url: /docs/ctf/pwn/ctf-pwn-strncmp-empty-string-large-n-stack-disclosure/
draft: false
kb_aliases:
- strncmp 空串相等
- strncmp 任意 n 泄漏
- 未初始化栈泄漏
- 猜前 n 字节相等
- strncmp 恒等
- 大 n 打印栈内容
---

## 一句话结论

「校对」功能先让用户猜 content 与 raw_content 前多少个字节相等（n 由用户给），再用 `strncmp(content, raw_content, n)` 判断，相等就打印刚读入的 content 的前 n 个字节——当两边内容都是空串（首字节 `\x00`）时 `strncmp` 对任意 n 都返回 0，程序于是把栈缓冲区里超出实际输入的 n 字节（未初始化栈数据）打印出来，泄漏保存的 PIE/libc 地址与栈指针。

## 原理

- **strncmp 的 NUL 语义**：`strncmp(s1, s2, n)` 逐字节比较，遇到 NUL（`\0`）即停止并返回 0（相等）。若 `content` 与 `raw_content` 都是空串（或都以 NUL 开头且前缀相同），无论 n 多大都返回 0。
- **n 由用户指定且未与实际读入长度绑定**：程序用用户猜的「前 n 字节相等」作为 strncmp 的长度参数和后续打印长度；用户猜 `400` 这类大数时，栈上 `content` 缓冲只有实际读入的少量字节（原文发送 `'\x00'*0x108` 个 NUL 填满一部分），打印 n 字节就越过了缓冲边界，带出栈上未初始化的残留数据（返回地址、保存指针、libc 地址等）。
- **利用收益**：原文从泄漏数据里解析 `data[:8]` 得到 PIE 基址（减去固定偏移 0x138F）、`data[-8:]` 得到 libc 地址——后续 ROP 需要绕过 PIE/ASLR 的两个地址一次拿齐。
- **前提**：存在一个空的 content 对象（如刚创建未写入的 paper/book）或能把 content 写成 `\x00` 开头；且校验的「相等」分支会把输入内容按 n 打印/回显。

## 触发条件

- 程序有用户可控 n 的 `strncmp`/`strcmp` 比较，并在「相等」分支按 n 拷贝/打印/回显输入缓冲。
- 能构造比较双方均为空串（NUL 开头）或同 NUL 前缀。
- 目标栈上有值得泄漏的指针（PIE 返回地址、libc 地址、栈指针）。
- n 未经上限校验，或上限大于缓冲实际大小。

## 利用步骤

1. 找到校对/比对功能（原文菜单 6：选 paper/book 与 raw_text 比较）。
2. 选一个 content 为空的 paper/book（或用 `\x00` 作为 content），raw_text 也用空串/`\x00`。
3. 猜测「相同字节数」n 为大数（原文 400），随后发送 `\x00` 填充到栈缓冲（原文 0x108 字节）。
4. `strncmp` 返回相等，程序打印栈上 content 缓冲的 n 字节；接收输出解析指针（原文 `pbase=u64(data[:8])-0x138F; libc=u64(data[-8:])`）。
5. 以泄漏的 PIE/libc 基址构造后续利用（如配合 delete 栈溢出 ROP）。

## PoC

```text
# 原文思路（伪代码）
proofread(what=1, which=1, guess_n=400)
send(b'\x00' * 0x108)          # 空内容让 strncmp 对任意 n 返回 0
leak = recvline()[:-1]         # 程序打印栈上 n 字节
pbase = u64(leak[:8]) - 0x138F # 原文偏移示例
libc  = u64(leak[-8:])
```

## 变体与关联

- 关联：[[ctf-pwn-strcmp-null-prefix-random-secret-retry]]（strcmp 遇 NUL 截断的空串语义滥用）、[[ctf-pwn-strlen-strncmp-nul-truncation-prefix-brute]]（strlen 取 n + strncmp 前缀 oracle）、[[binary-pwn-stack-memcmp-length-exceeds-literal-nullbyte-backdoor]]（定长比较与 NUL 常量）、[[ctf-pwn-struct-array-export-memcpy-title-overflow-size-field-delete-stack-rop]]（同题后续：溢出改 size → 栈溢出 ROP）。
- 变体：`strcmp` 无 n 参数时无法直接控制长度，但可借未终止缓冲的 `printf("%s")`/`puts` 打溢；`memcmp` 无 NUL 截断，按 n 全比需真相等；用户可控 n 的 `strncmp(a,b,n)` 若仅用于判断，可先用它对已知缓冲做「相等枚举」。
- 边界：若程序在比较前用 `strlen` 把 n 夹到实际长度、或输入缓冲被清零/限制长度，则泄漏量受限；需要空串（或可控 NUL 前缀）这一条件。

## 检测与防御

- 审计：找 `strncmp(x, y, user_n)` 且后续按 `user_n` 打印/拷贝的代码；检查比较长度是否由用户直接决定。
- 防御：比较长度用 `min(sizeof(buf), 实际读入长度)`；比较用显式长度 + 初始化缓冲；打印用 `%.*s` 限定；编译加 `-ftrivial-auto-var-init=zero`、栈初始化与 canary/PIE/ASLR。
- 检测：strncmp/strcmp 比较后出现与输入长度不一致的大长度输出或越界读；单次请求 n 远大于输入长度。
