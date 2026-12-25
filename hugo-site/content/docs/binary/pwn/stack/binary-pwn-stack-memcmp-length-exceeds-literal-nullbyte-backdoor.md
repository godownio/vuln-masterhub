---
id: binary-pwn-stack-memcmp-length-exceeds-literal-nullbyte-backdoor
title: memcmp 定长比较长度超出字符串常量：含内嵌 NUL 的期望值可用可含 NUL 的输入构造，过校验触发后门
type: scenario
domain: binary
path: binary/pwn/stack
technique: memcmp-length-overrun-literal-null-byte-bypass
tags:
- pwn
- stack
- memcmp
- null-byte
- length-mismatch
- ret2text
- backdoor
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1221
  verified_at: '2026-12-14T06:02:54+08:00'
  notes: 已对照原文全文及27张图片核对；偏移与常量尾部字节0x4f 0x30与原文exp及gdb图一致
url: /docs/binary/pwn/stack/binary-pwn-stack-memcmp-length-exceeds-literal-nullbyte-backdoor/
draft: false
kb_aliases:
- memcmp 比较长度过长
- memcmp 越界比较常量
- 内嵌 NUL 过校验
- memcmp 固定长度绕过
- 常量字符串尾部字节参与比较
---

## 一句话结论

程序用 `memcmp("<短常量>", &可控缓冲, N)` 且 N 大于常量字符串实际长度（含结尾 NUL）时，比较会越界读取常量后面的相邻字节，期望值变成"常量 + 越界尾部字节"且中间含 NUL；只要输入通道能写入 NUL（gets/read 均可），构造 `填充 + 常量 + \x00 + 越界字节` 就能逐字节匹配通过校验，进入后门分支。

## 原理

- `memcmp(ptr1, ptr2, num)` 按 num 逐字节比较，不因 NUL 停止；与 `strcmp/strncmp` 的"遇 NUL 截断"语义完全不同。
- 字符串常量在 `.rodata` 中只占"字符数+1"字节（结尾 NUL）。本例校验为 `!memcmp("0O0o", &v5, 7u)`：常量仅 5 字节，第 6、7 字节读到的是紧随其后的相邻数据（本例为 `'O' '0'`，即 `30 4f 30 6f 00 4f 30`），期望值中间带一个 `0x00`。
- 这类期望值用任何"字符串语义"的输入都不可能满足（`scanf("%s")` 无法输入 NUL，strcmp 在 NUL 处即停）；但 `gets`/`read`/`fread` 把 NUL 当普通字节原样写入缓冲区，可以精确构造。
- 被比较的 `v5` 位于栈上且可由前面的溢出写（本例 `gets(s)`，s 与 v5 同栈相邻）覆盖，偏移 = v5 距 s 起始的字节数。
- 比较通过后程序直接调用 `backdoor()`（本例为 `system("/bin/sh")`），无需控制返回地址。
- 附带缺陷：memcmp 长度超过常量长度本身是 `.rodata` 越界读，期望值依赖链接布局，换编译器/链接顺序可能变化，利用前需动态确认。

## 触发条件

- 二进制存在 `memcmp(常量字符串, 可控缓冲区, N)` 且 N > 常量长度（含 NUL）。
- 比较结果决定是否进入敏感分支（后门、管理员逻辑、校验放行）。
- 可控缓冲区可通过能携带 NUL 字节的通道写入（gets/read/fread），且与可写栈/堆位置相邻。
- No PIE 或已知常量与缓冲区地址；`strcmp` 式实现或长度正确时该手法不成立。

## 利用步骤

1. 反编译定位校验：确认 memcmp 的第三个参数大于常量字符串长度。
2. 在调用前用调试器查看常量地址起 N 字节的真实内容：`x/10x <常量地址>`，得到含越界尾部字节的完整期望值。
3. 计算可控缓冲区到被比较位置的偏移（栈布局或反编译变量偏移）。
4. 构造 payload：偏移填充 + 期望的 N 字节（中间可含 `\x00`，用 `sendline` 原样发送）。
5. 触发比较通过，进入后门拿 shell。

## PoC

```python
from pwn import *
io = process("./target")
# v5 位于 rbp-0x31，gets 写入 s（rbp-0xAC）；期望 7 字节 = "0O0o" + 常量后相邻字节 "O0"
payload = b'a' * (0xAC - 0x31) + b"0O0o\x00O0"
io.sendline(payload)
io.interactive()
```

```text
# 期望值确认（gdb）
x/10x 0x80486e0
0x80486e0: 0x30 0x4f 0x30 0x6f 0x00 0x4f 0x30 ...
# 即 "0O0o\0O0"，memcmp 长度 7
```

## 变体与关联

- 变体：比较长度取自输入长度（`strncmp(buf, s, strlen(buf))`）时，首字节发 NUL 使长度为 0 直接判等，是另一类比较绕过（见 [[binary-pwn-stack-strncmp-nullbypass-buf7-length-read-overflow-ret2libc]]）。
- 变体：`strcmp`/`strncmp` 遇 NUL 判等、配合超长 read 溢出见 [[binary-pwn-stack-strcmp-nullbyte-read-overflow-ret2backdoor]]。
- 边界：memcmp 长度正确（= 常量长度）、输入通道无法携带 NUL、比较前做了长度校验时，本手法不成立。

## 检测与防御

- 代码审计：memcmp 长度应为 `sizeof(常量)-1` 或与常量实际长度一致；避免"常量短、长度长"的写法。
- 编译与测试：ASan 可报 memcmp 对 .rodata 的越界读；模糊测试对"比较长度与常量不匹配"敏感。
- 防御：先校验输入长度，再使用常量时间比较；校验失败统一走同一错误路径。
