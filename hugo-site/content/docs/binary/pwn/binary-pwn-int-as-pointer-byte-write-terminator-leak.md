---
id: binary-pwn-int-as-pointer-byte-write-terminator-leak
title: 整数输入被当指针解引用写 1 字节：把相邻缓冲区 NUL 终止符改成非零，printf %s 越界带出 bss 秘密
type: scenario
domain: binary
path: binary/pwn
technique: int-pointer-deref-byte-write-terminator-merge-leak
tags:
- pwn
- arbitrary-write
- one-byte-write
- bss
- information-leak
- printf
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1221
  verified_at: '2026-12-14T06:07:25+08:00'
  notes: 已对照原文全文及27张图片核对；bss边界地址0x6010E0与终止符改非零泄露链与原文exp一致
url: /docs/binary/pwn/binary-pwn-int-as-pointer-byte-write-terminator-leak/
draft: false
kb_aliases:
- 单次任意地址写一字节
- 一发入魂
- scanf 整数写指针
- 解引用写 1 字节原语
- 终止符改非零泄露
- bss 相邻缓冲区拼接泄露
---

## 一句话结论

程序把用户输入的整数直接当指针解引用写入固定字节（如 `_BYTE *v4=NULL; scanf("%d",&v4); *v4=1;`）时，就得到一次任意地址写 1 字节；若 bss 中待输出的字符串与敏感缓冲区（flag、密钥）相邻，把该字符串的 NUL 终止符地址作为输入，让程序把它改成非零，随后的 `printf("%s")` 就会越过边界把相邻秘密一并输出。

## 原理

- `scanf("%d", &v4)` 中 v4 是 `_BYTE*`：`%d` 把十进制整数按 4 字节写进指针变量（高 4 字节保留初始化的 0），于是用户完全控制指针值；随后 `*v4 = 1` 在任意可写地址写入 1 字节 `0x01`。
- 同一程序的 bss 中 `name[32]` 与 `flag` 等敏感缓冲区相邻；`scanf("%32s", name)` 读满 32 字节后自动补的 NUL 恰好落在 name 之后（即相邻缓冲区起始字节），把该字节覆盖为 0。
- `printf("Goodbye,%s", name)` 从 name 起扫描到 NUL 即止，正常只输出 name。
- 把该 NUL 所在地址作为整数输入：`*v4 = 1` 把 0 改成 0x01（非零），`%s` 不再在此终止，继续读取并输出相邻缓冲区的全部内容，直到遇到下一个 0。
- 代价：被覆盖的那个字节原值（如 flag 首字符）被替换为 `0x01`，泄漏结果首字节异常，但其余内容完整，首字符通常可由已知前缀/格式推断。
- 该原语写值固定为 1，适合改"终止符/长度字节/布尔标志"这类只需非零/真值的单字节；写值可控时危害升级为改 GOT、函数指针等。

## 触发条件

- 程序把用户提供的整数直接赋给/解引用为指针（`scanf %d` 到指针、`atoi` 转指针、联合体类型混淆等），并执行固定值写。
- 目标地址可预测：No PIE 的 bss 地址固定，或已泄漏/可推算地址。
- bss 中存在相邻布局：待输出字符串紧邻敏感缓冲区，且其 NUL 终止符可由该写命中。
- 输出路径使用 `%s`/puts 等无长度限制的字符串输出；缓冲区内容在写之前已填充（如先 read flag 再读 name）。

## 利用步骤

1. IDA 确认 name 与 flag 等缓冲区的 bss 地址、大小与相邻关系，定位 scanf 为 name 写入的 NUL 落点（name 起始 + 最大长度）。
2. 输入恰好填满 name 的最大长度（如 32 字节），使 scanf 的 NUL 落在目标边界字节。
3. 把该边界字节的地址（十进制）作为第二个整数输入，触发 `*v4 = 1` 把 NUL 改为 0x01。
4. 读取程序随后打印的 name：越过 32 字节后即为相邻敏感缓冲区内容（首字节显示为 0x01）。
5. 按已知前缀恢复首字符，得到完整秘密。

## PoC

```python
from pwn import *
io = process("./target")
io.recvuntil(b"Firstly....What's your name?")
io.sendline(b'a' * 32)            # 填满 name，scanf 的 NUL 落在相邻缓冲区起始
io.recvuntil(b"Take tne only one shot!")
io.send(b"6295776")               # 0x6010E0：name 之后的边界字节地址，*v4 = 1
io.interactive()                  # 输出 32 个 a 后紧跟相邻 flag（首字节被 0x01 替换）
```

```text
# 地址定位（原文二进制）：name 缓冲区后紧邻的字节位于 0x6010E0，随二进制需重新确认
# 若为 PIE 需先泄漏 bss 基址再计算
```

## 变体与关联

- 变体：写值可控（`*p = c`）时，可改 GOT 项、函数指针、授权标志字节；只能写固定 1 时，优先找终止符/长度/布尔标志。
- 关联：栈 canary 低字节 NUL 被覆盖后 `%s` 越界带出 canary，机制相同但原语是栈溢出（见 [[binary-pwn-stack-canary-lowbyte-nul-overwrite-string-leak]]）；同一"单字节任意写"原语用于 FSOP 的放大链见 [[binary-pwn-single-byte-arbitrary-write-lazy-binding-dt-debug-fsop]]。
- 边界：PIE/ASLR 下需先泄漏地址；写值非零才有效；输出前若缓冲区被清零、或输出接口带长度限制，则不成立。

## 检测与防御

- 代码审计：禁止把用户整数直接当指针（`scanf("%d", &ptr)`、`atoi`→指针强转）；指针使用前必须来自可信分配。
- 输出安全：使用带长度限制的输出接口，敏感缓冲区不与用户可控字符串相邻布局。
- 加固：开启 PIE/ASLR 增加地址预测难度；敏感数据使用后及时清零，避免与可输出缓冲区相邻。
