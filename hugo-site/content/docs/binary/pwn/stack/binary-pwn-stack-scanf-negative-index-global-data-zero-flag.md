---
id: binary-pwn-stack-scanf-negative-index-global-data-zero-flag
title: scanf 下标的 32 位有符号缩放无边界检查：输入 -14 使 4*v4+0x6010a0 落到 .data 全局 a，写 0 满足 if(!a) 直接打印 flag
type: scenario
domain: binary
path: binary/pwn/stack
technique: scanf-signed-index-global-data-zero-flag-check
tags:
- pwn
- oob-write
- negative-index
- scanf
- global-data
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:38:47+08:00'
  notes: 已对照原文与图 09/10 核对：scanf 下标 4LL*v4+0x6010A0、flag 0x601050、a 0x601068、v4=-14 写 0 触发 if(!a) 与原文一致；dedup 候选为不同 sink；无版本信息。
url: /docs/binary/pwn/stack/binary-pwn-stack-scanf-negative-index-global-data-zero-flag/
draft: false
kb_aliases:
- scanf 负下标越界写
- .data 全局变量覆盖
- 4*v4 下标缩放
- 负下标置 0 打印 flag
- index value 菜单越界
---

## 一句话结论

程序只有一个“先读下标、再读值”的菜单式输入：`__isoc99_scanf("%d", &v4); ... __isoc99_scanf("%d", 4LL * v4 + 0x6010A0); if (!a) printf(flag);`——下标 `v4` 是 32 位有符号 int，直接 `4LL * v4` 符号扩展后加到 `.data` 数组基址 `0x6010A0` 上且无任何边界检查；全局 `int a` 恰在 `0x601068`（初值 1），取 `v4 = (0x601068 - 0x6010A0) / 4 = -14`，第二个输入写 0 把 `a` 变成 0，`if (!a)` 成立就直接打印 flag。

## 原理

- **程序逻辑**（反编译，图 09）：
  ```c
  setvbuf(stdout, 0LL, 2, 0LL); setvbuf(stdin, 0LL, 2, 0LL);
  ... puts("index:"); __isoc99_scanf("%d", &v4);
  puts("value:"); __isoc99_scanf("%d", 4LL * v4 + 0x6010A0);
  if ( !a ) printf(flag);
  return 0;
  ```
- **数据位置**（图 10）：`.data` 里 `flag` 在 `0x601050`（`db '...{...}',0`），`a` 在 `0x601068`（`dd 1`，初始为 1，`DATA XREF: main+…`），数组基址 `0x6010A0`。本逻辑并不检查 `v4` 范围（没有 `if (v4 >= 0 && v4 < N)`），`4LL * v4` 先做 64 位有符号乘法再把地址交给 `scanf("%d", ...)` 写 4 字节。
- **负下标命中**：`0x6010A0 - 0x601068 = 0x38`，`0x38 / 4 = 14`，即 `v4 = -14`；`4 * (-14) + 0x6010A0 = 0x601068 = &a`。第二次 `scanf("%d")` 写 0 → `a = 0` → `!a` 为真 → `printf(flag)` 输出 flag。
- **更一般地**：该输入就是一个 ±2GB 窗口内的“任意 4 字节整数写”（相对基址 `0x6010A0` 的 4 字节对齐地址），可改 `.data`/`.bss` 任意全局变量（如 `a`、flag 指针、校验开关等）。
- **为什么 32 位而非 64 位**：`v4` 是 `int`、`scanf("%d")` 读有符号数；`4LL * v4` 的 `LL` 使乘法按 64 位做且 `v4` 符号扩展，所以负数下标合法地落到基址之前的低地址（若只看 `4*v4 + 0x6010A0` 的 32 位加法，`-14*4 = -56` 的补码加法同样得到 `0x601068`）。

## 触发条件

- 64 位 ELF、No PIE（基址 `0x6010A0` 与 `a` 的地址 `0x601068` 固定），无 canary/NX 依赖（本卡不涉及代码执行）。
- 程序存在“下标 → `base + 4*index` → 写入”的输入且不做边界检查；被写目标变量在基址之前（负下标可达）。
- 目标 `.data` 的 `a` 初值非 0（1），写 0 后判断 `if (!a)` 成立。

## 利用步骤

1. 反编译看到 `scanf("%d", 4LL * v4 + 0x6010A0)` 与 `if (!a) printf(flag)`。
2. 在 IDA/readelf 里双击 `a` 取地址 `0x601068`、看数组基址 `0x6010A0`（或 `lea rax,[rax*4+0x6010a0]` 等汇编），算 `index = (addr(a) - base) / 4 = (0x601068 - 0x6010A0) / 4 = -14`。
3. 连接后先在 `index:` 提示输入 `-14`，再在 `value:` 输入 `0`（`printf(flag)` 输出 flag）。
4. 通用公式：`index = (target_addr - base_addr) // 4`，需 4 字节对齐；目标若是 8 字节变量可分两次写高低 dword。

## PoC

无独立二进制 PoC（原文 exp 未贴本题脚本，只有交互思路）。最小交互示意（未执行）：

```text
index:
-14
value:
0
# -> a == 0 -> if (!a) printf(flag) -> 输出 flag
```

```python
# 若写成脚本
from pwn import *
p = process("./pwn")
p.recvuntil(b"index:"); p.sendline(str((0x601068 - 0x6010A0)//4).encode())  # -14
p.recvuntil(b"value:"); p.sendline(b"0")
print(p.recv())
```

## 变体与关联

- 同类负下标卡：[[ctf-pwn-negative-index-pointer-array-stdout-freehook-system]]（负下标改全局指针数组）、[[ctf-pwn-negative-index-note-array-copy-reloc-leak-got-system]]（note 数组负下标）、[[ctf-pwn-int-array-oob-index-ret-overwrite]]（栈上 int 数组越界写返回地址）、[[ctf-pwn-unseeded-rand-array-oob-bound-overwrite-ret2win]]（未初始化 rand 数组边界覆盖）。
- 变体：下标按字节而不是 4 字节缩放（`base + idx`）；无符号下标回绕（`idx = -14` 被当成大正数）时需要 `base + index*4` 的 32 位截断；被写变量也可能放在基址之后（正大下标）。
- 边界：若程序有 `index` 范围检查或有 canary/PIE，则需要另寻泄漏；若 `.data` 不可写（Full RELRO 不影响 .data，.data 可写；除非只读段）则不成立。

## 检测与防御

- 代码审计：所有 `scanf`/`cin` 读到的数组下标都要做下界与上界检查（`0 <= idx && idx < N`）；用 `size_t` 无符号下标、并在乘法前检查 `idx < size`；把关键判断变量与输入数组分离/加校验。
- 防护：编译加 PIE/Canary；敏感布尔变量放到不可由数组索引直接命中的结构里（如结构体带 magic 校验）；静态扫描 `array[idx]` 处的用户输入路径。
- 检测信号：`.data`/`.bss` 中校验开关被写 0；输入中出现负整数下标；`imul rax, rax, 4` 后直接接 `lea rdi, [rax+base]` 再 `scanf`。
