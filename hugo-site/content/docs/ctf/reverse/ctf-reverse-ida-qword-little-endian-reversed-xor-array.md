---
id: ctf-reverse-ida-qword-little-endian-reversed-xor-array
title: IDA 的 8 字节字符常量是小端反序的：逐 qword 反转得内存序假 flag，再与整数数组逐字节异或还原真 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: ida-qword-little-endian-reversed-xor-array
tags:
- ctf
- reverse
- ida
- little-endian
- xor
- constant
- decompile
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:44:16+08:00'
  notes: 已对照原文反编译代码与脚本核对：v31..v35 字符常量（'0Y{emagh' 等）逐段反转后与 30 项数组 l 逐字节异或的脚本一致，l 与常量值逐项相符；已修正原稿把常量区误写为 5 个 qword、密钥数组位置表述不准的两处措辞；无比赛名/题目名/URL/来源。
url: /docs/ctf/reverse/ctf-reverse-ida-qword-little-endian-reversed-xor-array/
draft: false
kb_aliases:
- IDA 字符常量字节序反转
- __int64 字符串常量反序
- 假 flag 异或数组还原
- qword 常量小端反转
- 字符串异或整数数组
---

## 一句话结论

反编译里 `__int64 v31 = '0Y{emagh'` 之类的“字符串”其实是按小端解释的 8 字节整型常量：内存字节序与 IDA 显示的字符顺序相反（把显示串按 8 字节反转才是内存中的字节顺序）；把每个 qword 先反转得到内存序的“假 flag”，再按程序 `s[i] != (v6[i] ^ *(&v31 + i))` 与整数数组逐字节异或，即得真正要输入的 flag。

## 原理

- C 的多字符整型常量按 x86 小端存放：最低字节对应最低地址。`'0Y{emagh'` 这类 8 字节常量的第 1 个字符落在低地址，所以内存里是从右往左读；IDA 的注释/显示按源码写法展示，容易让人误当成字符串直接拼。
- 程序逻辑：`v31..v35` 是连续的字符常量区（4 个 `__int64` 加 1 个 `int`，共 35 字节“假 flag”），另有从 `v6` 起排布的整数密钥数组（源码仅声明 `int v6[6]`，`v7..v30` 的初值 1,7,92,…,30 与其连续，正好凑成 35 项密钥）；`if (strlen(s) == 35) for (i=0;i<35;++i) if (s[i] != (v6[i] ^ *(&v31 + i))) ...` 要求输入 s 等于“内存序假 flag 字节 ^ 密钥数组”。
- 因此正确 flag = 各 qword 反转后的字节串与数组 `l` 逐字节异或；原文脚本对 30 项数组 `l` 逐字节计算。
- 注意 `memset(v6, 0, 0x90uLL)` 之类 IDA 翻译也可能有误，以反汇编为准。

## 触发条件

- 反编译中出现 `__int64`/`__int128` 的“字符常量”（多字符整型常量）并参与异或/比较；
- 用户输入与这些常量（或其变换）逐字节比较。

## 利用步骤

1. 在反汇编/十六进制中确认 v31..v35 的真内存字节：直接读取，或把 IDA 显示的 8 字节字符串反转。
2. 拼出内存序的 35 字节假 flag。
3. 按程序逻辑与整数数组 `l` 逐字节异或，chr() 输出即 flag。
4. 也可用 angr 等符号执行直接跑出。

## PoC

```python
# 常量数组按反编译值抄下；v 为 IDA 显示的字符常量（每个 8 字节）
l = [0,0,0,0,0,0,1,7,92,18,38,11,93,43,11,23,23,43,69,6,86,44,54,67,66,85,126,72,85,30]
v = ['0Y{emagh', '_3byam_u', '1ht_deen', '!!!en0_s', '}!!']
fake = ''.join(x[::-1] for x in v)          # 反转得到内存字节序
print(''.join(chr(ord(fake[i]) ^ l[i]) for i in range(len(l))))
```

## 变体与关联

- 同类“小端/常量字节序坑”：x86 多字符常量 `'ABCD'` 内存为 `DCBA`；结构体里按 dword 读的 int 数组、IDA 中显示为字符串的 `__int64`。
- 同类异或还原：`ctf-reverse-android-native-luajit-xor-keystream-cancel` 等。
- 变体：密钥数组也可能是循环的、需要先解密再 XOR。

## 检测与防御

- 检测：反编译中出现与输入比较的 `a ^ b` 表达式与常量数组。
- 防御：无（CTF 还原题）；出题可加多层编码。
