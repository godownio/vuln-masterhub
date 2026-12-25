---
id: ctf-reverse-paired-byte-xor-index-array-reorder
title: 成对字节异或 + dword 索引数组重排：main 依次 encode(dword_表[i]) 逐字符打印，encode(k)=data[2k]^data[2k+1] 打出全是乱码，取 data 偶数位可打印字符按同一索引表重排即得 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: paired-byte-xor-index-dword-array-reorder
tags:
- ctf
- reverse
- xor
- elf
- index-permutation
- static-analysis
- ida
- switch-table
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:40:38+08:00'
  notes: 已对照原文全文与图 19-24 核对：图21 main 连续 encode(dword_804A03C ...) 后 printf('%c') 并 fflush；图22 encode 为 switch(a1)，case k 返回 byte_804A020+2k+1 ^ byte_804A020+2k；图23/24 .data 0x804A020 起 28 字节与卡内 PoC 完全一致、0x804A03C 处 dword=6；图20 运行输出为乱码。已按本篇匿名化要求删除逐字符重排展开（其等价于原答案原值）并把结果数组更名为 even_chars、注释改为'输出 21 字符明文'。未验证点：原文未给完整反汇编，21 次调用与索引表语义按图21 与原文脚本解读；PoC 实算可还原原文 21 字符答案（已本地验证）。
url: /docs/ctf/reverse/ctf-reverse-paired-byte-xor-index-array-reorder/
draft: false
kb_aliases:
- 成对字节异或
- dword 索引数组重排
- encode switch 异或
- data 偶数位字符重排
- 索引表还原 flag
- 32 位 ELF 异或重排 crackme
---

## 一句话结论

32 位 ELF 的 main 连续 21 次 `printf("%c", encode(dword_804A03C 起索引表[i]))`；`encode(int k)` 是 21 分支的 `switch(k)`，第 k 个 case 返回 `byte_804A020[2k] ^ byte_804A020[2k+1]`——数据区 0x804A020 是"可打印字符 + 异或密钥字节"交替存放的字节对，直接运行得到的是乱序乱码；正确解法是忽略异或运算，取 data 的偶数位字符（14 个：a,g,i,n,b,e,f,j,m,l,{,z,},_），再按 main 传入的 dword 索引表（0x804A03C 起，值域 0..0xD）重排，即得 flag。

## 原理

- **main 的调用形态**：`v0 = encode(dword_804A03C); printf("%c", v0); fflush(stdout); v1 = encode(dword_804A044); …` —— 连续调用 encode 并把返回 char 直接打印；参数不是立即数而是 dword 数据（索引表 entries，例如 dword_804A03C 值为 6）。原文把 21 个参数整理为 `list = [6,9,0,1,0xa,0,8,0,0xb,2,3,1,0xd,4,5,2,7,2,3,1,0xc]`。
- **encode 是逐案异或**：截图中 `case 0: v2 = byte_804A021 ^ byte_804A020;`、`case 1: byte_804A023 ^ byte_804A022;`、`case 2: byte_804A025 ^ byte_804A024;` … 即 `encode(k) = data[2k] ^ data[2k+1]`（data 基址 0x804A020）。
- **data 的布局**：0x804A020 起 28 字节 = `61 4C 67 59 69 29 6E 42 62 0D 65 71 66 34 6A C6 6D 8A 6C 7F 7B AE 7A 92 7D EC 5F 57`；偶数下标全是可打印字符：`a g i n b e f j m l { z } _`（0x804A020/022/…/03A），奇数下标是异或密钥字节（L Y B ) 0D q 4 C6 8A 7F AE 92 EC 57）。
- **为什么直接运行是乱码**：encode(k) 把字符与密钥字节异或，输出如 `R ? - > …` 一类不可读字符（原文运行截图即乱码）。XOR 结果不是 flag，只是干扰。
- **正确还原**：把偶数位字符串组成 `even_chars = ['a','g','i','n','b','e','f','j','m','l','{','z','}','_']`，按 `list[i]` 取 `even_chars[list[i]]`（list 值域恰为 0..13，对应 14 个字符的下标）依次拼接，即得 21 字符明文（flag）。
- **为什么 list 值域是关键**：list 最大 0xD=13 而 encode 有 21 个 case —— 说明索引表指向的是 14 元素字符序列，而不是 21 路异或结果，这本身提示了"字符在偶数位、异或只是干扰"。

## 触发条件

- 32 位 ELF，main 里对同一函数做多次 `printf("%c", f(索引))` 调用；
- 被调函数是 `switch(k)` 形式的成对字节异或（每 case 两个相邻字节）；
- .data 中存在成对存放的可见字符与密钥字节，以及一个值域较小的 dword 索引数组；
- 可用 IDA 静态查看（不需要动态调试）。

## 利用步骤

1. IDA 打开，看 main：`encode(dword_804A03C)`、`encode(dword_804A044)`… 连续 21 次并 `printf("%c")`，记录每个 dword 地址。
2. 进入 encode：确认 `switch(a1)` 的每个 case 返回 `byte[2k+1] ^ byte[2k]`（基址 0x804A020）。
3. dump .data：0x804A020 起 28 字节（见 PoC）与 0x804A03C 起的 dword 索引数组；或用 IDA 的 dword 值直接读出 list。
4. 观察：偶数下标全是可打印字符、奇数下标是密钥字节；dword 索引表的取值都在 0..13。
5. 写脚本：`''.join(even_chars[list[i]] for i in range(21))` → 得 flag。
6. 备选：直接运行程序拿到乱码后，按同一索引表对"偶数位字符"重排（不要对异或结果重排）。

## PoC

```python
data = bytes([
    0x61,0x4C,0x67,0x59,0x69,0x29,0x6E,0x42,0x62,0x0D,0x65,0x71,0x66,0x34,
    0x6A,0xC6,0x6D,0x8A,0x6C,0x7F,0x7B,0xAE,0x7A,0x92,0x7D,0xEC,0x5F,0x57,
])
order = [6,9,0,1,0x0A,0,8,0,0x0B,2,3,1,0x0D,4,5,2,7,2,3,1,0x0C]

even_chars = [chr(data[2*i]) for i in range(14)]       # a g i n b e f j m l { z } _
flag = ''.join(even_chars[i] for i in order)
print(flag)        # 输出 21 字符明文

# 对照：encode(k) 的真实输出是字符 ^ 密钥字节的乱码
print(''.join(chr(data[2*k] ^ data[2*k+1]) for k in order))
```

## 变体与关联

- 既有卡对照：[[ctf-reverse-elf-stack-constants-xor-hidden-flag]]（栈上成对 8 字节常量异或，无索引重排）；[[ctf-reverse-byte-subtract-xor-100]]（字节减 10 再异或 100）；[[ctf-reverse-base64-strrev-index-xor-three-layer-inverse]]（按下标 i 异或）。
- 变体：索引表也可用于"逆序打印"（如 i→n-1-i）；"字符+密钥"交替数组同样可出现在 .rodata；若 encode 输出可打印（密钥恰好是低差），则可能直接得到打乱顺序的 flag，重排即可。
- 边界：本卡对 `list` 的解读来自原文最终脚本与其成功输出；若换样本须重新确认列表语义（索引 vs 直接立即数）。

## 检测与防御

- CTF 题型技巧；防御上：把校验字符以加密形式存放并参与真实比较，避免"异或干扰 + 明文重排"这一可静态还原的模式。
- 检测（题目分析）：.data 段出现"可打印/非打印交替"的字节对，或 switch 各 case 均为相邻字节异或，即可套用本方法。
