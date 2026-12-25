---
id: ctf-reverse-xor-multiply-rolling-hash-0x8b-invert-recursion
title: 滚动哈希 hash = c ^ (0x8B * hash) 的逆推：从 64 位哈希递归回溯明文字符（可打印过滤）
type: scenario
domain: ctf
path: ctf/reverse
technique: rolling-hash-xor-multiply-0x8b-backtrack-invert
tags:
- ctf
- reverse
- hash
- rolling-hash
- invert
- backtracking
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:37:23+08:00'
  notes: 已对照原文核对：hash = v4 ^ 0x8B * hash 伪代码、逆推递归（base 与 base+1 两分支 + 可打印过滤）、3 个哈希还原 3 段明文 均与原文一致；卡内无比赛名/题名/flag 原值/赛事域名；domain=ctf 与 path 首段一致。dedup 最近邻（FNV/UPX 滚动哈希 VM 等）为不同链。
url: /docs/ctf/reverse/ctf-reverse-xor-multiply-rolling-hash-0x8b-invert-recursion/
draft: false
kb_aliases:
- 0x8B 滚动哈希逆推
- xor multiply rolling hash invert
- hash = c ^ (0x8B * hash) 逆
- 滚动哈希回溯还原 flag
- 字符串哈希反推
---

## 一句话结论

遇到按字符滚动更新的 64 位哈希 `hash = ch ^ (0x8B * hash)`（初值 0）的校验时，不需要爆破明文：从目标哈希 val 反推，每步令 `base = val / 0x8B`（整除）与 `base+1`，得 `ch = val ^ (base * 0x8B)`，只接受可打印字符并递归 `val = base`，直到 val==0。原文用这段递归从 3 个哈希分别回溯出 3 段明文，拼成完整 flag。

## 原理

- 正向（原文反编译伪代码）：

```c
v4 = *string;
v5 = string;
for ( hash = 0LL; v4; v4 = *v5 )
{
  ++v5;
  hash = v4 ^ 0x8B * hash;
}
```

  即 `h' = c ^ (0x8B * h)`。
- 逆推：已知 h'，有 `c = h' ^ K`，其中 `K = 0x8B * h` 是 0x8B 的倍数。因为 c 是单字节，K 与 h' 只在最低 8 位不同，所以 K 只能落在 h' 所在的 0x8B 区块或其上一个区块：候选 `K0 = (h'/0x8B) * 0x8B` 与 `K1 = K0 + 0x8B`。
- 对每个候选：`ch = h' ^ K`；若 ch 是可打印字符（原文过滤 0x20..0x7F 左右），则把该字符记录，并令 `h = K / 0x8B`（即 base 或 base+1）继续递归。
- 终止：`val == 0` 即回溯到初值，打印当前字符序列。
- 每次最多 2 个分支、且“可打印”剪枝极强，递归很快收敛。

## 触发条件

- 题目对输入字符串做滚动哈希：`hash = ch ^ (MUL * hash)`，初值 0，最终与 64 位常量比较。
- 乘数 MUL 已知（原文 0x8B）、字符集为可打印 ASCII。

## 利用步骤

1. 从反编译代码确认更新式 `hash = e ^ 0x8B * hash`（注意运算符优先级：`^` 低于 `*`）。
2. 把目标哈希值代入逆推递归：每层枚举 `base = val / 0x8B` 与 `base + 1`，`ch = val ^ (base*0x8B)`，过滤可打印字符。
3. `val==0` 时反向/顺向拼接已记录字符得到该段明文。
4. 对多个哈希（原文 3 段）分别还原后按正确顺序拼接。

## PoC

原文逆推代码（C，边回溯边打印）：

```c
void foo(int i, uint64_t val) {
    uint64_t base, v;
    if (val == 0) {
        // 打印已收集字符（逆序/正序按需调整）
        return;
    }
    base = val / 0x8B;
    v = base * 0x8B;
    uint64_t c = v ^ val;
    if (c >= 0x20 && c < 0x7f) {
        buf[i] = c;
        foo(i + 1, base);
    }
    v = (base + 1) * 0x8B;
    c = v ^ val;
    if (c >= 0x20 && c < 0x7f) {
        buf[i] = c;
        foo(i + 1, base + 1);
    }
}
```

（原文主程序对 13340610174042144018 等 3 个哈希调用 `foo(0, hash)` 分别得到 3 段明文，再拼成完整 flag；哈希值此处省略。）

## 变体与关联

- 哈希长度扩展（不同思路）：[[crypto-hash-sha256-length-extension-append-field]]、[[crypto-hash-md5-length-extension-password-forge-admin]]。
- 变体：若乘数为奇数且字符集不筛可打印，则每层枚举范围可扩到 0..255；若初值非 0 则终止条件改为 val == init。
- 若正向是 `hash = (hash * 0x8B) ^ c` 形式（先乘后异或），同样按 `c = val ^ (h * 0x8B)` 反转。

## 检测与防御

- 题目侧：滚动哈希本身可逆（单字节异或 + 线性乘），不应作为“不可逆”校验；应改用带盐的真哈希（SHA-256 等）或 HMAC。
- 防御侧：若必须用自定义哈希，增加非线性混淆与多轮迭代，避免逐字符可逆。
