---
id: ctf-reverse-odd-even-split-index-permutation-xor
title: 奇偶位分流加密逆向：奇数位按索引表置换、偶数位按位置异或固定 key
type: scenario
domain: ctf
path: ctf/reverse
technique: odd-even-stream-index-permutation-position-xor
tags:
- ctf
- reverse
- permutation
- xor
- odd-even
- index-table
- two-stream
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:15:49+08:00'
  notes: 已对照原文全文与16张图核对：奇数位(out[key[i]]=in[i],key表12项)与偶数位(out[i]=in[i]^Block[i&3],Block=题给 key)分流加密、v9前12字节偶数位后12字节奇数位布局与EXP(in[i]=out[key[i]])均与图文一致；key 以 ABCD 占位（无比赛名），原文未标注版本未填affected_versions；未执行PoC
url: /docs/ctf/reverse/ctf-reverse-odd-even-split-index-permutation-xor/
draft: false
kb_aliases:
- 奇偶位拆分加密
- 奇数位索引置换
- 偶数位位置异或
- 双路分流校验
- 密文前后半段对应两路
---

## 一句话结论

当校验先把输入按奇偶下标拆成两路、分别做"索引表置换"和"按位置异或固定 key"、再把两路结果拼成一段密文时，逆向要把密文按前后半段拆回两路：偶数位密文与 key 做 `i % 4` 位置的异或即得偶数位明文，奇数位明文则要按置换表的逆（`plain[i] = cipher[key[i]]`）从后半段取回。

## 原理

- **分流**：示例程序遍历输入，`i % 2` 为假（偶数下标）时追加到缓冲区 `A`，为真时追加到 `B`；两个缓冲区分别送入不同加密函数，最后合并成 24 字节密文常量。因此每个密文字节与明文下标的对应关系由"位置所属的分路"决定，而不是连续排列。
- **偶数位：位置异或**：奇数长度的一半（12 字节）经 DLL 中的 `Encode` 处理——先用 4 字节 key 初始化一个 block，然后逐字节 `out[i] = in[i] ^ block[i & 3]`。XOR 自逆，逆向时对密文同位置再做一次即可。
- **奇数位：索引置换**：另一半经置换函数处理，函数内 `key[12] = {2,0,3,1,6,4,7,5,10,8,11,9}`，循环里执行 `out[key[i]] = in[i]`——把第 `i` 个明文字节写到 `key[i]` 指定的位置，是"按表打乱顺序"而非加密。逆向时 `in[i] = out[key[i]]`，即按同一张表去密文里取回，而不是按 `i` 顺序直接复制。
- **密文布局**：示例中 24 字节常量 `v9` 的前 12 字节是偶数位分路的输出，后 12 字节是奇数位分路置换后的输出。哪半段对应哪一路通过动调（在拼接/比较点观察缓冲区）或分别尝试两种布局、用已知前缀校验来确定。
- **为什么容易写错**：把置换当成按顺序的异或/加减会全篇错位；把 `out[key[i]] = in[i]` 的逆写成 `in[key[i]] = out[i]` 则会把置换方向搞反，只有用同一张表正向取值才正确。
- **置换表的形式**：示例的 key 恰好由相邻两两交换构成（`2,0,3,1` 等），但通用结论不依赖它——任意双射表都可用同一方法求逆。

## 触发条件

- 校验对输入按奇偶（或其它固定规则）分成多路，每路使用不同的固定变换，再合并比较。
- 每一路都是确定性可逆变换（异或、索引置换、加减等），不含单向函数。
- 能取得合并后的密文常量，并确定各分路在密文中的布局。

## 利用步骤

1. 静态定位主函数中收集两路输入的分支，确认分流规则（如 `i % 2`）与每路的处理函数。
2. 进入每路函数：偶数位若是 `out[i] ^= key[i & n]`，记录 key 与位置取模方式；奇数位若形如 `out[table[i]] = in[i]`，记录 table。
3. 动调在合并/比较点 dump 密文常量，确定前半段与后半段分别属于哪一路（观察两路缓冲区地址与长度最直接）。
4. 写逆向脚本：偶数位 `plain[2*i] = cipher[i] ^ key[i & 3]`；奇数位 `plain[2*i+1] = cipher[12 + table[i]]`。
5. 用样本重新加密明文与密文比对，或用已知格式前缀验证。

## PoC

```c
// 示例：12 字节偶数位 + 12 字节奇数位，密文 24 字节
int table[12] = {2, 0, 3, 1, 6, 4, 7, 5, 10, 8, 11, 9};
char cipher[24] = { /* 比较点 dump 的 24 字节常量 */ };
char key[4] = "ABCD"; // 原文为二进制内固定的 4 字节 key，此处占位
char plain[25] = {0};

for (int i = 0; i < 12; i++) {
    plain[i * 2]     = cipher[i] ^ key[i & 3];        // 偶数位：同位异或
    plain[i * 2 + 1] = cipher[12 + table[i]];         // 奇数位：按表取回
}
printf("%s\n", plain);
```

## 变体与关联

- 分流规则可换成 `i % 3`、按键值分桶或按输入前后半段分组；核心仍是"每路独立可逆 + 合并布局"。
- 置换表可能以 `out[in[i]]`（值置换）、`out[i] = in[table[i]]`（读置换）等方向出现，逆的方向要按赋值语句实际指向判断。
- 关联：[[ctf-reverse-base64-group-char-swap-position-permutation]]（组内字符位置互换后还原）、[[ctf-reverse-mmx-simd-block-xor-swap-rot-add]]（奇偶交换与 XOR/加法的块变换逆运算）、[[ctf-reverse-xorshift-fisher-yates-inverse-permutation-38byte-transform]]（置换链的逆映射恢复）。
- 边界：置换不是双射（有重复下标、丢字节）时需要爆破或约束求解；某一路含异或后压缩/哈希时无法直接反解。

## 检测与防御

- 检测（分析视角）：看到"奇偶/分桶收集 → 分别调用不同函数 → 合并比较"的结构，优先拆出各路与密文布局，再分别求逆。
- 防御（实现视角）：不要用可逆变换拼接作为校验；至少加入带密钥的哈希/MAC，或让各路存在交叉依赖，使简单的分流逆推不成立。
