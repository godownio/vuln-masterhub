---
id: ctf-reverse-srand-char-sum-seed-hack-one-mod-hash-bruteforce
title: Crackme 以全字符和值当 srand 种子：srand(sum ^ 0x31333359) 生成 42 个 rand()，逐字符与 hack_one(rand, char)（模 0xFAC96621 的 mul/div 幂链）比对 42 个硬编码 dword；遍历 sum=42..255*42 重放随机数，固定 sum=3681 逐字符 0..254 暴力
type: scenario
domain: ctf
path: ctf/reverse
technique: srand-char-sum-seed-hack-one-mod-hash-bruteforce
tags:
- ctf
- reverse
- crackme
- srand
- rand
- bruteforce
- modular-hash
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:22:18+08:00'
  notes: 已对照原文核对：srand(sum ^ 0x31333359)、42 个 rand、hack_one 模 0xFAC96621 内联汇编幂链、dword_4030B4 42 个常量首尾值、遍历 sum=42..255*42、sum==3681、逐字符 0..254 暴力均一致；已删去变体句中字面 flag 前缀占位；卡片无赛事名/题名/flag 值。
url: /docs/ctf/reverse/ctf-reverse-srand-char-sum-seed-hack-one-mod-hash-bruteforce/
draft: false
kb_aliases:
- 字符和值当 srand 种子
- sum ^ 0x31333359
- hack_one 模 0xFAC96621
- srand rand 逐字符暴力
- 42 字符合值 3681
---

## 一句话结论

一个 42 字符 flag 校验 crackme：校验前先用 `srand(sum ^ 0x31333359)` 播种，其中 `sum` 是这 42 个字符字节值之和；`rand()` 生成 42 个 32 位随机数，第 num 个字符 i 要通过 `hack_one(rand_num, i) == dword_4030B4[num]` 的比对（`hack_one` 是模 0xFAC96621 的 mul/div 幂链内联汇编）。因为一个字符只依赖 sum 与自己的位置/值，写程序遍历 sum=42..255*42 重放 `srand/rand`，再逐字符 0..254 暴力即可还原 flag；作者发现正确 flag 的字符和恒为 3681。

## 原理

- **种子依赖全串**：`srand(sum ^ 0x31333359)`，`sum` 为整个 42 字符输入的字节和，所以每个字符的校验都隐含依赖「全串和值」这一全局量。
- **每个位置的校验**：`pbuff[sum*42 + j] = rand()`（j=0..41）；对每个位置 num（0..41），把 `rand` 值 pbuff[sum*42+num] 与该位置候选字符 i（0..254）送进 `hack_one(a1, a2)`；内联汇编用 `movzx ecx, byte ptr [esp+12]` 取 a2 的低字节，做「乘法 + 模 0xFAC96621 求余」的多次幂链（`mul edx / div ecx` 重复多轮），结果与硬编码的 `dword_4030B4[num]` 比较，相等即伪 `printf("%c", i)`。
- **可暴力性**：给定 sum 后，rand 序列与 hack_one 都是确定的，逐位置 0..254 枚举 255 次即可——代价只是 sum 的遍历（42..255*42 约 1 万种）乘 42 个 rand。
- **作者的注意点**：srand 的种子初值（`sum ^ 0x31333359` 这个关系）需动态调试确认；遍历时发现所有字符都满足的 sum 值只有一个——3681。

## 触发条件

- 逆向得到校验函数（逐字符比较常量数组）与内联汇编 hash；
- 种子由全串聚合值（这里是字节和）决定，可从代码或动态调试读出变换式；
- 字符集有限（可 0..254 枚举），hash 可离线复算。

## 利用步骤

1. 反汇编/IDA 看校验：找到 42 元素常量数组与循环（比对 hack_one 结果）。
2. 动态调试确认 `srand` 的参数表达式：`sum ^ 0x31333359`，其中 sum 为 42 字符字节和。
3. 写 C 暴力程序：枚举 sum（42..255*42），`srand(sum ^ 0x31333359)` 后生成 42 个 rand，逐位置 0..254 枚举字符并调用 `hack_one` 比对；能凑出全可打印字符的 sum 即正确和值（原文为 3681）。
4. 输出 42 个字符即 flag；用程序验证通过。

## PoC

核心暴力代码（原文 C，节选）：

```c
// hack_one(a1, a2): 内联汇编，movzx ecx, byte [esp+12]；mul/div 0xFAC96621 的幂链
unsigned int dword_4030B4[42] = { 0x63B25AF1, 0x0C5659BA5, 0x4C7A3C33, /* ... 共 42 个 ... */ };

int main() {
    pbuff = new int[BUFF_LEN];
    for (int sum = 42; sum < 255 * 42; sum++) {
        srand(sum ^ 0x31333359);
        for (int j = 0; j < 42; j++) pbuff[sum*42 + j] = rand();
    }
    for (int num = 0; num < 42; num++) {
        for (int i = 0; i < 255; ++i) {
            for (int sum = 42; sum < 255 * 42; sum++) {
                if (hack_one(pbuff[sum*42 + num], i) == dword_4030B4[num] && sum == 3681)
                    printf("%c", i);
            }
        }
    }
    printf("\nend\n");
}
```

（`hack_one` 的内联汇编较长，见原文；要点是对 `(a1 * (a2 & 0xff)) mod 0xFAC96621` 做多轮平方/乘法取模。）

## 变体与关联

- 关联：[[ctf-reverse-ltrace-srand-seed-rand-xor-keystream]]、[[ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset]]、[[ctf-reverse-crackme-fixed-srand-aes-key-checksum-padding-keygen]]（其它 srand 种子预测/爆破类卡）。
- 变体：种子由 sum 换成 xor/乘积/长度；hash 换成 CRC/移位异或；此时同样可离线枚举。
- 变体：先用已知的 flag 格式（花括号包裹、开头若干字符已知）约束 sum 的范围，再缩小遍历。

## 检测与防御

- 本卡为 CTF 逆向 crackme 解法。
- 出题侧想防爆破：让种子依赖不可枚举的外部值（时间/输入哈希）、把逐字符独立校验改成串式校验、常量数组不并列存。
- 做题侧：看到 42 个常量 + rand 就怀疑种子依赖全局量；先动调看 srand 参数，再决定遍历维度。
