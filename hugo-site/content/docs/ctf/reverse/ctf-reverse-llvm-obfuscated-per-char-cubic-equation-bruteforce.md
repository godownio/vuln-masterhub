---
id: ctf-reverse-llvm-obfuscated-per-char-cubic-equation-bruteforce
title: LLVM pass 混淆的逐字符校验：每位字符满足三次多项式 i*A-(i²*B-i³)==C，枚举 0..255 还原 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: llvm-obfuscated-per-char-cubic-polynomial-bruteforce
tags:
- ctf
- reverse
- llvm
- obfuscation
- brute-force
- per-char
- polynomial
- dynamic-debugging
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:44:55+08:00'
  notes: 已对照原文核对：逐字符三次多项式 i*A-(i*i*B-i*i*i)==C、0..255 枚举、常数随位变化（0x871f/0x143/0x12c05d 与 0x84e5/320/0x1256a6 均为原文值）、动调取常数与原文字面量一致。dedup 复核 only self-duplicate，其余 20 候选 best related cos 0.877（llvm-bitcode-crc64）非同链。
url: /docs/ctf/reverse/ctf-reverse-llvm-obfuscated-per-char-cubic-equation-bruteforce/
draft: false
kb_aliases:
- 三次多项式逐字符校验
- i*A-(i*i*B-i*i*i)
- LLVM pass 混淆
- 逐字符枚举 0-255
- 逐字节爆破
- 动态调试取常数
---

## 一句话结论

被 LLVM pass 混淆过的校验程序，若每个输入字符独立参与一个三次多项式等式 `i*A - (i*i*B - i*i*i) == C`（A、B、C 三个常数随字符位置变化），就不必完整还原混淆后的控制流：动态调试逐位读出当位的三个常数，对 i 枚举 0..255 命中等式的那个值即该位字符，逐位拼出 flag。

## 原理

- **混淆只加大阅读成本，不改数据依赖**：LLVM pass（控制流平坦化、指令替换、虚假控制流等）会把简单比较藏在一大堆分支里，但逐字符校验本质仍是“单字节输入 → 单个等式/比较 → 一位”。只要能在调试器里看懂比较处或其输入操作数，就能绕开混淆。
- **等式形式**：原文每位字符的校验等价于 `i*0x871f - (i*i*0x143 - i*i*i) == 0x12c05d`，即 `i³ - B·i² + A·i = C` 的三次多项式。系数 A、B、C 随位置变化（原文中同一个二进制里就出现了多组不同常数，如 `i*0x84e5-(i*i*320-i*i*i)==0x1256a6`）。
- **为什么可爆破**：每位字符独立、无跨位链式状态；输入字节仅 0..255 共 256 个候选，逐位枚举至多 256 次比较即可唯一命中（多项式在该区间一般单调或只有少量根）。
- **常数获取**：静态看反汇编里比较指令的立即数（三组常数），或在动调中逐次断在比较处读取当前轮的 A/B/C；原文即“动态调试一步一步调出 flag”。

## 触发条件

- 校验按字符逐一进行，每位的判定只依赖该位字符与位置相关常数。
- 判定可写成（或可化简为）一个关于字符 i 的整式等式，常数可从反汇编/调试读出。
- 位与位之间没有链式状态（前一位不参与后一位计算），否则不能独立枚举。

## 利用步骤

1. 运行/附加调试器，定位逐字符校验循环；识别每位都在比较同一个形状的三次表达式。
2. 记录第 k 位的三个常数 A、B、C（或从反汇编立即数直接抄）。
3. 对 i 从 0 到 255 枚举，找到满足 `i*A - (i*i*B - i*i*i) == C` 的 i，转为字符。
4. 对每个位置重复，拼接得到完整输入，回填程序验证。

## PoC

原文某两位的爆破片段（C，常数逐位变化）：

```c
for (int i = 0; i < 256; i++) {
    if (i*0x871f - (i*i*0x143 - i*i*i) == 0x12c05d)
        putchar(i);
}
for (int i = 0; i < 256; i++) {
    if (i*0x84e5 - (i*i*320 - i*i*i) == 0x1256a6)
        putchar(i);
}
```

通用 Python 形式：

```python
def solve_char(A, B, C):
    for i in range(256):
        if i*A - (i*i*B - i*i*i) == C:
            return chr(i)
    raise ValueError("no root")
```

原文按位套用该式（每位 A/B/C 不同）还原出完整 flag。

## 变体与关联

- 变体：等式可换成任意单字符可枚举的等式/查表（`i` 的线性、二次或位运算组合），思路都是“还原单字符判定 + 256 枚举”。
- 关联：[[ctf-reverse-llvm-bitcode-clang-native-crc64-block-bruteforce]]（LLVM 相关逆向）、[[ctf-reverse-per-char-transform-lookup-table-brute]]、[[ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce]]（逐字符独立校验的爆破）。
- 边界：若校验含跨字符状态（如滚动哈希）、或常数依赖运行期随机量、或每位是涉及多字符的方程，则逐位枚举需要改为约束求解（z3/angr）或状态机逆推。

## 检测与防御

- 出题视角（防爆破）：让校验位与位之间链式耦合（滚动哈希/状态机）、把单字符等式换成全局约束，或提高每位判定的计算成本；避免仅用“单个字节的三次多项式等式”作逐字符校验。
- 逆向视角：优先动态调试拿当轮常数，绕过混淆；记录常数-位置表后离线枚举，避免手工逐位算根。
