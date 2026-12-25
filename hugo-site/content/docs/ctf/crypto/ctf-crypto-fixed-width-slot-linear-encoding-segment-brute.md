---
id: ctf-crypto-fixed-width-slot-linear-encoding-segment-brute
title: 定宽 2^k 槽随机系数线性编码：槽内无进位，逐段剥离枚举并用字符集约束还原明文
type: scenario
domain: ctf
path: ctf/crypto
technique: fixed-width-slot-linear-encoding-segment-brute
tags:
- ctf
- crypto
- encoding
- brute-force
- carry-free
- custom-encoding
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T09:59:36+08:00'
  notes: 已对照原文 ominous 题核对；50 位定宽槽无进位逐段剥离枚举与 exp 一致，玩具 DFS 跑通，原题未复跑
url: /docs/ctf/crypto/ctf-crypto-fixed-width-slot-linear-encoding-segment-brute/
draft: false
kb_aliases:
- 每 50 bit 一段穷举
- 无进位分段爆破
- 随机系数乘 ord 再移位编码
- 分层穷举还原明文
- 定宽槽编码
---

## 一句话结论

当密文构造为 `c = m + Σ r_i·ord(w_i)·2^{k(i+1)}`，且每个随机系数与符号权重的乘积严格小于 `2^k` 时，各槽位之间没有进位：可以把密文按固定宽度窗口分段，从低槽开始逐段剥离候选项 `r·ord(w)`，每剥离一层就读出下一段明文并用 flag 字符集校验剪枝，最终还原符号序列与完整明文。

## 原理

- **无进位条件**：若 `max(r)·max(ord(w)) < 2^k`，第 `i` 项只占据 `[k(i+1), k(i+1)+log2(max乘积))` 位，不会污染相邻槽；明文只占据低位区。
- **槽位解耦**：第 `i` 槽的值为 `r_i·ord(w_i)`，枚举候选符号集与 `r∈[0,R]`，凡满足 `v % ord(w)==0` 且商 ≤ R 的组合都是该槽的候选，各槽可独立分解。
- **窗口读明文**：取不大于槽间距的窗口宽度（本例槽距 50 位、窗口 48 位），在剥离低槽项后，窗口落在明文对应的位段上，`long_to_bytes` 即可读出该段字符；字符集（字母数字+`{}@_!`）与格式（前缀、无提前出现 `}`）用于剪掉错误分支。
- **为什么成立**：出题人以为随机系数掩盖了符号，但槽宽大于"系数×权重"的最大值，造成结构性无进位；只要明文有格式约束，逐段枚举即可唯一化。

## 触发条件

- 已知密文与编码公式，槽宽 `k`、系数上界 `R`、候选符号集合（或符号排列）可知或可枚举。
- 明文只含受限字符集（可打印字母数字、flag 格式），可用于校验候选。
- 各槽乘积 < 2^k（无进位）；发生进位时需要联立搜索，不属于本手法。

## 利用步骤

1. 由公式确认槽宽 `k` 与系数上界 `R`，验证 `R·max(ord) < 2^k`。
2. 从最低槽开始：枚举候选符号 `w` 与系数 `r∈[0,R]`，计算候选项 `r·ord(w)·2^{k(i+1)}`。
3. 从密文中减去候选项，按窗口宽度右移读出下一段明文（窗口须落在下一槽起点之前），用字符集校验保留可行分支。
4. 递归处理所有槽（符号若为已知集合的排列则加"每词用一次"约束），每层剪枝。
5. 全部槽剥离后剩余整数即明文，按前缀/结尾/可打印性做最终验证，输出明文与符号序列。

## PoC

本机以合成数据验证（正确明文出现在结果中）：

```python
import random, string
from Crypto.Util.number import long_to_bytes

words = ["啊", "米", "诺", "斯"]
order = words[:]; random.shuffle(order)
msg = b"flag{slot_toy_123}"
cipher = int.from_bytes(msg, "big")
for i, w in enumerate(order):
    cipher += random.randint(0, 200) * ord(w) * (1 << (50 * (i + 1)))

R, K, CH = 200, 50, 48          # 槽距 50 bit，窗口 48 bit
MASK = (1 << CH) - 1
flag_word = set((string.ascii_letters + string.digits + "{}@_!").encode())

def chunk_ok(v):
    return v == 0 or all(c in flag_word for c in long_to_bytes(v))

def dfs(i, rem, used, terms):
    if i == len(words):
        b = long_to_bytes(rem)
        if b.startswith(b"flag") and b.endswith(b"}") and all(c in flag_word for c in b):
            print(b, terms)
        return
    for w in words:
        if w in used: continue
        for r in range(R + 1):
            nr = rem - (r * ord(w) << (K * (i + 1)))
            if nr < 0: break
            if i > 0 and not chunk_ok((nr >> (CH * i)) & MASK): continue
            used.add(w); terms.append((w, r))
            dfs(i + 1, nr, used, terms)
            terms.pop(); used.discard(w)

dfs(0, cipher, set(), [])
```

说明：合成数据下会输出若干字符集内候选，靠 `flag{...}` 格式唯一确定；原题明文更长、符号集更小，剪枝更强，未对原题复跑。

## 变体与关联

- 变体：符号顺序未知时把"候选符号排列"纳入枚举；槽宽与窗口不同时按"窗口不跨越下一槽起点"选取。
- 变体：若低位是长度已知的明文、高位槽是随机数，可先取低窗口直接读出明文头，再逐槽验证。
- 关联：[[ctf-crypto-polynomial-eval-oracle-base128-coeff-extraction]]（按 7 位分段读系数）、[[ctf-crypto-neighbor-sum-mod256-chain-recovery]]（链式逐字符还原）。
- 边界：存在进位、系数上界未知或明文无字符集约束时，枚举空间爆炸，需要格/线性代数方法。

## 检测与防御

- 自定义编码若依赖"随机系数置乱"，必须保证系数范围足够大以产生进位，或改用真正的加密（AEAD）并隐藏结构。
- 审计挑战/实现时，检查 `Σ r_i·v_i·2^{k·i}` 类构造是否满足无进位条件；无进位即意味着各字段可分段独立恢复。
