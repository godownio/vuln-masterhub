---
id: crypto-rsa-pxorq-reversed-bits-two-end-pruning
title: RSA 已知 p 与「二进制逆序 q」的异或：首尾两端向中间搜索，未定位位全 0/全 1 上下界与低位乘积同余剪枝
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-pxorq-reversed-bits-two-end-pruning
tags:
- rsa
- factoring
- xor-leak
- bit-reversal
- two-end-search
- pruning
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:34:15+08:00'
  notes: 已对照原文核对：全文无例题仅有方法脚本，卡内 4 分支表已逐项验算与原文脚本一致（string pxorq[l]=p_high^q_low，pxorq[255-l]=p_low^q_high），界剪枝与 2^(l-1) 低位同余、l==128 中间收尾均照原文；confidence medium 与无例题状态相符；无 sources/URL。未验证点：该手法原文未跑通实例（仅方法脚本），搜索复杂度未验证；与 crypto-rsa-decimal-reversal-nextprime-two-end-pruning（cos 0.92）为同族不同泄露关系（二进制逆序^ vs 十进制逆序 nextprime），非同链。
url: /docs/crypto/rsa/crypto-rsa-pxorq-reversed-bits-two-end-pruning/
draft: false
kb_aliases:
- p^q_rev
- 首尾剪枝
- 二进制逆序异或 RSA
- two-end bit pruning
- 两端向中间搜索分解 n
---

## 一句话结论

已知 `n = p*q` 与 `pxorq = p ^ reverse_bits(q)`（q 的二进制逆序后与 p 异或）时，可从两端向中间同时确定 p、q 的位：每轮用 pxorq 的最高位约束「p 当前最高位 ^ q 当前最低位」、用最低位约束「p 当前最低位 ^ q 当前最高位」，共 4 种分支；配合「未定位位全 0/全 1 的乘积上下界」与「已定位低位的乘积同余 n 的低位」剪枝，搜索到中间位即得因子。

## 原理

- **逆序关系拆位**：设 q 的二进制逆序为 rev(q)，则 `pxorq` 的第 l 位（从最高位数，0 起）等于 `p` 的当前最高未定位位 `p[MSB−l]` 与 `q` 的当前最低未定位位 `q[LSB+l]` 的异或；`pxorq` 的第 `bits−1−l` 位（最低侧）等于 `p` 的当前最低未定位位与 `q` 的当前最高未定位位的异或。因此每确定一对（p 的最高位、q 的最低位）和一对（p 的最低位、q 的最高位），就同时收紧两头。
- **分支数**：每个 xor 位为 1 允许 `(1,0)/(0,1)` 两种组合，为 0 允许 `(0,0)/(1,1)`，两侧独立共有 2×2=4 种分支（对应脚本中 4 个 `find` 调用）。
- **界剪枝**：把「已确定高位前缀 + 未定位部分全 0 + 已确定低位后缀」作为下界、全 1 作为上界；下界乘积 > n 或上界乘积 < n 即剪枝。
- **低位同余剪枝**：`n mod 2^k` 只取决于 p、q 的低 k 位，故已确定低 k 位后必须满足 `(pl * ql) mod 2^k == n mod 2^k`（脚本按 `2^(l-1)` 取模，可按实际位数微调），否则分支无效。
- **中间收尾**：p、q 位数相同时搜索到中间（如 256 位搜到 128 层）即拼出完整候选，验 `n % p == 0` 后常规解密。

## 触发条件

- p、q 同 bit 长素数；泄露 `p ^ reverse_bits(q)`（或可等价换算的信息）。
- 已知 n、e、c；p、q 位置换关系会破坏常规 p^q 剪枝从单侧搜索的单调性，必须两端同时推进。
- 文章仅给出方法脚本、未附完整例题验证（本卡 confidence: medium）。

## 利用步骤

1. 把 `pxorq` 写成 `bits` 位二进制串（MSB 在前）。
2. 以空的高/低前缀 `(ph,qh,pl,ql)` 开始 DFS；第 l 层（`l=len(ph)`）看 `pxorq[l]` 与 `pxorq[bits−1−l]` 决定 4 种 (p_high,q_low,p_low,q_high) 分支。
3. 每层先做两条界剪枝（未定位位全 0 乘积 > n / 全 1 乘积 < n 则回溯），再做低位乘积同余剪枝。
4. 当 `l == bits/2` 时拼出完整 p 候选，`n % p == 0` 即成功。
5. 用 p、q 计算 d 解密。

## PoC

```python
def find(ph, qh, pl, ql):
    l = len(ph)
    tmp0 = ph + (256 - 2 * l) * "0" + pl   # p 下界
    tmp1 = ph + (256 - 2 * l) * "1" + pl   # p 上界
    tmq0 = qh + (256 - 2 * l) * "0" + ql
    tmq1 = qh + (256 - 2 * l) * "1" + ql
    if int(tmp0, 2) * int(tmq0, 2) > n:            # 剪枝 1
        return
    if int(tmp1, 2) * int(tmq1, 2) < n:            # 剪枝 2
        return
    if int(pl, 2) * int(ql, 2) % (2 ** (l - 1)) != n % (2 ** (l - 1)):  # 剪枝 3：低位同余
        return
    if l == 128:                                   # 256 位搜到中间
        pp0 = int(tmp0, 2)
        if n % pp0 == 0:
            pf, qf = pp0, n // pp0
            d = inverse(e, (pf - 1) * (qf - 1))
            print(long_to_bytes(pow(c, d, n)))
        return
    if pxorq[l] == "1" and pxorq[255 - l] == "1":
        find(ph + "1", qh + "0", "1" + pl, "0" + ql)
        find(ph + "0", qh + "0", "1" + pl, "1" + ql)
        find(ph + "1", qh + "1", "0" + pl, "0" + ql)
        find(ph + "0", qh + "1", "0" + pl, "1" + ql)
    elif pxorq[l] == "1" and pxorq[255 - l] == "0":
        find(ph + "1", qh + "0", "0" + pl, "0" + ql)
        find(ph + "0", qh + "0", "0" + pl, "1" + ql)
        find(ph + "1", qh + "1", "1" + pl, "0" + ql)
        find(ph + "0", qh + "1", "1" + pl, "1" + ql)
    elif pxorq[l] == "0" and pxorq[255 - l] == "1":
        find(ph + "0", qh + "0", "1" + pl, "0" + ql)
        find(ph + "0", qh + "1", "0" + pl, "0" + ql)
        find(ph + "1", qh + "0", "1" + pl, "1" + ql)
        find(ph + "1", qh + "1", "0" + pl, "1" + ql)
    else:
        find(ph + "0", qh + "0", "0" + pl, "0" + ql)
        find(ph + "1", qh + "0", "0" + pl, "1" + ql)
        find(ph + "0", qh + "1", "1" + pl, "0" + ql)
        find(ph + "1", qh + "1", "1" + pl, "1" + ql)

find("", "", "", "")
```

## 变体与关联

- **普通 p^q（非逆序）**：[[crypto-rsa-pxorq-lsb-pruning-factor-recovery]]，单侧搜索即可。
- **p^(q>>k)**：[[crypto-rsa-pxorq-right-shift-highbit-iterative-recovery]]。
- **十进制逆序 nextprime**：[[crypto-rsa-decimal-reversal-nextprime-two-end-pruning]]，两端搜索思想在十进制位上的实现（有完整例题与验证）。
- **位长差异**：若 p、q 位数不同，逆序后高低对应关系变化，中间层与填充位数需相应调整。

## 检测与防御

- **密钥生成侧**：禁止 q 与 p 的逆序（或任何位置换关系）相关联；素数独立随机生成。
- **审计**：检查是否存在 `reverse_bits`/`reverse_decimal` 后异或、nextprime 等结构关系泄露；任何 p、q 间的确定性映射都能被剪枝还原。
- **防御**：使用标准库生成密钥；泄露后轮换。
