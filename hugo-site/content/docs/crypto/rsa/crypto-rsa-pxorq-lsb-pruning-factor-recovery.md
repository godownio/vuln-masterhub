---
id: crypto-rsa-pxorq-lsb-pruning-factor-recovery
title: RSA 已知 n 与 p^q 剪枝分解：逐位搜索 xor 约束，用未定位位全 0/全 1 的乘积上下界剪枝
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-pxorq-bit-pruning-factor-recovery
tags:
- rsa
- factoring
- xor-leak
- bit-pruning
- dfs
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:34:11+08:00'
  notes: 已对照原文核对：p&q XOR p|q = p^q 恒等式成立，脚本为高位前缀 DFS + 未定位位全0/全1 乘积上下界剪枝，该例题的 leak 换算与输出 p/q 与原文一致；卡片原理段已注明原文文字“从低位搜索”与脚本实际（高位前缀）不符，并补充低位同余等价变体，描述准确。未验证点：卡 id 含 lsb-pruning 与脚本实际高位搜索方向不一致（正文无误，仅命名瑕疵）；毫秒级恢复为经验说法。dedup 相关卡（十进制逆序两端剪枝、低位非线性 bit-lifting）泄露关系与解法不同，非同链。
url: /docs/crypto/rsa/crypto-rsa-pxorq-lsb-pruning-factor-recovery/
draft: false
kb_aliases:
- p^q 剪枝
- 异或泄露分解 RSA
- p&q p|q 推导 p^q
- RSA bit pruning
- bitwise xor prime leak
---

## 一句话结论

已知 `n = p*q`（p、q 同 bit 长）与 `p^q`（或同时给出 `p&q`、`p|q`，则 `p^q = (p&q) ^ (p|q)`）时，从最高位向低位逐位枚举满足 xor 位约束的 p/q 位组合（每步至多 2 种），并用「已定位前缀后未定位低位全填 0 的乘积为下界、全填 1 的乘积为上界」剪枝，可在毫秒级恢复 p、q，随后常规 RSA 解密。

## 原理

- **xor 位约束**：`p^q` 的某位为 1 时，该位 (p,q) 只能是 (1,0) 或 (0,1)；为 0 时只能是 (0,0) 或 (1,1)。因此每一位只有 2 种可能，深度优先搜索的原始复杂度 2^bits，靠剪枝收敛。
- **界剪枝**：当前已确定 p 的高 l 位前缀 `ph`，则 p 的最小可能值 = `int(ph+'0'*(pbits-l), 2)`，最大可能值 = `int(ph+'1'*(pbits-l), 2)`（q 同理）。若最小乘积已 `> n`，说明前缀已过大，整棵子树不可能；若最大乘积 `< n`，说明前缀过小，同样剪掉。两个界把绝大多数分支在最浅层剪掉。
- **结束判定**：搜满 pbits 位后直接验证 `p*q == n`，相等即为因子。
- **为什么能泄漏 p^q**：AND/OR/XOR 三者中任意两个可推出第三个——`p|q = (p&q) | (p^q)` 且 `(p&q)&(p^q)=0`，故 `p|q = (p&q) ^ (p^q)`，即 `p^q = (p&q) ^ (p|q)`；同理给出 AND+OR 即等价于给出 XOR。
- **等价变体**：也可以从最低位向上搜索——`p*q mod 2^k` 只依赖 p、q 的低 k 位，用低位乘积同余 `(p_low * q_low) mod 2^k == n mod 2^k` 剪枝；两种方向等价，文章脚本用的是高位前缀 + 乘积上下界。

## 触发条件

- p、q 为同 bit 长的素数（RSA 常规生成即满足）。
- 已知 n 与 p^q；或已知 p&q 与 p|q（可换算）、其他能唯一导出 p^q 的按位泄露。
- e、c 常规，恢复 p、q 后即可算 d 解密。

## 利用步骤

1. 由泄露换算 `xor = leak_and ^ leak_or`（若直接给 p^q 则跳过）。
2. `xor_bin = bin(xor)[2:].zfill(pbits)`。
3. 从空前缀开始 DFS：每层看 `xor_bin[len(ph)]`，为 1 分两支 `(p_i,q_i)=(0,1)/(1,0)`，为 0 分两支 `(0,0)/(1,1)`。
4. 每层做两条界剪枝：前缀 + 全 0 的乘积 `> n` 则回溯；前缀 + 全 1 的乘积 `< n` 则回溯。
5. 到达 pbits 位时验证乘积 == n，输出 p、q。
6. `d = inverse(e, (p-1)(q-1))`，解密 c 得明文。

## PoC

```python
n = ...        # 1161170678...945253
leak1 = ...    # p & q
leak2 = ...    # p | q
xor = leak1 ^ leak2          # = p ^ q
pbits = 512
xor = bin(xor)[2:].zfill(pbits)
ph = qh = ''

def find(ph, qh):
    l0, l1 = len(ph), len(qh)
    tmp0 = ph + '0' * (pbits - l0)   # p 下界
    tmp1 = ph + '1' * (pbits - l0)   # p 上界
    tmq0 = qh + '0' * (pbits - l1)
    tmq1 = qh + '1' * (pbits - l1)
    if int(tmp0, 2) * int(tmq0, 2) > n:   # 剪枝 1：最小乘积已超 n
        return
    if int(tmp1, 2) * int(tmq1, 2) < n:   # 剪枝 2：最大乘积仍不足 n
        return
    if l0 == pbits:                        # 结束条件
        if int(ph, 2) * int(qh, 2) == n:
            print('p =', int(ph, 2)); print('q =', int(qh, 2))
        return
    if xor[l1] == '1':
        find(ph + '0', qh + '1'); find(ph + '1', qh + '0')
    else:
        find(ph + '1', qh + '1'); find(ph + '0', qh + '0')

find(ph, qh)
```

## 变体与关联

- **p^q_rev（与二进制逆序 q 异或）**：[[crypto-rsa-pxorq-reversed-bits-two-end-pruning]]，需从首尾两端向中间搜索。
- **p^(q>>kbits)**：[[crypto-rsa-pxorq-right-shift-highbit-iterative-recovery]]，高位已知直接起搜或商逼近迭代。
- **十进制逆序 nextprime**：[[crypto-rsa-decimal-reversal-nextprime-two-end-pruning]]，同一「逐位 + 上下界剪枝」思想在十进制位的应用。
- 若给出 p&q 与 p|q 之外的等价信息（如 p+q，则 p&q=(p+q−(p^q))/2），同样可先换算出 p^q 再套本卡。

## 检测与防御

- **密钥生成侧**：不要以任何形式泄露 p、q 的按位统计量（AND/OR/XOR、汉明重量、部分位）；素数应独立随机生成。
- **审计**：检查题面/日志/调试输出中是否出现 p&q、p|q 等「看似无害」的中间值；已知其中任意两个按位量即等价于泄露 p^q。
- **防御**：使用标准库生成密钥并避免自定义泄露式「hint」；对已泄露的密钥对立即轮换。
