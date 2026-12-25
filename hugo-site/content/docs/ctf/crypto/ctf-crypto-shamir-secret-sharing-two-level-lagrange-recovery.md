---
id: ctf-crypto-shamir-secret-sharing-two-level-lagrange-recovery
title: Shamir 秘密共享（GF(p) 拉格朗日插值）：先用 3 份份额恢复组织1/组织2 两级密钥，再把两组织密钥当外层份额插值恢复最终秘密
type: scenario
domain: ctf
path: ctf/crypto
technique: shamir-two-level-threshold-lagrange-recovery
tags:
- ctf
- crypto
- shamir
- secret-sharing
- lagrange
- interpolation
- gf-p
- threshold
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:53:14+08:00'
  notes: 已对照原文全文、代码与份额数据核对；原文注释沿维基示例写 2**521-1 有误，实际给定 _PRIME 为 512 位素数 0xC530…8AF7，卡片已更正为 512 位素数表述，PoC 用原文份额数据并已单独验证可还原 39 字节可打印 flag；dedup 仅自身 exact，related 候选（变形 Shamir 线性组合秩亏、GF(41) 插值替换等）非同链；原文无受影响版本，未设 affected_versions。
url: /docs/ctf/crypto/ctf-crypto-shamir-secret-sharing-two-level-lagrange-recovery/
draft: false
kb_aliases:
- Shamir 秘密共享恢复
- 拉格朗日插值恢复秘密
- (k,n) 门限方案
- 双层秘密共享
- 联盟决策大会
- polynomial interpolation secret recovery
---

## 一句话结论

题目给出 512 位素数 p（原文代码 `_PRIME = 0xC530…8AF7`，上方注释沿维基示例写 12th Mersenne Prime，但该值并非 2^521−1）和 6 个十六进制份额：组织1 的成员 1、2、4 与组织2 的成员 3、4、5（x 分别为 1,2,4 与 3,4,5）。这是两层 (3,n) Shamir 秘密共享：每组织内用 Lagrange 插值从 3 个点恢复各自的多项式常数项（组织密钥），再把 `[(1, 组织1密钥), (2, 组织2密钥)]` 当外层份额插值一次，得到最终秘密；标准 `_lagrange_interpolate`/`recover_secret` 实现直接代入即可。

## 原理

- **Shamir(1979) 门限方案**：在有限域 GF(p) 上随机取 k−1 次多项式 f(x)，满足 f(0)=s（秘密）；第 i 个参与者的份额是 (xi, yi=f(xi))。任意 k 份不同份额按拉格朗日插值唯一确定 f，从而 f(0)=s；少于 k 份无信息。
- **恢复公式**：`f(x) = Σ_{i} yi · Π_{j≠i} (x − xj)/(xi − xj) (mod p)`，代入 x=0 即得秘密；模 p 除法用扩展欧几里得求逆（`_extended_gcd`/`_divmod`）。
- **题目结构（两层）**：组织1 的三份份额 x=1,2,4 满足阈值 3 → 恢复出 `s1`；组织2 的 x=3,4,5 → 恢复出 `s2`；`s1,s2` 又是外层多项式的两份份额（x=1、x=2），再插值一次得最终秘密 `s=recover_secret([(1,s1),(2,s2)])`，转字节即 flag（原文 `libnum.n2s(...)`）。
- **为什么能解**：份额数量达到各层阈值；p 是公开素数；换算用 `int(hex,16)` 直接进公式，无需暴力或格攻击。

## 触发条件

- 题目给出公开的有限域素数 p（本题为 `0xC530…8AF7`，512 位）与满足阈值的 (x, y) 份额对（十六进制大端整数）。
- 知道各层阈值/组织划分（本例每组织 3 份、外层 2 组织）；标准 Shamir，无额外混淆（如带随机掩码或变形）。
- 可用 Python `int` 大整数 / `libnum`、或 SageMath。

## 利用步骤

1. 整理数据：`p = 0xC53094FE…8AF7`（512 位；原文下一行注释写的 `2**521-1` 是 13th Mersenne Prime，并非本 p），`shares1 = [(1,0x30A1…),(2,0x1B30…),(4,0x1E2B…)]`，`shares2 = [(3,0x3009…),(4,0x1AAC…),(5,0x9288…)]`。
2. 实现/抄标准 `_extended_gcd`、`_divmod`、`_lagrange_interpolate`、`recover_secret(shares, prime)`（Wikipedia『Shamir's Secret Sharing』示例代码即可）。
3. `s1 = recover_secret(shares1)`；`s2 = recover_secret(shares2)`。
4. `flag_int = recover_secret([(1, s1), (2, s2)])`；`libnum.n2s(flag_int)`（或 `flag_int.to_bytes(64,'big')` 去前导零）得 flag。

## PoC

```python
from functools import reduce
import libnum

PRIME = 0xC53094FE8C771AFC900555448D31B56CBE83CBBAE28B45971B5D504D859DBC9E00DF6B935178281B64AF7D4E32D331535F08FC6338748C8447E72763A07F8AF7

def egcd(a, b):
    x, last_x, y, last_y = 0, 1, 1, 0
    while b:
        q = a // b
        a, b = b, a % b
        x, last_x = last_x - q * x, x
        y, last_y = last_y - q * y, y
    return last_x, last_y

def divmod_(num, den, p):
    inv, _ = egcd(den, p)
    return num * inv

def lagrange(x, x_s, y_s, p):
    k = len(x_s)
    nums, dens = [], []
    for i in range(k):
        others = list(x_s); cur = others.pop(i)
        nums.append(reduce(lambda a, b: a * b, (x - o for o in others), 1))
        dens.append(reduce(lambda a, b: a * b, (cur - o for o in others), 1))
    den = reduce(lambda a, b: a * b, dens, 1)
    num = sum(divmod_(nums[i] * den * y_s[i] % p, dens[i], p) for i in range(k))
    return (divmod_(num, den, p) + p) % p

def recover(shares, p=PRIME):
    xs, ys = zip(*shares)
    return lagrange(0, xs, ys, p)

s1 = recover([(1, 0x30A152322E40EEE5933DE433C93827096D9EBF6F4FDADD48A18A8A8EB77B6680FE08B4176D8DCF0B6BF50000B74A8B8D572B253E63473A0916B69878A779946A),
              (2, 0x1B309C79979CBECC08BD8AE40942AFFD17BBAFCAD3EEBA6B4DD652B5606A5B8B35B2C7959FDE49BA38F7BF3C3AC8CB4BAA6CB5C4EDACB7A9BBCCE774745A2EC7),
              (4, 0x1E2B6A6AFA758F331F2684BB75CC898FF501C4FCDD91467138C2F55F47EB4ED347334FAD3D80DB725ABF6546BD09720D5D5F3E7BC1A401C8BD7300C253927BBC)])
s2 = recover([(3, 0x300991151BB6A52AEF598F944B4D43E02A45056FA39A71060C69697660B14E69265E35461D9D0BE4D8DC29E77853FB2391361BEB54A97F8D7A9D8C66AEFDF3DA),
              (4, 0x1AAC52987C69C8A565BF9E426E759EE3455D4773B01C7164952442F13F92621F3EE2F8FE675593AE2FD6022957B0C0584199F02790AAC61D7132F7DB6A8F77B9),
              (5, 0x9288657962CCD9647AA6B5C05937EE256108DFCD580EFA310D4348242564C9C90FBD1003FF12F6491B2E67CA8F3CC3BC157E5853E29537E8B9A55C0CF927FE45)])
print(libnum.n2s(recover([(1, s1), (2, s2)])))
```

注：PoC 按原文脚本/份额数据整理（份额十六进制值照原文；输出 flag 值未抄录）；未在本机复跑。

## 变体与关联

- 同主题变形 Shamir：[[ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination]]（份额是随机系数线性组合、需挑秩亏样本消元）。
- 变体：阈值判断靠份额数 ≥ k；份额坐标非连续/缺项不影响插值；秘密在外层 x=0 还是其它 x 由题意；p 非素数/复合模数时需先分解（CRT）；只有 k−1 份时无法恢复（除非题目降阈值/泄漏）；份额可做多项式 GCD、Berlekamp–Welch 纠错（有错份额）等。
- 边界：题目给“变形”份额（加掩码、指数化、混入 RSA）时标准插值不成立；p 未知需从份额推断；外层组织密钥若只是普通整数而非域元素要模 p 归一。

## 检测与防御

- 检测（出题方/防守）：不要把份额与 x 坐标明文放同一题面；阈值 k 尽量取大、份额数 n 贴近 k；混合真实随机数（掩码）或做多方计算；避免份额落地在可被批量读取的位置。
- 防御（系统）：Shamir 本身安全前提是 k−1 份不泄；份额分发/存储要加密、访问分离；多项式系数真随机；不得重复使用同一多项式签发多组份额（否则线性组合可消元）。
