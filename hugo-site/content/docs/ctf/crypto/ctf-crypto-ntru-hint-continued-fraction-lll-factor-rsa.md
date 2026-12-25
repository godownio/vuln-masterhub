---
id: ctf-crypto-ntru-hint-continued-fraction-lll-factor-rsa
title: NTRU 公钥 + 高精度 (8hp−1)/(16p²) hint：连分数还原 p 与 h，二维格 [[h,1],[p,0]] 的 LLL 短向量 (g,f) 恢复私钥 f，再分解 n=f·q 解密 RSA
type: scenario
domain: ctf
path: ctf/crypto
technique: ntru-hint-continued-fraction-lll-recover-private-key
tags:
- ctf
- crypto
- ntru
- lattice
- lll
- continued-fraction
- rsa
- public-key
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:36:55+08:00'
  notes: 已对照原文核对；连分数还原p/h+二维格(h,1),(p,0)恢复(g,f)+f分解RSA链推导正确；按卡内十进制串转Fraction方式独立复算:486步找到p(512位),g 128位/f 256位,f*h%p==g,f|n,q素数,解出可读明文;f/sqrt(2p)边界说明合理;dedup_review理由成立(既有NTRU卡为无hint的c=r*h+m场景);无比赛名/source/版本字段
url: /docs/ctf/crypto/ctf-crypto-ntru-hint-continued-fraction-lll-factor-rsa/
draft: false
kb_aliases:
- NTRU hint 连分数
- (8hp-1)/(16p^2) 泄露
- 连分数恢复模数 p
- 二维格恢复 NTRU 私钥
- f*q RSA 分解
- h=g*f^-1 mod p
---

## 一句话结论

题目给出 NTRU 公钥 `h ≡ g·f^{-1} (mod p)`（g、f 相对 p 为短向量）、RSA 模数 `n = f·q`、密文 `c = m^e mod n`，以及高精度小数 hint `(8hp − 1)/(16p²)` 时：该 hint 的公钥形式为 `h/(2p) − 1/(16p²)`，其精确分数 `(8hp−1)/(16p²)` 会作为连分数收敛子出现，分母是 `16p²`、分子是 `8hp−1`，由此直接还原 p 和 h；再用二维格 `[[h,1],[p,0]]` 做 LLL/高斯规约，短向量 `(g,f)`（由 `f·h − k·p = g` 得到）即私钥，f 直接是 n 的因子，按普通 RSA 解密即可。

## 原理

- **hint 为什么能还原 p 和 h**：`leak = (8hp − 1)/(16p²) = h/(2p) − 1/(16p²)`。题目以 1024 位精度输出该小数，其截断误差远小于 `1/(2·(16p²)²)`，所以精确有理数 `(8hp−1)/(16p²)` 一定是 leak 的连分数收敛子。该分数已不可约（`8hp−1` 为奇数且模 p 等于 −1，与 16p² 互素），故收敛子分母恰为 `16p²`、分子恰为 `8hp−1`。
- **从收敛子提取参数**：遍历收敛子分母 d，若 `d % 16 == 0` 且 `isqrt(d//16)² == d//16`，则 `p = sqrt(d/16)`；对应分子 `num = 8hp−1`，`h = (num+1)//(8p)`（整除可直接校验）。
- **为什么 LLL 能拿到 (g,f)**：`h ≡ g·f^{-1} (mod p)` 即 `f·h − k·p = g`。行向量基 `(h,1),(p,0)` 的整数组合 `f·(h,1) − k·(p,0)` 恰好等于 `(g,f)`，是格中向量。二维格行列式为 p，LLL/Hermite 保证当 `||(g,f)|| ≈ f ≲ sqrt(2p)` 时可恢复该短向量。
- **参数条件是关键**：本卡按原文数据实测：p 512 位、h 511 位、g 128 位、恢复出的 f 为 256 位、n = f·q 为 768 位（q 512 位），`f ≈ 2^255.x < sqrt(2p) ≈ 2^256.5`，二维规约一次命中。若实例中 f 与 p 同量级（如 f 也为 512 位），`||(g,f)|| ≈ f > sqrt(2p)`，该二维格不含足够短的 (g,f)，LLL 不会返回私钥——能否攻击取决于实际参数，不能只看题面代码的写法。
- **为什么 f 能破 RSA**：题目把 NTRU 私钥 f 直接用作 RSA 模数的因子 `n = f·q`，恢复 f 即分解 n；`φ = (f−1)(q−1)`，`d = e^{-1} mod φ`，`m = c^d mod n`。
- **本地复算**：用原文 hint/n/c 完整走通：连分数 486 步找到 p，分子+1 被 8p 整除，高斯规约得到 128 位 g 与 256 位 f，`f·h mod p == g`、`n % f == 0`、q 为素数，解出 flag 格式的可读明文。

## 触发条件

- 给出 NTRU 形式公钥 `h = g·f^{-1} mod p`，且 g、f 足够短（至少满足 `||(g,f)|| < sqrt(2p)`，常见玩具参数 g、f 远小于 p）。
- hint 是 `(8hp−1)/(16p²)` 这类"h 与 p 的有理式"并以高精度小数给出（精度足以让精确分数成为收敛子）。
- RSA 模数 `n = f·q` 复用了 NTRU 私钥 f 作为因子，e 标准、c 为常规密文。
- 能执行连分数展开与二维格规约（Sage `matrix.LLL()` 或自写二维高斯规约）。

## 利用步骤

1. 把 hint 十进制字符串转成 `Fraction(int(数字串), 10^位数)`，做连分数展开，遍历收敛子。
2. 对分母 d 检查 `d % 16 == 0` 且 `d//16` 为完全平方，取 `p = isqrt(d//16)`；由同收敛子分子 `num` 得 `h = (num+1)//(8*p)`（校验 `(num+1) % (8*p) == 0`）。
3. 对基 `[[h,1],[p,0]]` 做 LLL 或二维高斯规约，取第二坐标为 f 的短向量 `(g,f)`（可用 `f*h % p == g` 校验）。
4. `n % f == 0` 则 q = n//f；`φ = (f−1)(q−1)`，`d = inverse(e, φ)`，`m = pow(c,d,n)`。
5. `long_to_bytes(m)` 得明文；若 LLL 未出，检查 f 是否真的够短或换缩放/尝试其它短向量。

## PoC

```python
import math
from fractions import Fraction
from Crypto.Util.number import inverse, long_to_bytes

# hint_s 为题目给出的十进制字符串，如 "0.2427..."
digits = len(hint_s.split(".")[1])
leak = Fraction(int(hint_s.replace(".", "")), 10**digits)

a, b = leak.numerator, leak.denominator
p_prev, p_cur, q_prev, q_cur = 0, 1, 1, 0
while b:
    ai = a // b
    a, b = b, a - ai * b
    p_prev, p_cur = p_cur, ai * p_cur + p_prev
    q_prev, q_cur = q_cur, ai * q_cur + q_prev
    if q_cur % 16 == 0:
        t = q_cur // 16
        r = math.isqrt(t)
        if r * r == t:
            p, num = r, p_cur          # 分母 16p^2，分子 8hp-1
            break
h = (num + 1) // (8 * p)

# 二维高斯规约（等价于 2D LLL），基 [[h,1],[p,0]]
def dot(u, v): return u[0]*v[0] + u[1]*v[1]
def n2(u): return dot(u, u)
b1, b2 = (h, 1), (p, 0)
while True:
    if n2(b1) > n2(b2): b1, b2 = b2, b1
    nb1 = n2(b1)
    mu = (2*dot(b1, b2) + nb1) // (2*nb1)
    if mu == 0: break
    b2 = (b2[0] - mu*b1[0], b2[1] - mu*b1[1])
f = abs(b1[1])

assert n % f == 0
q = n // f
d = inverse(e, (f - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)))
```

## 变体与关联

- 标准 NTRU 二维格攻击（无 hint，`c = r·h + m` 场景）见 [[ctf-crypto-ntru-lattice-lll-private-key-recovery]]；本卡的差异在于模数 p 由高精度 hint 的连分数恢复、且攻击目标是 RSA 模数 n=f·q。
- 连分数恢复近似量的相关手法见 [[ctf-crypto-rsa-noncoprime-common-modulus-iroot-wiener-chain]]（维纳/近似）、[[ctf-crypto-hnp-2h-continued-fraction-kannan-embedding]]（高精度泄漏 + 格）。
- hint 若精度不足、或分子含额外未知项，可考虑把连分数与 LLL/Kannan embedding 结合处理带噪声近似。
- 关联：其他二维格短向量攻击见 [[ctf-crypto-lll-linear-congruence-two-small-unknowns-2d]]、[[ctf-crypto-lll-modular-inverse-small-multiplier]]。

## 检测与防御

- 出题/实现侧：不要把 `(k·h·p ± c)/(k²·p²)` 一类含 h、p 的有理式以高精度小数公开——精确分数会成为连分数收敛子，直接泄漏 p 和 h；hint 设计应经过收敛子/格攻击检验。
- 参数侧：NTRU 类玩具参数必须保证私钥向量不能低于格维数对应的 Hermite 界（`||(f,g)|| > sqrt(n)·det^{1/n}`）；f 与模数同量级时二维格攻击失效。
- RSA 侧：RSA 模数必须由独立生成的两个大素数构成，复用其他密码系统私钥（如 NTRU 的 f）作为因子等于把两套系统的安全性绑在一起。
- 分析侧：见到高精度小数 hint 先跑连分数并检查分母的代数结构（完全平方、倍数关系）；见到 `n` 与另一体系公钥同时出现，先试把公钥关系式移到 n 上。
