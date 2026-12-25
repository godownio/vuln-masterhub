---
id: ctf-crypto-rsa-multistep-broadcast-unknown-exponent-noncoprime-gcrt
title: RSA 多步综合：4 组 e=4 广播 CRT 开方得 p → 未知底数小指数 iroot 恢复 e1/e2 → gcd(e,φ)=14 约分 + 广义 CRT 降幂开平方还原 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-broadcast-e4-unknown-exponent-gcd-noncoprime-gcrt
tags:
- ctf
- crypto
- rsa
- crt
- broadcast
- low-exponent
- non-coprime
- integer-root
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:26:54+08:00'
  notes: 已对照原文 exp 核对四步链（e=4 广播→iroot 未知底数小指数→gcd=14 约分→GCRT 降幂开平方）；修正一句话结论取模笔误；未本机复现。
url: /docs/ctf/crypto/ctf-crypto-rsa-multistep-broadcast-unknown-exponent-noncoprime-gcrt/
draft: false
kb_aliases:
- RSA 多步
- 广播 e=4 CRT
- 未知底数小指数
- gcd(e,phi)!=1 约分
- GCRT 降幂
- iroot 加 n 爆破
- yafu 分解
---

## 一句话结论

一组 RSA 综合题的固定套路：①同一明文 p 用 e=4 对 4 个模数加密 → CRT 合成 `p^4 mod ∏n_i` 后开 4 次方根得 p；②已知 `pow(e1,42,n)==ce1`、`pow(e2+tmp,3,n)==ce2` 的密文，用 `iroot(ce+k*n, 幂)` 枚举 k 精确开根反解 e1/e2；③当 `gcd(e1,(p-1)(q1-1))=14`（e 与 φ 不互素）时把 e 除以 gcd 解密得到 `m^14`，对两组模数做广义 CRT 合并后取模 q1*q2 得 `m^14 mod q1q2`，再用 7 的模逆（14=2·7）降幂到 `m^2`，开平方即得 flag。

## 原理

- **① Håstad 广播（e=4，4 个模数）**：`c_i ≡ p^4 (mod n_i)`。4 组两两互素模数 CRT 得到 `X ≡ p^4 (mod N=∏n_i)`；因 `p^4 < N`，`gmpy2.iroot(X,4)` 精确开根得 p。`assert(sum(map(f,[p]*4,[4]*4,n,c))==4)` 即验证。
- **② 未知底数的小指数开根**：已知模数 n、幂 ee 和 `ce = e1^ee mod n`，且 e1 是小整数：对 k=0,1,2,... 尝试 `iroot(ce + k*n, ee)`，若返回精确整数根 res 则 e1=res。e2 形如 `e2+tmp`，同样 `iroot(ce2+k*n,3)` 得 root 后减 tmp。原文 `xrange(200000)` 内命中（e1=15218928658178、e2=381791429275130）。
- **③ 因数分解**：`yafu` 分解 n 得 q1p、q1q（另有 hint 段：`c = hint^e mod n`，用 d 解密可回 hint，但本题无用）。
- **④ e 与 φ 不互素**：`gcd(e1,(p-1)(q1-1)) == 14`、`gcd(e2,(p-1)(q2-1)) == 14`（p 已知，n1=p*q1、n2=p*q2）。令 `e1'=e1/14`、`e2'=e2/14`，`d1 = e1'^{-1} mod φ1`、`d2 = e2'^{-1} mod φ2` → `f1 = c1^{d1} mod n1 = m^14`、`f2 = c2^{d2} mod n2 = m^14`。
- **⑤ 广义 CRT（GCRT，允许模数不互素）**：合并 `(n1,f1),(n2,f2)` 得 `f3 = m^14 mod lcm(n1,n2)`（= q1*q2*p）。取 `c3 = f3 mod (q1*q2)` → `m^14 mod q1q2`。
- **⑥ 降幂**：在 mod q1*q2 下 φ3=(q1-1)(q2-1)，`gcd(7,φ3)==1`，`d3 = 7^{-1} mod φ3`，`m3 = c3^{d3} = m^{14·7^{-1}} = m^2 (mod q1q2)`；`iroot(m3,2)` 得 flag。
- **为什么成立**：每一步都把不可解的“不互素指数”拆成可解小幂（14→2），再靠足够多同明文同幂次同余式/精确开根收敛到唯一明文。

## 触发条件

- 题目给多组 (n_i, c_i) 且同一明文、小指数 e（此处 e=4，模数个数 ≥ e）。
- 存在“密文 = 小底数^大幂 mod n”的等式可用于反解未知小底数（e1/e2）。
- 需要分解的 n 较小可由 yafu/msieve 分解。
- e 与 φ 有公因子（此处 14），需要约分 + 多模数合并 + 开方收尾。

## 利用步骤

1. `CRT(n, c)` → `p = iroot(X, 4)`；校验 `pow(p,4,ni)==ci`。
2. `for k in range(200000): if iroot(ce1+k*n,42) 精确: e1=res`；同理 `e2=iroot(ce2+k*n,3)-tmp`。
3. `yafu` 分解 n 得 q1p,q1q；`q1=min(q1p,q1q)`。
4. 校验 `gcd(e1,(p-1)*(q1-1))==14`、`gcd(e2,(p-1)*(q2-1))==14`；`e1//=14; e2//=14`。
5. `d1=invert(e1,φ1)`、`d2=invert(e2,φ2)`；`f1=pow(c1,d1,n1)`、`f2=pow(c2,d2,n2)`（均为 m^14）。
6. `GCRT([n1,n2],[f1,f2]) → (f3,lcm)`；`c3=f3 % (q1*q2)`；`d3=invert(7,(q1-1)*(q2-1))`；`m3=pow(c3,d3,q1*q2)`；`iroot(m3,2)` → flag。

## PoC

```python
import gmpy2, binascii
from functools import reduce

def CRT(mi, ai):
    M = reduce(lambda x,y: x*y, mi)
    return sum(a*(M//m)*gmpy2.invert(M//m, m) for m,a in zip(mi,ai)) % M

p = gmpy2.iroot(CRT(n, c), 4)[0]                 # ① e=4 广播 → p

for k in range(200000):                          # ② 未知底数小指数
    r, exact = gmpy2.iroot(ce1 + n*k, 42)
    if exact: e1 = r; break
for k in range(200000):
    r, exact = gmpy2.iroot(ce2 + n*k, 3)
    if exact: e2 = r - tmp; break

# ③ yafu 分解得 q1p, q1q
q1 = min(q1p, q1q); q2 = 1144011882...        # ④ 14 = gcd(e1,φ1) = gcd(e2,φ2)
e1 //= 14; e2 //= 14
n1, n2 = p*q1, p*q2
phi1, phi2 = (p-1)*(q1-1), (p-1)*(q2-1)
d1 = gmpy2.invert(e1, phi1); d2 = gmpy2.invert(e2, phi2)
f1 = pow(c1, d1, n1); f2 = pow(c2, d2, n2)      # 都是 m^14

def GCRT(mi, ai):                                 # ⑤ 广义 CRT（模可不互素）
    curm, cura = mi[0], ai[0]
    for m, a in zip(mi[1:], ai[1:]):
        d = gmpy2.gcd(curm, m); c_ = a - cura
        K = c_ // d * gmpy2.invert(curm // d, m // d)
        cura = (cura + curm * K) % (curm * m // d); curm = curm * m // d
    return cura % curm, curm

f3, lcm = GCRT([n1, n2], [f1, f2])
n3 = q1*q2; c3 = f3 % n3                        # ⑥ 降幂 14→2
d3 = gmpy2.invert(7, (q1-1)*(q2-1))
m3 = pow(c3, d3, n3)
flag = gmpy2.iroot(m3, 2)[0]
print(binascii.unhexlify(hex(flag)[2:]))
```

## 变体与关联

- 小指数广播同族：[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（e=3）、[[ctf-crypto-rsa-multimodulus-scaled-crt-small-exponent-root]]（带乘数因子）+ 本卡 e=4、k=4 变体。
- 非互素指数处理：[[ctf-crypto-rsa-noncoprime-common-modulus-iroot-wiener-chain]]（共模 gcdext 得 m^g 后加 n 开 g 次根）——本卡的 14=2×7 约分 + GCRT 是另一条“非互素指数”套路。
- 大整数分解：yafu/msieve；共用素数：[[ctf-crypto-rsa-shared-prime-double-encryption-reverse-order]]。
- 边界：若 `iroot` 不精确则说明 `m^e > ∏n_i`（需 Coppersmith/Coopersmith 格）；e 与 φ 的公因子除去后若仍与 φ 不互素需继续拆解。

## 检测与防御

- 出题/学习视角：识别“同明文多模数小指数”“指数未知”“gcd(e,φ)≠1”三类特征即可拆题；RSA 实际使用应保证 `e` 与 φ 互素、e≥65537、不回退明文、不重复使用小指数明文广播。
- 防御：加密库强制 e=65537 与至少 2048 位模数；禁止用相同明文对多公钥广播。
