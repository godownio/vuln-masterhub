---
id: crypto-rsa-public-inverse-coefficients-quadratic-factor
title: RSA 公钥额外泄漏 egcd(q,p) 逆元系数 iQmP/iPmQ：由 iQmP·q+iPmQ·p=N+1 与 p·q=N 联立二次方程直接分解 N，再按 dP/dQ 重算私钥解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-public-key-inverse-coefficient-quadratic-factorization
tags:
- crypto
- rsa
- factorization
- quadratic
- egcd
- bezout
- crt
- public-key
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1331
  verified_at: '2026-12-16T20:58:36+08:00'
  notes: 已对照原文全文核对（原文无图）：genkey 中 iQmP,iPmQ,_=egcd(q,p) 取模归正后随 N,E 写入公钥（PRIVATE_INFO 不含两项，pub() 未剔除）；由 iQmP·q+iPmQ·p=N+1 与 pq=N 得一元二次 iPmQ·p²−(N+1)p+iQmP·N=0，判别式开方即分解 N，再算 dP/dQ 按 CRT 解密；原文 p1/q2 变量名实为 q/p 已在卡内注明，PoC 按原文公式整理未本机复跑。dedup：仅自身 exact，likely_duplicate 0、related 24；同 sink 的 crypto-rsa-modular-inverse-hints-phi-quadratic-factor 需额外给 φ 并联立线性+二次方程组，本卡只用公开 N 的一元二次直接开方，触发与链路不同，非同链，保留；无比赛名/来源/URL；原文无受影响版本，未设 affected_versions。
url: /docs/crypto/rsa/crypto-rsa-public-inverse-coefficients-quadratic-factor/
draft: false
kb_aliases:
- 公钥泄漏 iQmP iPmQ
- RSA 逆元系数分解 N
- egcd 系数泄漏
- iQmP*(q)+iPmQ*p=N+1
- 公钥带 qInv 变体
- RSA CRT 系数泄漏
---

## 一句话结论

一个 4096 位 RSA 实现把 `iQmP = q⁻¹ mod p`、`iPmQ = p⁻¹ mod q`（`egcd(q,p)` 的 Bezout 系数取模后）一并写进了公钥文件：由于两个系数分别在 (0,p)、(0,q) 内，恒有 `iQmP·q + iPmQ·p = N + 1`，与 `p·q = N` 联立得关于 p（或 q）的二次方程 `iPmQ·p² − (N+1)·p + iQmP·N = 0`，判别式开方即解出 p、q，随后重算 `dP=d mod (p−1)`、`dQ=d mod (q−1)` 交给 CRT 解密即得明文。

## 原理

- **实现细节**：`genkey(bits)` 取 e=65537、`d,_,g = egcd(e,(p−1)(q−1))`；同时 `iQmP, iPmQ, _ = egcd(q, p)`，再 `% p` / `% q` 归正后把 `N, E, iQmP, iPmQ` 作为公钥导出（`PRIVATE_INFO = ['P','Q','D','DmP1','DmQ1']` 不含这两个系数，故被 `pub()` 视为公开字段）。
- **为什么泄漏即可分解**：Bezout 等式 `q·x + p·y = 1` 中 x、y 必一正一负（不可能同为负/同为正），把负的那个加 p（或 q）取模后仍在 (0,p)（或 (0,q)），正的保持不动，于是差一个 N 的整数倍 → `q·iQmP + p·iPmQ = 1 + p·q = N + 1`（原文即据此推出）。联立 `pq=N` 消去 q：两边乘 p 得 `iQmP·N + iPmQ·p² = (N+1)·p`，即 `iPmQ·p² − (N+1)p + iQmP·N = 0`。
- **求根**：判别式 `Δ = (N+1)² − 4·iQmP·iPmQ·N` 是完全平方，`p = ((N+1) ± √Δ) / (2·iPmQ)`，`q = ((N+1) ∓ √Δ) / (2·iQmP)`；两个根各对应 p、q 其一，乘积为 N 即校验成功。
- **解密**：知道 p、q 后 `d = e⁻¹ mod φ(N)`，`dP = d mod (p−1)`，`dQ = d mod (q−1)`，按 CRT `m = (c^{dQ}·p·iPmQ + c^{dP}·q·iQmP) mod N` 还原（原文实现里 `decrypt` 就是这套）；原文提醒“有填充直接拿 d 当 pow 指数可能不对”，照原 decrypt 的 CRT 路径走即可。
- **同族变体**：相当于公钥多给了 `q mod p` 的逆/iQmP（常见名 `qInv`、`u`）——本身是 CRT 私钥组件 `iPmQ`、`iQmP` 的泄漏；Kerckhoffs 原则下“公钥”不该含任何与因子有关的量。

## 触发条件

- RSA 公钥/证书/JSON 结构里除 (N, E) 外还带 `iqmp`/`iPmQ`/`iQmP`/`u`/`qInv` 之类的逆元或 Bezout 系数（或派生值）。
- 这些系数是 `egcd(q,p)` 原始系数的模 p/q 归正值，满足 `iQmP·q + iPmQ·p = N+1`。
- N 足够大无法直接分解，但上面二次方程可用大整数开方求解。
- 加密方式为教科书 RSA（原文为自定义 pad 后的 `pow(m,e,N)`），拿到 p、q 后按 CRT 解密即可。

## 利用步骤

1. 读取公钥文件（原文 `key.sad.pub` 是 python pickle 的 `Key` 对象；也可来自证书/JSON），取 `N, E, iQmP, iPmQ`。
2. 计算 `Δ = (N+1)² − 4·iQmP·iPmQ·N`，`r = isqrt(Δ)`；验证 `r² == Δ`。
3. `q_cand = ((N+1) + r) // (2·iQmP)`，`p_cand = ((N+1) − r) // (2·iPmQ)`（或交换 ±），校验 `p·q == N`。
4. `d = inverse(E, (p−1)(q−1))`，`dP = d % (p−1)`，`dQ = d % (q−1)`。
5. 用 CRT（`m = (pow(c, dQ, q)*p*iPmQ + pow(c, dP, p)*q*iQmP) mod N`，或 `pow(c, d, N)` 转字节/去填充）解密 `flag.enc` 得明文。

## PoC

```python
from gmpy2 import iroot, egcd
from Crypto.Util.number import long_to_bytes, inverse

N, E, iQmP, iPmQ = ...  # 公钥文件里的四个字段（原文 N 为 4096 位）

b = N + 1
d4 = b*b - 4*iQmP*iPmQ*N
r, exact = iroot(d4, 2)
assert exact
q = (b + r) // (2*iQmP)
p = (b - r) // (2*iPmQ)
if p * q != N:
    p, q = (b - r) // (2*iQmP), (b + r) // (2*iPmQ)
assert p * q == N

d = inverse(E, (p-1)*(q-1))
dP, dQ = d % (p-1), d % (q-1)
c = int.from_bytes(open('flag.enc','rb').read(), 'big')
m = (pow(c, dQ, q) * p * iPmQ + pow(c, dP, p) * q * iQmP) % N
print(long_to_bytes(m))   # 去自定义 pad 后即 flag
```

注：PoC 按原文公式/脚本整理（大整数常量与 flag 值未抄录）；原文 `p1=(b+a)/(2*iQmP)` 取名 p1 实为 q、`q2=(b-a)/(2*iPmQ)` 实为 p，卡内已按因子语义纠正；未在本机复跑。

## 变体与关联

- 同类 RSA 因子泄漏/二次方程卡：[[crypto-rsa-known-prime-sum-quadratic-factorization]]（已知 p+q 解二次方程）、[[crypto-rsa-dp-dq-both-leak-crt-recombine-without-e]]（泄漏 dP/dQ 直接 CRT 重组）、[[crypto-rsa-dq-low-bits-qinvp-univariate-coppersmith]]（qInv 低位 Coppersmith）、[[crypto-rsa-dp-leak-enumerate-k-factorization]]。
- 变体：公钥带 `dP/dQ`、`qInv` 低位、`p+q`、`phi` 等其他私钥组件的，各有对应泄漏攻击（见关联卡）；按原文导出的 `iQmP = egcd(q,p)` 系数取模归正值，关系式恒为 `iQmP·q + iPmQ·p = N+1`（若实现未取模归正而直接给 `q·x+p·y=1` 的有符号系数，先分别 mod p、mod q 即回到本卡方程）。
- 边界：若公钥里的系数是任意随机数/不满足 Bezout 恒等式（例如只给 `iQmP` 但被换过模数或乘了随机因子），判别式非平方、方程失效；公钥为空或只含 (N,E) 时回到一般 RSA 攻击面（Weak key/Wiener/Coppersmith 等）；若实现改用多素数（N 有 ≥3 个因子），方程退化，需要别的关系。

## 检测与防御

- 检测：RSA 公钥/证书/导出的 key 文件出现 `iqmp`/`iPmQ`/`iQmP`/`u`/`coeff` 等 CRT 系数（非 (N,E) 字段）即应告警；代码搜索 `egcd(q, p)` 结果被写入 `pub()`/公钥序列化对象。
- 防御：公钥导出只保留 (N, E)；`pub()`/序列化白名单显式排除所有私钥与 CRT 系数（`iPmQ/iQmP/dP/dQ/u`）；不要把 `d`、`p`、`q` 及其模逆/Bezout 系数写进任何对外文件；密钥格式用标准库（PEM/SPKI）；定期审计自研 RSA 实现的字段可见性。
