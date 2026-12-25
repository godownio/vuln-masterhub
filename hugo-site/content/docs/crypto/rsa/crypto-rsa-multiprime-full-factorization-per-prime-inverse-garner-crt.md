---
id: crypto-rsa-multiprime-full-factorization-per-prime-inverse-garner-crt
title: 多素数 RSA 全分解解密：n 为 32 个 32 位素数之积，ECM/Alpertron 分解后逐素数 d_i=e⁻¹ mod (p_i−1) 解密，再用 Garner 式 CRT 合并恢复明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-multiprime-per-prime-inverse-garner-crt
tags:
- crypto
- rsa
- multiprime
- crt
- garner
- factorization
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:23:31+08:00'
  notes: 已对照原文核对：n=5564465787... 为 32 个 32 位素数之积（实算：304 位/1010 bit，32 个素因子乘积==n，各 2^31..2^32），c/e=65537 与原文一致；hint『How would you find d if there are more than 2 prime factors of n?』、Alpertron 分解、逐素数 modinv(e,p_i-1) 与 x_i=pow(c%p_i,d_i,p_i)、Garner 增量 CRT 脚本（ts[i-1] 索引）均与原文脚本逐行一致；卡内『φ 统一求 d』为等价途径说明。未设 affected_versions。
url: /docs/crypto/rsa/crypto-rsa-multiprime-full-factorization-per-prime-inverse-garner-crt/
draft: false
kb_aliases:
- 多素数 RSA
- 多素数 RSA 解密
- multiprime RSA
- n 由多个素数相乘
- 逐素数模逆 CRT
- Garner CRT 解密
- 32 个素数
---

## 一句话结论

当 RSA 模数 `n` 是 2 个以上素数的乘积（本例为 32 个 32 位小素数之积，十进制 304 位、1010 bit），用在线 ECM 工具（Alpertron）把 `n` 完全分解后不必拼 φ(n)：对每个素数 `p_i` 求 `d_i = e^{-1} mod (p_i − 1)`，`x_i = c^{d_i} mod p_i` 即 `m mod p_i`，再用 Garner 递推（预存 `t_i = (∏_{j≤i} p_j)^{-1} mod p_{i+1}`）做 CRT 合并就得到明文——“素数越多越安全”并不成立。

## 原理

- **多素数模数**：与 `n = p·q` 相同，若 `n = p_1 p_2 … p_k` 且 `e` 与每个 `p_i − 1` 互素，则 `e` 在模 `p_i − 1` 下有逆 `d_i`；因为 `m^{e·d_i} ≡ m (mod p_i)`（`e·d_i = 1 + k(p_i−1)`，`m^{p_i−1} ≡ 1`），所以 `x_i = c^{d_i} mod p_i = m mod p_i`。
- **逐素数 + CRT**：也可先算 φ(n) = ∏(p_i − 1)、`d = e^{-1} mod φ(n)` 再 `pow(c, d, n)`；逐素数求逆的写法每步只有 32 位模幂，更直观。CRT 由各 `x_i` 唯一确定 `m mod n`；Garner 递推增量合并，每步只需对当前乘积 `M_i = ∏_{j≤i} p_j` 求一次模逆 `t_i = M_i^{-1} mod p_{i+1}`，写成 `x = x + M·((x_i − x mod p_i)·t_{i−1} mod p_i)`，`M *= p_i`。
- **为什么能分解**：本题 `n` 虽有 1010 bit，但每个素因子只有 32 bit（2175350609 ~ 4203209281，均在 2^31–2^32 之间），是“光滑”模数；ECM（Alpertron 的整数分解网页即 ECM）对 ~10^9–10^10 的因子秒级命中一个，找到一个就除掉它并对余数继续，直到收齐全部 32 个因子（核对 32 个素因子乘积恰等于 n）。
- **题面暗示**：hint “How would you find d if there are more than 2 prime factors of n?” 直接提示 n 有多个素因子，而不是常规 p·q；`e = 65537` 正常，问题出在模数由一堆小素数拼成。
- **边界**：若素因子个数少且每个都接近 n^{1/k}（如 3 个 ~340 bit 素数），ECM 也分解不动；多素数 RSA 的安全前提是 n 与常规两素数 n 等长且任何素因子都无法被 ECM/数域筛找到。

## 触发条件

- 给出 `(n, e=65537, c)`，`n` 位数较大（本例 304 位/1010 bit）但提示 “more than 2 prime factors” 或怀疑由许多小素数相乘；
- 用 Alpertron ECM、factordb、yafu 等能完全分解 n（素因子足够小、数量足够多使 ECM 可行）；
- `e` 与每个 `p_i − 1` 互素（常规成立）。

## 利用步骤

1. 把 `n` 丢进 Alpertron（ECM）网页等分解工具，得到 32 个素因子 p1..p32（核对乘积 == n；本例 32 个素因子均为 32 bit）；
2. 对每个 `p_i` 计算 `d_i = modinv(e, p_i − 1)`、`x_i = pow(c % p_i, d_i, p_i)`；
3. Garner 递推合并：预存 `t_i = (∏_{j≤i} p_j)^{-1} mod p_{i+1}`，迭代 `x = x + M·((x_i − x mod p_i)·t_{i−1} % p_i)`、`M *= p_i`；
4. 组合结果 `x % n` 转字节并 hex 解码即得明文（flag 格式）。

## PoC

原文脚本（Alpertron 分出的 32 个素因子 p1..p32 为 32 bit）：

```python
c = 2214959746368961374343866619773680463913808855252144119575578619282028038148568609891198127966225495311682540323131579203618894145626046974546075970616339033486317429461235324910794466410074881752239541146624247745072518241741204968025293372054661473208051944193745386532992238774551013797836031291096741
n = 5564465787507426784189854287795264081761345977763964262369153883931335062166838686916377911069328789715623668583315372050520387414170383621534793892389463905512682152442890656361180400315699526374103389751180954335677791471685242043876553878553597343813515063304714971565013966010693181624796612216036537
e = 65537

p1 = 2175350609
p2 = 2182560491
p3 = 2196605027
p4 = 2209029391
p5 = 2466547367
p6 = 2510616961
p7 = 2588079563
p8 = 2704140821
p9 = 2736762829
p10 = 2796597043
p11 = 2809479437
p12 = 2829659713
p13 = 2837556643
p14 = 2858051057
p15 = 3032087491
p16 = 3042267581
p17 = 3063304267
p18 = 3102491383
p19 = 3219243151
p20 = 3284737447
p21 = 3392021827
p22 = 3789952469
p23 = 3812358577
p24 = 3858988619
p25 = 3864352469
p26 = 3877179469
p27 = 3910354507
p28 = 3985847791
p29 = 3990903569
p30 = 4041031661
p31 = 4069378073
p32 = 4203209281

primes = [p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, \
          p14, p15, p16, p17, p18, p19, p20, p21, p22, p23, p24, p25, \
          p26, p27, p28, p29, p30, p31, p32]

def egcd(a, b):
    if a == 0:
        return (b, 0, 1)
    else:
        g, y, x = egcd(b % a, a)
        return (g, x - (b // a) * y, y)

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception('modular inverse does not exist')
    else:
        return x % m

ts = []
xs = []
ds = []

for i in range(len(primes)):                 # 逐素数 d_i = e^{-1} mod (p_i - 1)
    ds.append(modinv(e, primes[i]-1))

m = primes[0]
for i in range(1, len(primes)):              # Garner：t_i = (p_0...p_{i-1})^{-1} mod p_i
    ts.append(modinv(m, primes[i]))
    m = m * primes[i]

for i in range(len(primes)):                 # x_i = c^{d_i} mod p_i = m mod p_i
    xs.append(pow((c % primes[i]), ds[i], primes[i]))

x = xs[0]
m = primes[0]
for i in range(1, len(primes)):              # 增量 CRT 合并
    x = x + m * ((xs[i] - x % primes[i]) * (ts[i-1] % primes[i]))
    m = m * primes[i]

print hex(x % n)[2:-1].decode("hex")
```

## 变体与关联

- 关联：[[crypto-rsa-multiprime-crt-exponents-recombine-without-e]]（多素数但不给 e、只泄露 dp/dq/dr/ds 时的广义 CRT 重建）
- 关联：[[ctf-crypto-rsa-known-phi-multiprime-factor-and-decrypt]]（已知 φ 求 d，或由 φ 的 2 次幂结构随机平方根递归分解 n）
- 关联：[[crypto-rsa-consecutive-prime-chain-nextprime-product]]（n 为 17 个相邻素数之积，靠 nextprime 链还原因子）
- 关联：[[crypto-rsa-tiny-modulus-128bit-direct-factorization]]、[[ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence]]（小模数直接分解的常规两素数情形）
- 变体：素因子 3 个到几十个；也可直接算 φ = ∏(p_i − 1)、`d = e^{-1} mod φ` 后统一 `pow(c, d, n)` 解密；若 e 与某个 p_i − 1 不互素，需在模 p_i 下开 e 次根再 CRT 组合（见 AMM/单位根类卡）。
- 边界：素因子较大（每个几百 bit）时 ECM 失效，需 Coppersmith/格等专门方法；32 个素因子乘积还原 n 要用脚本核对。

## 检测与防御

- **防御**：RSA 模数必须由 2 个等长随机大素数（各 ≥ 1024 bit）相乘生成；不要用多个小素数相乘拼凑 n——多素数 RSA 的安全性依赖素因子不可分解，32 个 32 bit 素数的 n 再长也能被 ECM 秒拆。
- **检测（CTF/审计）**：题目提示 n 含多个素数因子；n 的位数“看起来不小”（本例 1010 bit）但与 e/c 规模不匹配 → 先试 ECM/factordb/sympy.factorint；流量包中出现平滑的 RSA n 时同样警惕。
- **实现**：逐素数解密注意 `modinv` 与 Garner 递推的索引（`ts[i-1]` 对应 `p_i`），组合后 `x % n` 再转字节/hex。
