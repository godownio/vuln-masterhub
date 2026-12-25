---
id: crypto-rsa-boneh-durfee-partial-pq-highbits
title: Boneh-Durfee 结合已知 p/q 高位：小私钥 d 逼近 n^0.292 时用部分密钥暴露格恢复 d
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-boneh-durfee-partial-prime-highbits
tags:
- rsa
- boneh-durfee
- partial-key-exposure
- small-d
- lattice
- lll
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:43:08+08:00'
  notes: 已对照原文全文与图02/03核对：p q 各512位泄高70位，delta=299/1024，m=7，t=int((1-2delta)m)=2，X=N^delta，Y=N^(1/2-70/1024)，A=N+1-(pm+qm)*2^442，d=pol(solx,soly)/e 与原文修改后脚本一致；图02论文表 s=27 时 delta=0.2920 与卡内表述一致；dedup 与标准 Boneh-Durfee 卡触发条件/PoC 差异成立，保留独立卡；未本机复跑格脚本
url: /docs/crypto/rsa/crypto-rsa-boneh-durfee-partial-pq-highbits/
draft: false
kb_aliases:
- 部分密钥暴露 Boneh-Durfee
- 已知 p q 高位的小私钥攻击
- d 接近 N^0.292 边界
- Herrmann-May 部分密钥暴露格
- 修改 A 与 X Y 界的小私钥格
---

## 一句话结论

当 RSA 私钥 `d` 逼近 Boneh-Durfee 的 `n^0.292` 上界（如 1024 位 `n`、299 位 `d`），单靠标准 `d < n^0.292` 的参数化容易因格维数/界过紧而失败，但若同时泄露了 `p`、`q` 各自的高位（如 512 位素数各泄露高 70 位，记 `s` 位），可把 `p+q` 拆成 `(pm+qm)·2^(η−s) + (pl+ql)`，令 `A' = n+1−(pm+qm)·2^(η−s)`、`x'=k`、`y'=−(pl+ql)`，在模 `e` 上构造同形多项式 `f' = 1 + x'(A'+y')`，并把变量界改为 `X' = n^δ`、`Y' = n^(1/2−s/1024)`，用较小维数（`m=7`）的 Herrmann-May 格即可恢复 `x'`、`y'`，进而得到 `d = (1 + x'(A'+y'))/e` 并解密。

## 原理

- 小私钥条件：`e·d ≡ 1 (mod φ(n))`，即存在整数 `k` 使 `e·d − 1 = k·φ(n)`；`φ(n) = n − p − q + 1`。
- 标准 Boneh-Durfee 令 `A=(n+1)/2`、`y=−(p+q)/2`、`x=2k`，得到 `1 + x(A+y) = e·d ≡ 0 (mod e)`；未知量 `y` 的规模约 `n^(1/2)`。
- 若已知 `p`、`q` 的高 `s` 位：`p = pm·2^(η−s) + pl`、`q = qm·2^(η−s) + ql`（`η` 为单素数位数），则
  `p + q = (pm+qm)·2^(η−s) + (pl+ql)`。
  代入 `e·d − 1 = k(n+1−(p+q))`，得
  `e·d − 1 = k(N + 1 − (pm+qm)·2^(η−s) − (pl+ql))`。
- 设 `A' = n + 1 − (pm+qm)·2^(η−s)`、`y' = −(pl+ql)`、`x' = k`，则 `x'(A' + y') + 1 ≡ 0 (mod e)`，与标准式同形，但 `y'` 的规模从约 `n^(1/2)` 缩小到 `n^(1/2−ξ)`（`ξ = s/η·(单素数位数/总位数)`，1024 位 `n` 下即 `s/1024`）。
- 变量界：`x' < X' = n^δ`（`δ` 为 `d` 相对 `n` 的指数），`y' < Y' = n^(1/2−ξ)`；用 Herrmann-May 的 `x` 移位与 `y` 移位构造格，LLL 求短向量后对两个独立向量取结式，即得 `(x', y')`。
- 已知高位把 `y'` 的搜索空间压缩后，同一 `δ` 可用更小的 `m` 求解：论文表格（`m=7, t=3, 2η=1024`）给出 `s=27` 位时仍可覆盖 `δ=0.2920`；题目泄露 70 位远高于该需求，故 `m=7` 即足够。
- 恢复 `d` 后可用 `d.bit_length() < n.bit_length()*0.292` 自检，并用 `pow(c, d, n)` 解密验证。

## 触发条件

- RSA 私钥 `d` 偏小：`d < n^0.292`（接近边界时本方法比标准 Boneh-Durfee 更稳）。
- 已知 `p`、`q` 的高位（各 `s` 位）；`s` 至少满足所用 `m` 下的论文阈值（`m=7` 时约 27 位），且 `p`、`q` 位数相同、规模相近。
- `e` 与 `n` 为公开值；可使用 Sage 等带 LLL 与一元多项式结式的环境。
- 若只知道 `p` 或 `q` 之一的高位，则属于一元 Coppersmith 部分素因子攻击，不在本卡范围。

## 利用步骤

1. 由 `n` 的位数取 `η = n.bit_length()//2`，由泄露数据取 `pm`、`qm`（高 `s` 位）与 `s`。
2. 计算 `A' = n + 1 − (pm+qm)·2^(η−s)`，`delta = d_bits/ n_bits`（按已知 `d` 规模估计 `δ`），`X = floor(n^delta)`，`Y = floor(n^(1/2 − s/n_bits))`。
3. 取 `m=7`、`t = floor((1−2δ)·m)`，调用 Herrmann-May 版 `boneh_durfee(pol, e, m, t, X, Y)`（`pol = 1 + x·(A'+y)`）。
4. 对返回的 `(x', y')` 计算 `d = (1 + x'·(A'+y')) // e`；用 `pow(2, e*d, n) == 2` 或直接解密密文验证。
5. 失败时增大 `m`（`8、9…`）或微调 `δ`；已知位数 `s` 越大，所需 `m` 越小、求解越快。

## PoC

标准 `boneh_durfee` 实现（Herrmann-May 版）替换参数即可：

```python
# SageMath
eta = 512; s = 70
delta = 299/1024
m = 7
t = floor((1 - 2*delta) * m)
X = floor(n ^ delta)
Y = floor(n ^ (1/2 - s/1024))
A = n + 1 - (pm + qm) * 2**(eta - s)

P.<x, y> = PolynomialRing(ZZ)
pol = 1 + x * (A + y)

solx, soly = boneh_durfee(pol, e, m, t, X, Y)   # 复用标准 Herrmann-May 实现
d = int(pol(solx, soly) / e)
assert pow(2, e*d, n) == 2
m_int = power_mod(c, d, n)
```

## 变体与关联

- 与标准小私钥攻击（`crypto-rsa-boneh-durfee-small-private-exponent`）同属 `1+x(A+y)≡0 mod e` 格族；本卡差异是把 `A` 与 `y` 的界按已知 `p/q` 高位改写，降低求解维数。
- 与 `crypto-rsa-crt-hints-small-d-lattice-wiener-like`（`d` 的 CRT 残差）都是小私钥的部分密钥暴露变体，泄露信息与格构造不同。
- 与 `crypto-rsa-partial-e-coppersmith-hgs-multi-key-small-d`、`crypto-rsa-dual-rsa-lattice-small-d` 的区别：那些利用 `e` 的分解或多组模数，本卡利用 `p`、`q` 的 MSB。

## 检测与防御

- 密钥自检：生成后检查 `d.bit_length()` 与 `n.bit_length()` 的比值，`d < n^0.292` 的密钥应直接判为不安全并重新生成；正常 `e=65537` 的随机密钥 `d` 约为 `n^0.5` 量级。
- 不要在任何调试输出、日志、序列化结构（如 PEM 的兄弟字段、共享内存、侧信道）中泄露 `p`、`q` 的高位或任何 `φ(n)` 相关信息。
- 使用标准密钥生成库并校验 `p`、`q` 位数相同、`|p−q|` 足够大；对第三方生成的密钥要求给出生成证明或复算校验收敛性。
- 若怀疑密钥已泄露部分位，按已泄露信息的最坏情况重估安全性：本方法说明少量 `p/q` 高位即可显著降低小 `d` 攻击的门槛。
