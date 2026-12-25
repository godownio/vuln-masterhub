---
id: ctf-crypto-dual-rsa-small-d-lll-linearization-groebner
title: Dual RSA 共享小私钥指数 d：两组模数同 d 且 d 约 N^0.337 时，2 维格 LLL + 线性化 u=xy+1 + Groebner 恢复 d
type: scenario
domain: crypto
path: crypto/rsa
technique: dual-rsa-small-d-lll-linearization-groebner
tags:
- crypto
- rsa
- lattice
- lll
- small-d
- dual-rsa
- groebner
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1158
  verified_at: '2026-12-13T13:15:03+08:00'
  notes: 已对照原文Whisper题核对；Liqiang2016方法：A=floor(sqrt((n1+n2)/2))、[[A,e],[0,n1]] LLL取l_11/l_21、f=x(n2+y)-e*l_11*z+1线性化u=xy+1、Groebner求d，参数delta=0.337/mm=4/tt=2与原文一致；实测d为345bit≈N^0.338超过N^1/3，与既有直接多行格卡(d<N^1/3)方法不同，--force理由成立
url: /docs/crypto/rsa/ctf-crypto-dual-rsa-small-d-lll-linearization-groebner/
draft: false
kb_aliases:
- Dual RSA
- 双 RSA 小 d
- 共享私钥指数
- Liqiang Dual RSA 攻击
- Cryptanalysis of Dual RSA
---

# 一句话结论

当两组 RSA 公钥 `(n1,e)`、`(n2,e)` 使用同一个较小的私钥指数 d（例如 345 bit，约 N^0.337）时，可套用 Liqiang 等人 2016 年的 Dual RSA 密码分析：先对 `[[A,e],[0,n1]]`（A≈√N）做 LLL 得到 d 的短线性表示，再用 `e·d−1=k·(n−p−q+1)` 关系构造 `f=x·(n2+y)−e·l11·z+1`，经线性化 `u=x·y+1` 后 LLL 约减、Groebner 解出 d；拿到 d 即可解密。

# 原理

- **Dual RSA 场景**：为节省存储，同一用户的两把 RSA 密钥可共享同一私钥指数 d（公钥 `(n1,e)`、`(n2,e)`），满足 `e·d ≡ 1 (mod φ(n_i))`，即 `e·d − 1 = k_i·(n_i − p_i − q_i + 1)`。
- **2 维格找 d 的表示**：令 `N≈(n1+n2)/2`、`A=⌊√N⌋`，格基 `[[A, e], [0, n1]]` 的 LLL 约减给出短向量 `(l11,l12)`、`(l21,l22)`；取 `l_11=l11/A`、`l_21=l21/A`，则 d 可写成 `d = a0·l_11 + a1·l_21` 的形式（a0、a1 为小系数）。
- **多项式构造**：把 `e·d−1 = k2·(n2−p2−q2+1)` 与 d 的表示结合，构造双线性多项式 `f = x·(n2+y) − e·l_11·z + 1`，其中 x、y、z 对应小未知量；`x·y` 项让方程非线形，做线性化 `u = x·y + 1` 变成多变量线性结构。
- **LLL + Groebner**：按论文构造 g_{ijk}、h_{jkl} 两组移位多项式（参数如 `δ=0.337, m=4, t=2`），对系数矩阵 LLL 约减得到短向量，回代后对少量短多项式求 Groebner 基，解出 x0、y0、z0，进而 `a0=z0`、`a1=(x0(n2+y0)+1−e·l_11·z0)/(e·l_21)`，`d=a0·l_11+a1·l_21`。
- **界**：d 小于约 N^0.337 时该攻击成功（大于则 LLL 找不到足够短的向量）；两模数长度相近、e 与 n 同量级时效果最好。
- **为什么成立**：两把密钥共享 d 引入了额外方程，把“小私钥指数”问题从单模数的 Wiener 界（N^0.25）扩展到双模数的 N^0.337；格约减找到方程组的短向量解后，Groebner 完成代数求解。

# 触发条件

- 两个 RSA 模数 `n1、n2` 使用同一个 d、同一个 e；或能推断出共享的小 d。
- d 足够小（约 N^0.337 以下；题面常以“d 的长度”作为提示）。
- 已知两模数与 e，能运行 Sage（LLL、多元多项式、Groebner）。
- 有对应密文可解。

# 利用步骤

1. 收集 `(n1,e)`、`(n2,e)`，确认共享 e/d 的特征；按题面/线索估计 d 的位长。
2. 计算 `A=⌊√((n1+n2)/2)⌋`，对 `[[A,e],[0,n1]]` 做 LLL，提取 `l_11、l_21`。
3. 在 `Zmod(e·l_21)` 上构造 `f=x·(n2+y)−e·l_11·z+1`，按论文生成 g/h 移位多项式并组装格。
4. LLL 约减，取短向量回代成多项式，求 Groebner 基，筛选单变量多项式解出 x0、y0、z0。
5. 计算 `d = a0·l_11 + a1·l_21`，用 `pow(c,d,n_i)` 解密验证明文。

# PoC

```sage
# 核心骨架（完整实现见论文与原文附件）：delta=0.337, mm=4, tt=2
N = (n1 + n2) / 2
A = ZZ(floor(N^0.5))
M = Matrix(ZZ, [[A, e], [0, n1]])
B = M.LLL()
l11, l12 = B[0]; l_11 = ZZ(l11 / A)
l21, l22 = B[1]; l_21 = ZZ(l21 / A)
modulo = e * l_21
# f = x*(n2+y) - e*l_11*z + 1，线性化 u = x*y + 1，构造 g_{ijk}/h_{jkl} 后 LLL，
# 再对短多项式求 Groebner 基解出 x0,y0,z0
d = z0 * l_11 + ((x0*(n2+y0) + 1 - e*l_11*z0) / (e*l_21)) * l_21
m = pow(c, d, n1)
```

说明：原文给出完整 Sage 实现并以注释形式给出恢复出的 d；本卡只保留关键步骤，PoC 未在本机复跑。

# 变体与关联

- **单模数小 d**：只有一把密钥时用 Wiener/连分数（d<N^0.25），见 [[ctf-crypto-rsa-noncoprime-common-modulus-iroot-wiener-chain]]。
- **多密钥相关**：同一 d 对应更多模数、或不同 d 之间存在线性关系时，可扩展成更高维格；与 DSA 相关 nonce 的格攻击同理（把“未知小量 + 线性方程”转成短向量）。
- **关联**：[[ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith]]（d 的多项式等价关系）、[[ctf-crypto-dsa-linear-related-nonce-lattice-k0-forgery]]（相关小量的格方法）。
- **边界**：d 超过 N^0.337、两模数长度差异大、e 过小或两密钥并非同一 d 时失效。

# 检测与防御

- **防御**：不同密钥不得复用私钥指数 d；d 应大于 N^0.5 量级并使用标准密钥生成；Dual RSA 这类“节省存储”的设计不应在生产中使用。
- **审计**：两把公钥同 e、模数相近且题面提示 d 位长时，优先按双模数小 d 攻击处理；私钥文件残缺时注意 d 的位长线索。
