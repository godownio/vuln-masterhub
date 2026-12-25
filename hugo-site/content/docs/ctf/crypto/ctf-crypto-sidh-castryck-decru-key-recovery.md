---
id: ctf-crypto-sidh-castryck-decru-key-recovery
title: SIDH/SIKE 公钥私钥恢复：Castryck-Decru 攻击用扭点图像构造乘积同源，套公开 Sage 脚本解出 Bob 私钥
type: scenario
domain: ctf
path: ctf/crypto
technique: sidh-castryck-decru-torsion-image-key-recovery
tags:
- ctf
- crypto
- ecc
- isogeny
- sidh
- sike
- key-recovery
- sage
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1142
  verified_at: '2026-12-13T10:05:41+08:00'
  notes: 已对照原文 SIDH 参数、曲线构造与 Sage 输出截图核对；CastryckDecruAttack 调用接口与单核约 2310 秒结果一致
url: /docs/ctf/crypto/ctf-crypto-sidh-castryck-decru-key-recovery/
draft: false
kb_aliases:
- SIDH 密钥恢复
- Castryck-Decru attack
- An Efficient Key Recovery Attack on SIDH
- SIKE 被攻破
- 扭点图像泄露
- CastryckDecruAttack
---

## 一句话结论

遇到 SIDH/SIKE 参数（`p=2^a*3^b-1`、公开起始曲线与 2-扭点基、Bob 公钥 `EB` 以及其上的扭点图像 `PB/QB`）且 flag 被直接当作 Bob 私钥时，不必求解一般同源问题：直接套用 Castryck-Decru 2022 密钥恢复攻击（公开 Sage 脚本中的 `CastryckDecruAttack`），仅凭 `PB/QB` 这两张辅助扭点图像即可恢复 Bob 的秘密同源/私钥，再 `long_to_bytes` 得到 flag。

## 原理

- **SIDH 公钥的组成**：SIDH 中 Bob 的公钥除了像曲线 `EB = E_start/<K>`，还必须附带 `PB = φ_B(P2)`、`QB = φ_B(Q2)`——即 Alice 的 2-扭点基在 Bob 秘密同源下的像，供 Alice 计算共享秘密。这些图像正是攻击的入口。
- **Kani 可还原性判据与乘积同源**：Castryck-Decru 攻击把问题转化为构造 `E_start × E_start` 到 `EB × E_start`（或对称乘积）之间的同源；`PB/QB` 提供了粘合所需核的生成元，Kani 定理保证该乘积同源可“分拆”（glue-and-split）。将其分解后，其中一个因子就是 Bob 的秘密同源 `φ_B`。
- **小次数自同态让攻击高效**：起始曲线选择为带小次数非标量自同态的曲线（本题 `E_start: y^2 = x^3 + 6x^2 + x`，用 `E_start.lift_x(1)` 构造 distortion map `two_i`），使攻击在多项式时间（启发式）内完成；论文即为 2022 年攻破 SIKE 的《An Efficient Key Recovery Attack on SIDH》。
- **为什么 CTF 直接可解**：题目把 flag 直接作为 Bob 的私钥标量 `bobs_key = bytes_to_long(flag)`；攻击恢复出的整数就是 flag 的整数形式。公开实现 `castryck_decru_shortcut.sage` 暴露 `CastryckDecruAttack(E_start, P2, Q2, EB, PB, QB, two_i, num_cores)`，把题目公开值传入即可（原文单核约 2310 秒跑出）。
- **攻击的输出**：脚本会先恢复秘密标量的三进制/整数形式（“Bob's secret key revealed as ...”），转换时若 Sage 环境未导入 `long_to_bytes`，补 `from Crypto.Util.number import *` 即可得到 flag 字节串。

## 触发条件

- 目标是 SIDH/SIKE 协议实例（非 CSIDH）：参数满足 `p = 2^a * 3^b - 1`，公开 `E_start`、其 2/3-扭点基。
- 攻击者拿到 Bob 公钥 `(EB, PB, QB)`（或 Alice 公钥同理，取 3-扭点一侧），即协议中本就要传输的辅助点图像。
- 起始曲线带小次数非标量自同态（distortion map），这是该攻击快速成立的条件。
- 私钥/flag 是多项式大小的标量（本题 `flag = bytes_to_long(flag)`），且计算资源足以跑 Sage 攻击脚本。

## 利用步骤

1. 识别参数：`a=305`、`b=192`、`p=2^a*3^b-1`，曲线基域 `GF(p^2, modulus=x^2+1)`，`E_start: y^2=x^3+6x^2+x`（a_invariants `(0,6,0,1,0)`）。
2. 在 Sage 中构造 `E_start` 并 `set_order((p+1)^2)`；用 `E.gens()` 分别乘 `(p+1)//2^a`、`(p+1)//3^b` 得到 `P2,Q2,P3,Q3`。
3. 用题目打印的系数构造 `EB = EllipticCurve(Fp2, [0,6,0,k1,k2])` 并 `set_order((p+1)^2)`；把打印的坐标代入 `EB(PB)`、`EB(QB)`。
4. 构造 distortion map：`two_i = E_start.isogeny(E_start.lift_x(ZZ(1)), codomain=E_start)`。
5. `load('castryck_decru_shortcut.sage')` 后调用 `CastryckDecruAttack(E_start, P2, Q2, EB, PB, QB, two_i, num_cores=1)`，等待脚本输出恢复的秘密标量。
6. `long_to_bytes(recovered)`（或对三进制输出还原）得到题目格式的 flag 字符串。

## PoC

```python
from sage.all import ZZ, randint
from Crypto.Util.number import long_to_bytes

a, b = 305, 192
p = 2**a * 3**b - 1
Fp2.<i> = GF(p**2, modulus=x**2 + 1)

E_start = EllipticCurve(Fp2, [0, 6, 0, 1, 0])
E_start.set_order((p + 1)**2)
two_i = E_start.isogeny(E_start.lift_x(ZZ(1)), codomain=E_start)

def torsion_basis(E, l, order):
    n = order // l
    return [n * G for G in E.gens()]

P2, Q2 = torsion_basis(E_start, 2**a, p + 1)
P3, Q3 = torsion_basis(E_start, 3**b, p + 1)

# 题目公开的 EB 系数与 PB/QB 坐标（此处占位）
k1, k2 = ...
EB = EllipticCurve(Fp2, [0, 6, 0, k1, k2])
EB.set_order((p + 1)**2)
PB, QB = EB(....), EB(....)

load('castryck_decru_shortcut.sage')          # 论文公开实现
secret = CastryckDecruAttack(E_start, P2, Q2, EB, PB, QB, two_i, num_cores=1)
print(long_to_bytes(int(secret)))
```

说明：脚本骨架按原文代码整理，EB/PB/QB 常数占位；原文字段中用真实参数单核跑约 2310 秒得到 `Bob's secret key revealed as ...`，再 `long_to_bytes` 得 flag。未在本环境复跑。

## 变体与关联

- CSIDH 是另一类同源密码（交换群作用），Castryck-Decru 攻击不适用；CSIDH 的分析见 [[ctf-crypto-csidh-quaternion-order-connect-ideal-combine]]。
- 对 SIDH 的其它攻击（如 GPST 自适应攻击）需要额外解密 oracle，本卡攻击只需要公钥中的辅助点图像。
- 同族 CTF 题若只给 `EB` 而不给 `PB/QB`，本攻击缺少输入，需另找泄露；若给出的是 Alice 侧（3-扭点）图像，把角色对换、用 `P3/Q3` 侧参数即可。
- 参数识别特征：`p = 2^a 3^b - 1`、超奇异曲线、`set_order((p+1)^2)`、`isogeny(..., algorithm="factored")`，见到即优先考虑同源密码题。

## 检测与防御

- SIDH/SIKE 已被 Castryck-Decru 攻击实际攻破，SIKE 已从 NIST PQC 标准化进程淘汰；任何系统都不应再部署 SIDH/SIKE，应迁移到 ML-KEM（Kyber）、ML-DSA 等未被攻破的标准算法。
- 历史密文/会话密钥应视为已泄露，需轮换；协议实现不要再传输辅助扭点图像作为“无关紧要”的公开数据。
- CTF/审计识别：看到 `2^a*3^b-1` 与超奇异同源代码栈，直接检索 Castryck-Decru 公开实现，避免从头实现攻击。
- 防御性研究注意：本攻击只针对 SIDH 型协议，不要错误外推到 CSIDH 等其它同源构造。
